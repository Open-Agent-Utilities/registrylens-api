"""Small public utility surfaces for the Open Agents gateways."""
from __future__ import annotations

import asyncio
from collections import OrderedDict, defaultdict, deque
from datetime import datetime, timezone
from hashlib import sha256
from html import escape
import json
from pathlib import Path
import re
from time import monotonic

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse
import idna

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
RESERVED_SUFFIXES = {"localhost", "local", "internal", "invalid", "test", "example", "onion", "arpa", "home", "lan"}
BODY_LIMIT = 1024


def domain_name(value: object) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 254:
        raise ValueError("Enter a domain such as example.com.")
    try:
        domain = idna.encode(value.strip(), uts46=True, transitional=False,
                             std3_rules=True).decode("ascii").removesuffix(".")
    except idna.IDNAError:
        raise ValueError("Enter a valid domain such as example.com.") from None
    parts = domain.split(".")
    if (len(domain) > 253 or len(parts) < 2 or not parts[-1][0:1].isalpha()
            or parts[-1] in RESERVED_SUFFIXES or not all(LABEL.fullmatch(label) for label in parts)):
        raise ValueError("Enter a public domain such as example.com, without a scheme, port or path.")
    return domain


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Observations:
    """Bound cache and concurrent upstream work. Keep identical lookups coalesced."""
    def __init__(self, *, capacity=256, parallel=4):
        self.items = OrderedDict()
        self.pending = {}
        self.capacity = capacity
        self.parallel = parallel

    async def get(self, key, read, *, ttl=300, cache_if=lambda _: True):
        stored = self.items.get(key)
        if stored and stored[0] > monotonic():
            self.items.move_to_end(key)
            return stored[1]
        if key in self.pending:
            return await asyncio.shield(self.pending[key])
        self.items.pop(key, None)
        if len(self.pending) >= self.parallel:
            raise HTTPException(503, detail="The checker is busy. Try again shortly.",
                                headers={"Retry-After": "5"})

        async def run():
            try:
                result = await read()
                if cache_if(result):
                    self.items[key] = (monotonic() + ttl, result)
                    while len(self.items) > self.capacity:
                        self.items.popitem(last=False)
                return result
            finally:
                self.pending.pop(key, None)

        task = asyncio.create_task(run())
        self.pending[key] = task

        def observe_failure(future):
            if not future.cancelled():
                future.exception()

        task.add_done_callback(observe_failure)
        return await asyncio.shield(task)


class PublicBudget:
    """Per-gateway and per-connection-IP limits, including cached requests."""
    def __init__(self):
        self.total = deque()
        self.clients = defaultdict(deque)

    def spend(self, client):
        now = monotonic()
        for window in (self.total, *self.clients.values()):
            while window and now - window[0] >= 60:
                window.popleft()
        self.clients = defaultdict(deque, {key: items for key, items in self.clients.items() if items})
        own = self.clients[client]
        if len(own) >= 8 or len(self.total) >= 60:
            raise HTTPException(429, detail="Too many lookups. Try again in a minute.",
                                headers={"Retry-After": "60"})
        own.append(now)
        self.total.append(now)


async def json_object(request, *, max_bytes=BODY_LIMIT):
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
        raise HTTPException(415, detail="Send a JSON request.")
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > max_bytes:
            raise HTTPException(413, detail="The lookup request is too large.")
        data.extend(chunk)
    try:
        parsed = json.loads(data)
    except (ValueError, UnicodeError):
        raise HTTPException(400, detail="The lookup request is not valid JSON.") from None
    if not isinstance(parsed, dict):
        raise HTTPException(400, detail="Send an object with a domain.")
    return parsed


def mount_public_utilities(app, *, origin, brand, contact, static, pages):
    """Mount only predeclared paths and same-origin assets."""
    router = APIRouter(include_in_schema=False)
    budget = PublicBudget()
    static = Path(static)
    routes = list(pages)
    assets = (static / "public_tool.css", static / "public_tool.js")
    asset_version = sha256(b"".join(path.read_bytes() for path in assets)).hexdigest()[:12]
    stylesheet_url = "/assets/public-tool.css?v=" + asset_version
    script_tag = f'<script defer src="/assets/public-tool.js?v={asset_version}"></script>'

    def document(path, title, description, body, *, script=False):
        h = escape
        tools = "".join(f'<a href="{h(route)}"{""" aria-current="page" """ if route == path else ""}>{h(item["nav"])}</a>'
                        for route, item in pages.items())
        page_url = h(origin + path)
        image_url = h(origin + "/og.png")
        page_title = f"{h(title)} | {h(brand)}"
        markup = f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{page_title}</title><meta name="description" content="{h(description, quote=True)}">
<link rel="canonical" href="{page_url}">
<meta property="og:image" content="{image_url}">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:site_name" content="{h(brand)}">
<meta property="og:type" content="website">
<meta property="og:url" content="{page_url}">
<meta property="og:title" content="{page_title}">
<meta property="og:description" content="{h(description)}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="{page_title}">
<meta name="twitter:description" content="{h(description)}">
<meta name="twitter:image" content="{image_url}">
<link rel="stylesheet" href="{stylesheet_url}">{script_tag if script else ''}
<script defer src="https://static.cloudflareinsights.com/beacon.min.js" data-cf-beacon='{{"token": "22c54a82032c4738b618c4e5aa7a111f"}}'></script>
</head><body><a class="skip" href="#main">Skip to content</a>
<header><div class="frame header"><a class="brand" href="/">{h(brand)}</a><nav aria-label="Primary"><a href="/#firewall">KYB Firewall</a>{tools}<a href="/guides/index">Guides</a><a href="/docs">API docs</a></nav></div></header>
<main id="main" class="frame">{body}</main>
<footer><div class="frame footer"><a href="/">Open Agents · {h(brand)}</a><nav aria-label="Footer"><a href="/terms">Terms</a><a href="/privacy">Privacy</a><a href="/docs#get-access">API Access</a></nav></div></footer>
</body></html>'''
        return HTMLResponse(markup, headers={
            "Content-Security-Policy": "default-src 'none'; script-src 'self' https://static.cloudflareinsights.com; style-src 'self'; connect-src 'self' https://cloudflareinsights.com; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "X-Content-Type-Options": "nosniff",
        })

    @router.get("/assets/public-tool.css")
    def stylesheet():
        return FileResponse(static / "public_tool.css", media_type="text/css")

    @router.get("/assets/public-tool.js")
    def javascript():
        return FileResponse(static / "public_tool.js", media_type="text/javascript")

    @router.get("/terms")
    def terms():
        return document("/terms", "Free tool terms", f"Use and limits of {brand}'s free tools.",
                        f'<article class="policy"><h1>Free tool terms</h1>'
                        '<p>Open Agents provides these tools for inspecting public information. Use them for lawful lookups and respect the usage limits.</p>'
                        '<p>Reports describe the data observed at the stated time. Sources can omit records, change, or be unavailable. Confirm important findings with the relevant registry, mail administrator, or site operator before acting on them.</p>'
                        f'<p>Contact <a href="mailto:{escape(contact)}">{escape(contact)}</a> with questions about these tools.</p></article>')

    @router.get("/privacy")
    def privacy():
        return document("/privacy", "Free tool privacy", f"What {brand} processes for free tool requests.",
                        '<article class="policy"><h1>Free tool privacy</h1>'
                        '<p>Open Agents receives your submitted domain and any fields in the tool form, and sends relevant lookup values to the public information sources identified by the tool. A provider can receive the queried name and our server’s connection details.</p>'
                        '<p>The free tools require no account and set no analytics cookies. Site and infrastructure logs can record connection data. We use connection data for rate limits and operations. Results can be cached to reduce repeat requests; EdgeScope also stores public certificate names and their discovery times for historical context.</p>'
                        '<p>The browser keeps the displayed result in the current page. Exported JSON is saved by your browser when you ask for it.</p>'
                        f'<p>For privacy questions or requests, email <a href="mailto:{escape(contact)}">{escape(contact)}</a>.</p></article>')

    def add_page(path, item):
        h = escape
        endpoint = path + "/result"
        selector = ('<div><label for="selector">DKIM selector <span>(optional)</span></label>'
                    '<input id="selector" name="selector" placeholder="e.g. google" maxlength="253" spellcheck="false"></div>'
                    if item.get("selector") else "")
        button = h(item["button"])
        details = "".join(f"<p>{h(text)}</p>" for text in item["notes"])
        tools = ('<p><a href="/docs">Read the API documentation</a> or connect an agent to '
                 '<a href="/mcp">the MCP endpoint</a>.</p>')
        html = f'''<section class="intro"><h1>{h(item["title"])}</h1><p>{h(item["description"])}</p></section>
<section class="tool" aria-labelledby="form-title"><h2 id="form-title">Enter a domain</h2>
<form id="checker" method="post" action="{h(endpoint)}" data-endpoint="{h(endpoint)}" data-kind="{h(item["kind"])}">
<div><label for="domain">Domain name</label>
<input id="domain" name="domain" placeholder="example.com" required maxlength="254" inputmode="url" autocomplete="off" spellcheck="false"></div>
{selector}<div class="actions"><button type="submit">{button}</button><button type="button" class="text-button" id="example">Use example.com</button></div>
</form>
<p id="status" role="status" aria-live="polite"></p>
<noscript><p>Enable JavaScript to run this checker, or use the API or MCP endpoint.</p></noscript>
<section id="results" aria-labelledby="result-title" tabindex="-1" hidden>
<div class="result-head"><h2 id="result-title">Results</h2><div class="actions"><a class="bridge-cta" id="kyb-bridge" href="/#firewall">Run full Pre-Payment KYB check</a><button class="secondary" id="export" type="button">Download JSON</button></div></div><div id="output"></div>
</section>
</section>
<section class="method"><h2>How it works</h2>{details}{tools}</section>'''

        async def show():
            return document(path, item["title"], item["description"], html, script=True)

        async def lookup(request: Request):
            budget.spend(request.client.host if request.client else "unavailable")
            body = await json_object(request)
            try:
                domain = domain_name(body.get("domain"))
                return await item["read"](domain, body)
            except ValueError as error:
                raise HTTPException(400, detail=str(error)) from None

        router.add_api_route(path, show, methods=["GET"])
        router.add_api_route(endpoint, lookup, methods=["POST"])

    for path, item in pages.items():
        add_page(path, item)
    app.include_router(router)
    return [*routes, "/terms", "/privacy"]
