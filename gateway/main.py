"""RegistryLens — Domain registration intelligence API (WHOIS/RDAP + Wayback history + drops).
Skeleton cloned from OnChain Watch. Data: RDAP (verisign/rfc), Wayback CDX, DNS-over-HTTPS.
"""
from __future__ import annotations

import asyncio, hashlib, ipaddress, json, os, re, secrets, shlex, socket as _sock_mod, sqlite3, threading, time
import urllib.error, urllib.parse, urllib.request
from contextlib import closing
from datetime import datetime, timezone
from http.client import HTTPException as HTTPClientError
from pathlib import Path

import sys as _oa_sys
if "/home/hermes/apps/_shared" not in _oa_sys.path:
    _oa_sys.path.insert(0, "/home/hermes/apps/_shared")
import rapidapi_auth, openapi_polish
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.openapi.docs import get_redoc_html
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

# Force IPv4 for outbound sockets (VPS has flaky IPv6 resolution)
_orig_gai = _sock_mod.getaddrinfo
def _ipv4_only(host, port, family=0, type=0, proto=0, flags=0):
    return _orig_gai(host, port, _sock_mod.AF_INET, type, proto, flags)
_sock_mod.getaddrinfo = _ipv4_only

BASE_DIR = Path(__file__).resolve().parents[1]
DB_PATH = os.environ.get("RL_DB_PATH", str(BASE_DIR / "data" / "registrylens.db"))
ADMIN_USER = "rladmin"; ADMIN_PASS = os.environ.get("RL_ADMIN_PASS", "")
UA = {"User-Agent": "Mozilla/5.0 (compatible; RegistryLens/1.0; +https://global-transit-authority.org)"}

app = FastAPI(title="RegistryLens API", version="2.0.0", docs_url=None, redoc_url=None)


async def redoc_html(request: Request) -> HTMLResponse:
    root_path = request.scope.get("root_path", "").rstrip("/")
    page = get_redoc_html(openapi_url=f"{root_path}{app.openapi_url}", title=f"{app.title} - ReDoc")
    beacon = b'''<script defer src="https://static.cloudflareinsights.com/beacon.min.js" data-cf-beacon='{"token": "22c54a82032c4738b618c4e5aa7a111f"}'></script>'''
    return HTMLResponse(page.body.replace(b"</head>", beacon + b"\n</head>", 1))


app.add_route("/redoc", redoc_html, include_in_schema=False)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET", "POST"], allow_headers=["*"])


# ---- branding ----
import sys as _sb
_RUNTIME = Path(__file__).resolve().parents[2] / "_shared"
if not _RUNTIME.is_dir():
    _RUNTIME = Path(__file__).resolve().parent / "_runtime"
_sb.path.insert(0, str(_RUNTIME))
from branding import mount_brand_routes
import checkout_action, quota_admission, stripe_checkout, stripe_paid_period
import paid_catalog

from gateway_guard import require_admin
from portfolio_stats import PortfolioStats
mount_brand_routes(app, 'registrylens')
paid_catalog.mount_llms(app, "registrylens", "RegistryLens")

TIERS = {"free": {"monthly_quota": 30}, "scout": {"monthly_quota": 500}, "hunter": {"monthly_quota": 3000}}
_LEGACY_PRICES_EUR = {"scout": 29, "hunter": 79}
TIERS.update({tier: {"monthly_quota": quota}
              for tier, quota in paid_catalog.quotas("registrylens").items()})

_cache: dict[str, tuple[float, object]] = {}
_cache_lock = asyncio.Lock()

async def cached(key: str, ttl_sec: int, fn):
    hit = _cache.get(key); now = time.monotonic()
    if hit and (now - hit[0]) < ttl_sec: return hit[1]
    async with _cache_lock:
        hit = _cache.get(key)
        if hit and (time.monotonic() - hit[0]) < ttl_sec: return hit[1]
        r = fn()
        if hasattr(r, "__await__"): val = await r
        elif callable(r): val = await asyncio.get_running_loop().run_in_executor(None, r)
        else: val = r
        if not (isinstance(val, dict) and (val.get("registration_status") == "unknown"
                                          or val.get("score_status") == "incomplete" or val.get("error"))):
            _cache[key] = (time.monotonic(), val)
        return val

def http_get(url, timeout=20, headers=None):
    return urllib.request.urlopen(urllib.request.Request(url, headers=headers or UA), timeout=timeout).read()

def http_post_json(url, payload, timeout=20):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    return urllib.request.urlopen(req, timeout=timeout).read()

# ---- data adapters ---------------------------------------------------------
_RDAP_BOOT = "https://rdap.org/domain/"

def rdap_lookup(domain: str) -> dict:
    """Standard RDAP bootstrap: rdap.org redirects to the right registry."""
    try:
        j = json.loads(http_get(_RDAP_BOOT + domain, timeout=25, headers={**UA, "Accept": "application/rdap+json"}))
    except urllib.error.HTTPError as e:
        with e:
            if rdap_not_found(e, domain):
                return {"domain": domain, "registered": False, "registration_status": "not_found", "available_hint": True}
        return {"domain": domain, "registered": None, "registration_status": "unknown", "error": f"rdap_http_{e.code}"}
    except (OSError, ValueError, RecursionError, HTTPClientError):
        return {"domain": domain, "registered": None, "registration_status": "unknown", "error": "rdap_unavailable"}
    if not isinstance(j, dict) or j.get("objectClassName") != "domain":
        return {"domain": domain, "registered": None, "registration_status": "unknown", "error": "rdap_invalid_response"}
    return rdap_record(domain, j)

def _dns_records(domain, kind, code):
    query = urllib.parse.urlencode({"name": domain, "type": kind})
    try:
        result = json.loads(http_get("https://cloudflare-dns.com/dns-query?" + query,
                                    timeout=5, headers={"Accept": "application/dns-json"}))
    except (OSError, ValueError, RecursionError, HTTPClientError):
        return None
    if not isinstance(result, dict) or result.get("TC") or type(result.get("Status")) is not int:
        return None
    answers = result.get("Answer", [])
    if result["Status"] == 3:
        return []
    if result["Status"] != 0 or not isinstance(answers, list) or not all(isinstance(a, dict) for a in answers):
        return None
    selected = [a.get("data") for a in answers if a.get("type") == code]
    return selected if all(isinstance(value, str) and value for value in selected) else None


def _public_dns_addresses(records, family):
    if records is None:
        return None
    try:
        addresses = [ipaddress.ip_address(record) for record in records]
    except ValueError:
        return None
    if any(address.version != family for address in addresses):
        return None
    return any(public_address(str(address)) is not None for address in addresses)


def _mail_routes(records):
    if records is None:
        return None, "unknown"
    if len(records) == 1 and records[0].split() == ["0", "."]:
        return [], "null_mx"
    hosts = []
    for record in records:
        try:
            priority, host = record.split()
            if not priority.isascii() or not priority.isdecimal() or not 0 <= int(priority) <= 65535:
                raise ValueError
            address = domain_name(host)
        except ValueError:
            return None, "unknown"
        hosts.append(address)
    return hosts, "configured" if hosts else "not_published"


def _txt_records(records):
    if records is None:
        return None
    try:
        return ["".join(shlex.split(value)) if value.startswith('"') else value for value in records]
    except ValueError:
        return None


def dns_posture(domain: str) -> dict:
    """Public address, dedicated mail route, and TXT observations via Cloudflare DoH."""
    ipv4 = _public_dns_addresses(_dns_records(domain, "A", 1), 4)
    ipv6 = _public_dns_addresses(_dns_records(domain, "AAAA", 28), 6)
    has_address = True if ipv4 or ipv6 else False if ipv4 is False and ipv6 is False else None
    hosts, mx_status = _mail_routes(_dns_records(domain, "MX", 15))
    txt = _txt_records(_dns_records(domain, "TXT", 16))
    spf = [value for value in txt or () if re.match(r"^v=spf1(?:\s|$)", value, re.IGNORECASE)]
    parked = [v for v in txt or () if any(marker in v.lower() for marker in ("parking", "sedo", "afternic"))]
    return {"mx": None if hosts is None else bool(hosts), "mx_hosts": None if hosts is None else hosts[:4],
            "mx_status": mx_status,
            "spf": spf[0] if len(spf) == 1 else None,
            "spf_status": ("unknown" if txt is None else "not_published" if not spf
                           else "published" if len(spf) == 1 else "multiple_records"),
            "has_public_address": has_address, "has_website": None,
            "parked_signals": None if txt is None else parked[:2]}

def wayback_history(domain: str) -> dict:
    """Bounded Wayback CDX sample grouped by month."""
    try:
        query = urllib.parse.urlencode({"url": domain, "output": "json", "fl": "timestamp",
                                        "collapse": "timestamp:6", "limit": 200})
        url = "https://web.archive.org/cdx/search/cdx?" + query
        rows = json.loads(http_get(url, timeout=30))
        if not isinstance(rows, list) or len(rows) > 201 or (rows and rows[0] != ["timestamp"]):
            raise ValueError("invalid_archive_response")
        if any(not isinstance(row, list) or len(row) != 1
               or not isinstance(row[0], str) or not re.fullmatch(r"[0-9]{14}", row[0]) for row in rows[1:]):
            raise ValueError("invalid_archive_timestamp")
        ts = [r[0] for r in rows[1:]]
        if not ts: return {"snapshots": 0, "sample_limit": 200, "sample_limit_reached": False, "history_score": 0}
        years = sorted({datetime.strptime(value, "%Y%m%d%H%M%S").year for value in ts})
        gaps = []
        for a, b in zip(years, years[1:]):
            if b - a > 2: gaps.append({"from": a, "to": b})
        return {"snapshots_yearly_sample": len(ts), "first_seen_year": years[0],
                "last_seen_year": years[-1], "sample_first_year": years[0],
                "sample_last_year": years[-1], "sample_limit": 200, "sample_limit_reached": len(ts) >= 200,
                "years_active": len(years),
                "year_span": years[-1] - years[0] + 1, "coverage_gaps_over_2yrs": gaps[:5],
                "history_score": min(100, len(years) * 8)}
    except (OSError, ValueError, RecursionError, HTTPClientError):
        return {"error": "archive_unavailable"}

def domain_score(domain: str) -> dict:
    """Composite aged-domain score from registration, archive, and public DNS evidence."""
    w = rdap_lookup(domain)
    if w["registered"] is not True:
        return w
    wb = wayback_history(domain)
    dp = dns_posture(domain)
    age_y, hist = w.get("age_years"), wb.get("history_score")
    address, mail = dp["has_public_address"], dp["mx"]
    score = None
    if None not in (age_y, hist, address, mail):
        score = min(100, int(age_y * 4 + hist * 0.4 + 8 * address + 6 * mail))
    exp = w.get("days_until_expiry")
    flags = []
    if age_y is not None and age_y >= 5: flags.append("aged_5y_plus")
    if (exp is not None) and exp < 60: flags.append("expiring_soon")
    if dp["parked_signals"]: flags.append("parked")
    if address is False: flags.append("no_public_address")
    if wb.get("coverage_gaps_over_2yrs"): flags.append("history_gap")
    return {"domain": domain, "composite_score": score, "registered": True, "registration_status": "registered",
            "score_status": "incomplete" if score is None else "complete",
            "components": {"age_years": age_y, "wayback_continuity": hist,
                           "website_live": None, "public_address": address, "mail_setup": mail},
            "flags": flags, "registrar": w.get("registrar"),
            "expires_utc": w.get("expires_utc"), "days_until_expiry": exp,
            "interpretation": ("insufficient evidence" if score is None else
                               "strong candidate" if score >= 60 else
                               "moderate" if score >= 35 else "weak/cleanup needed")}

# ---- DB / keys -------------------------------------------------------------



def _conn():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=30); c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL"); return c
conn = _conn
_LOCK = threading.Lock()

conn = _conn  # compat alias (self-serve IP guard)

def migrate():
    with _conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS api_keys(key_hash TEXT PRIMARY KEY, prefix TEXT, tier TEXT,
            created_utc TEXT, active INT DEFAULT 1, label TEXT DEFAULT '', email TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS usage_month(month TEXT, key_hash TEXT, calls INT DEFAULT 0,
            PRIMARY KEY(month, key_hash));
        CREATE TABLE IF NOT EXISTS expiry_watches(id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT,
            domain TEXT, notify_days INT DEFAULT 30, created_utc TEXT, active INT DEFAULT 1);
        CREATE TABLE IF NOT EXISTS owned_expiry_watches(
            owner_key_hash TEXT NOT NULL, domain TEXT NOT NULL, notify_days INTEGER NOT NULL,
            created_utc TEXT NOT NULL, PRIMARY KEY(owner_key_hash, domain));
        CREATE TABLE IF NOT EXISTS invoices(id INTEGER PRIMARY KEY AUTOINCREMENT, created_utc TEXT,
            source TEXT, external_id TEXT, tier TEXT, email TEXT, payload_json TEXT DEFAULT '{}');
        CREATE TABLE IF NOT EXISTS owned_known_vendors(
            owner_key_hash TEXT NOT NULL, domain TEXT NOT NULL, created_utc TEXT NOT NULL,
            PRIMARY KEY(owner_key_hash, domain));
        """)
        quota_admission.initialize(c)
        stripe_checkout.initialize(c)
migrate()

from verified_free_keys import VerifiedFreeKeys
_verified_keys = VerifiedFreeKeys(DB_PATH, "rl_", legacy_adoption_enabled=True)
_verified_keys.initialize()

def _h(x): return hashlib.sha256(x.encode()).hexdigest()
def _month():
    n = datetime.now(timezone.utc); return f"{n.year:04d}-{n.month:02d}"

def issue_key(tier, label="", email=""):
    raw = "rl_" + secrets.token_urlsafe(24)
    with _LOCK, _conn() as c:
        c.execute("INSERT OR REPLACE INTO api_keys VALUES(?,?,?,?,1,?,?)",
                  (_h(raw), raw[:6], tier, datetime.now(timezone.utc).isoformat(timespec="seconds"), label, email))
    return raw

def lookup_key(raw):
    return _verified_keys.lookup(raw)


def usage(kh):
    r = _conn().execute("SELECT calls FROM usage_month WHERE month=? AND key_hash=?", (_month(), kh)).fetchone()
    return r["calls"] if r else 0

def remaining(tier, kh):
    return max(0, TIERS[tier]["monthly_quota"] - usage(kh))

def record_inv(source, ext, tier, email, payload={}):
    with _conn() as c:
        c.execute("INSERT INTO invoices(created_utc,source,external_id,tier,email,payload_json) VALUES(?,?,?,?,?,?)",
                  (datetime.now(timezone.utc).isoformat(timespec="seconds"), source, ext, tier, email, json.dumps(payload)))

def invoice_seen(ext):
    return _conn().execute("SELECT 1 FROM invoices WHERE external_id=?", (ext,)).fetchone() is not None

async def auth_dep(request: Request, authorization: str | None = Header(default=None)):
    rapid = rapidapi_auth.authenticate_rapidapi(request, "registrylens", valid_tiers=("starter", "builder", "pro"))
    if rapid is not None:
        return rapid
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, detail={"error": "missing_api_key", **_KEY_SIGNUP_HELP})
    row = lookup_key(authorization.partition(" ")[2].strip())
    if row is None: raise HTTPException(401, detail={"error": "invalid_api_key"})
    if not row["active"]: raise HTTPException(403, detail={"error": "key_disabled"})
    row = await _paid_access.authorize(_conn, row)
    hold = quota_admission.admit(_conn, row["key_hash"], TIERS[row["tier"]]["monthly_quota"])
    if hold is None:
        raise HTTPException(429, detail={"error": "quota_exceeded",
            "upgrade": "https://global-transit-authority.org/#pricing",
            "upgrade_options": paid_catalog.upgrade_options(
                "registrylens", TIERS[row["tier"]]["monthly_quota"], _CHECKOUT_ORIGIN,
            )})
    request.state.quota_hold = hold
    return row

@app.middleware("http")
async def meter_mw(request, call_next):
    return await quota_admission.metered(request, call_next, _conn, "rl_key")

def ok(data, **meta): return {"ok": True, "data": data, "meta": meta or {}}
import html as _htmlesc

def _selfserve_ip_guard(request, conn_):
    """Rate-limit free key minting: 5/day per IP.Best-effort; IP from CF/XFF headers."""
    ip = (request.headers.get("x-forwarded-for", request.headers.get("cf-connecting-ip", ""))
          .split(",")[0].strip() or (request.client.host if request.client else "unknown"))
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    conn_.execute("""CREATE TABLE IF NOT EXISTS key_ips(day TEXT, ip TEXT, n INT DEFAULT 0,
                     PRIMARY KEY(day, ip))""")
    row = conn_.execute("SELECT n FROM key_ips WHERE day=? AND ip=?", (day, ip)).fetchone()
    if row and row["n"] >= 5:
        raise HTTPException(429, detail={"error": "too_many_free_keys_from_ip",
            "retry": "tomorrow", "note": "paid tiers unaffected"})
    conn_.execute("""INSERT INTO key_ips(day,ip,n) VALUES(?,?,1)
                     ON CONFLICT(day,ip) DO UPDATE SET n=n+1""", (day, ip))
    conn_.commit()

# ---- endpoints -------------------------------------------------------------
@app.get("/health")
def health(): return ok({"status": "up", "service": "RegistryLens", "version": "2.0.0"})


def _rest_domain(value):
    try:
        return domain_name(value)
    except ValueError:
        raise HTTPException(400, detail={"error": "invalid_domain"}) from None


@app.get("/v1/domains/lookup")
async def ep_lookup(request: Request, d: str, auth: dict = Depends(auth_dep)):
    result = await _read_registration(_rest_domain(d))
    request.state.rl_key = auth
    return ok(result, source="RDAP")

@app.get("/v1/domains/history")
async def ep_history(request: Request, d: str, auth: dict = Depends(auth_dep)):
    d = _rest_domain(d)
    request.state.rl_key = auth
    data = await cached(f"wb:{d}", 3600, lambda: asyncio.to_thread(wayback_history, d))
    return ok(data, source="Internet Archive CDX")

@app.get("/v1/domains/posture")
async def ep_posture(request: Request, d: str, auth: dict = Depends(auth_dep)):
    d = _rest_domain(d)
    request.state.rl_key = auth
    data = await cached(f"dns:{d}", 900, lambda: asyncio.to_thread(dns_posture, d))
    return ok(data, source="Cloudflare DoH")

@app.get("/v1/domains/score")
async def ep_score(request: Request, d: str, auth: dict = Depends(auth_dep)):
    d = _rest_domain(d)
    request.state.rl_key = auth
    data = await cached(f"score:{d}", 1800, lambda: asyncio.to_thread(domain_score, d))
    return ok(data, source="RegistryLens composite")

@app.post("/v1/domains/score-batch")
async def ep_score_batch(request: Request, auth: dict = Depends(auth_dep)):
    """Batch score up to 3 free or 25 paid domains."""
    body = await json_object(request, max_bytes=8192)
    values = body.get("domains")
    if not isinstance(values, list) or not values:
        raise HTTPException(400, detail={"error": "need 'domains': [...] (3 free / 25 paid)"})
    domains = [_rest_domain(value) for value in values[:3 if auth["tier"] == "free" else 25]]
    request.state.rl_key = auth
    out = []
    for dm in domains:
        r = await cached(f"score:{dm}", 1800, lambda dm=dm: asyncio.to_thread(domain_score, dm))
        out.append(r)
    scored = [result for result in out if result.get("composite_score") is not None]
    unscored = [result for result in out if result.get("composite_score") is None]
    scored.sort(key=lambda result: result["composite_score"], reverse=True)
    return ok({"ranked": scored + unscored, "best_pick": scored[0]["domain"] if scored else None})

@app.post("/v1/watches")
async def ep_watch(request: Request, auth: dict = Depends(auth_dep)):
    try:
        body = await request.json()
        domain = domain_name(body.get("domain"))
        days = body.get("notify_days", 30)
        if type(days) not in (int, str):
            raise ValueError
        notify_days = int(days)
        if not 0 <= notify_days < 2**63:
            raise ValueError
    except (ValueError, TypeError, AttributeError, RecursionError):
        raise HTTPException(400, detail={"error": "invalid_watch"}) from None
    with closing(_conn()) as c, c:
        saved = c.execute("""
            INSERT INTO owned_expiry_watches(owner_key_hash, domain, notify_days, created_utc)
            SELECT key_hash, ?, ?, datetime('now') FROM api_keys WHERE key_hash=? AND active=1
            ON CONFLICT(owner_key_hash, domain) DO UPDATE SET notify_days=excluded.notify_days
        """, (domain, notify_days, auth["key_hash"]))
        if not saved.rowcount:
            raise HTTPException(403, detail={"error": "key_disabled"})
    request.state.rl_key = auth
    return ok({"watch_added": True, "domain": domain, "notify_days": notify_days})

@app.get("/v1/watches/check")
async def ep_watch_check(request: Request, response: Response, auth: dict = Depends(auth_dep)):
    request.state.rl_key = auth
    response.headers["Cache-Control"] = "private, no-store"
    with closing(_conn()) as c:
        rows = c.execute("""
            SELECT domain, notify_days FROM owned_expiry_watches
            WHERE owner_key_hash=? ORDER BY domain
        """, (auth["key_hash"],)).fetchall()
    results = await renewal_queue.saved_watches(rows, _read_renewal_registration)
    return ok({"checked": len(results), "due": [x for x in results if x["due"] is True],
               "unknown": [x for x in results if x["due"] is None], "all": results})

from verified_signup_routes import signup_router
app.include_router(signup_router(_verified_keys, "registrylens"))

_CHECKOUT_ORIGIN = "https://global-transit-authority.org"


@app.post("/checkout/{tier}")
async def checkout(tier: str, request: Request):
    checkout_action.require_origin(request, _CHECKOUT_ORIGIN)
    return await _create_checkout(tier, request)


async def _create_checkout(tier, request, idempotency_key=None):
    return await stripe_checkout.create_plan_checkout(
        "registrylens", tier, _CHECKOUT_ORIGIN, request, idempotency_key,
    )


@app.get("/pay/{tier}", include_in_schema=False)
async def pay_confirmation(tier: str):
    amount = paid_catalog.price_euros("registrylens", tier)
    if amount is None:
        raise HTTPException(404, detail={"error": "unknown_tier"})
    return checkout_action.confirmation(
        os.environ.get("STRIPE_SECRET_KEY", ""), "registrylens", tier,
        f"RegistryLens {tier.title()}", f"€{amount} per month", "/",
        terms=paid_catalog.checkout_terms(tier, product="registrylens"),
    )


@app.post("/pay/{tier}", include_in_schema=False)
async def pay_submit(tier: str, request: Request):
    ref, _, _ = await checkout_action.form_intent(
        request, _CHECKOUT_ORIGIN, os.environ.get("STRIPE_SECRET_KEY", ""), "registrylens", tier,
        terms=paid_catalog.checkout_terms(tier, product="registrylens"),
    )
    result = await _create_checkout(tier, request, ref)
    return checkout_action.checkout_redirect(result["data"]["checkout_url"])

_CHECKOUT_AMOUNTS = {tier: euros * 100 for tier, euros in _LEGACY_PRICES_EUR.items()}
_paid_access = stripe_paid_period.PaidAccess(
    os.environ.get("STRIPE_SECRET_KEY", ""), "registrylens", _CHECKOUT_AMOUNTS,
)

@app.get("/thanks", response_class=HTMLResponse)
async def thanks(session_id: str = ""):
    return await stripe_checkout.thank_you(_conn, "registrylens", _CHECKOUT_AMOUNTS, "rl_",
        "email", session_id, os.environ.get("STRIPE_SECRET_KEY", ""),
        '<p>If you already saved your key, keep using it. See /docs#get-access for key and order assistance.</p>', allow_inline=True)

@app.post("/webhooks/stripe")
async def stripe_webhook(request: Request):
    event = await stripe_checkout.read_event(request, os.environ.get("RL_STRIPE_WEBHOOK_SECRET", ""))
    return await stripe_checkout.plan_webhook_reply(
        event, _conn, "registrylens", _CHECKOUT_AMOUNTS, os.environ.get("STRIPE_SECRET_KEY", ""),
    )

@app.get("/admin/operational-stats", include_in_schema=False)
async def admin_stats(creds: HTTPBasicCredentials | None = Depends(HTTPBasic(auto_error=False))):
    require_admin(creds, ADMIN_USER, ADMIN_PASS)
    with _conn() as c:
        return ok({"paid": c.execute("SELECT COUNT(*) c FROM invoices WHERE source='stripe'").fetchone()["c"],
                   "keys": c.execute("SELECT COUNT(*) c FROM api_keys WHERE active=1").fetchone()["c"],
                   "watches": c.execute("SELECT COUNT(*) c FROM owned_expiry_watches").fetchone()["c"]})

@app.api_route("/og.png", methods=["GET", "HEAD"], include_in_schema=False)
def og_image():
    return FileResponse(STATIC / "og.png", media_type="image/png")


@app.api_route("/bundle", methods=["GET", "HEAD"], response_class=HTMLResponse, include_in_schema=False)
def bundle_page():
    return HTMLResponse((STATIC / "bundle.html").read_text(), headers={"X-Robots-Tag": "noindex"})


STATIC = BASE_DIR / "static"

_PUBLIC_HOST = "global-transit-authority.org"
_NON_PAGE_PATH_PREFIXES = {
    ".well-known", "admin", "api", "checkout", "health", "keys", "mcp",
    "mcp.json", "openapi.json", "pay", "thanks", "v1", "webhooks",
}


@app.middleware("http")
async def canonical_public_aliases(request: Request, call_next):
    host = request.headers.get("host", "").partition(":")[0].lower().rstrip(".")
    scheme = request.scope["scheme"]
    path = request.scope["path"]
    if (
        request.method in {"GET", "HEAD"}
        and (host == f"www.{_PUBLIC_HOST}" or (host == _PUBLIC_HOST and scheme == "http"))
        and path.split("/", 2)[1] not in _NON_PAGE_PATH_PREFIXES
    ):
        raw_path = request.scope.get("raw_path")
        target = f"https://{_PUBLIC_HOST}" + (raw_path.decode("latin-1") if raw_path else path)
        query = request.scope["query_string"]
        if query:
            target += "?" + query.decode("latin-1")
        return RedirectResponse(target, status_code=308, headers={"Cache-Control": "no-store"})
    return await call_next(request)


@app.api_route("/", methods=["GET", "HEAD"], response_class=HTMLResponse, include_in_schema=False)
def home(): return (STATIC / "rl_home.html").read_text()

@app.get("/docs", response_class=HTMLResponse)
def docs(): return (STATIC / "rl_docs.html").read_text()



# ---- MCP streamable-HTTP transport (/mcp and /v1/mcp) ----
import sys as _sys
_sys.path.insert(0, str(_RUNTIME))
from mcp_transport import _proxy, email_signup_help, format_tool_path
from portfolio_mcp_transport import build_mcp_router
from _shared_mirror import monthly_quota


_MCP_PORT = 8806
_MCP_NAME, _MCP_VER, _MCP_DESC = (
    'registry-lens',
    '2.0.0',
    'Pre-Payment Counterparty & KYB Firewall for AI agents and finance teams. Verify vendor domains, Wayback hijack history, BEC lookalikes, EU VIES VAT + Swift IBAN mismatches, GLEIF LEI, and US OFAC + UK FCDO + UN SC sanctions with Ed25519 signed audit receipts.',
)

from _shared_mirror import vat_iban, ofac_sdn, trust_compare
from _shared_mirror import renewal_queue, renewal_rdap
import counterparty_firewall
import sanctions_index
import signing

_BATCH_LIMITS = {"free": 3, "scout": 10, "starter": 10, "builder": 25, "hunter": 25, "pro": 100}
_PAID_TIERS = {"starter", "builder", "pro", "scout", "hunter"}


def _owner_saved_vendors(key_hash: str) -> list[str]:
    if not key_hash:
        return []
    with _conn() as c:
        rows = c.execute(
            "SELECT domain FROM owned_known_vendors WHERE owner_key_hash=? ORDER BY domain LIMIT 25",
            (key_hash,),
        ).fetchall()
    return [r["domain"] for r in rows]


@app.get("/.well-known/registrylens-signing-key.json", include_in_schema=False)
def signing_key_doc():
    return JSONResponse(signing.public_key_document(), headers={"Cache-Control": "public, max-age=3600"})


@app.post("/v1/counterparty/verify")
async def ep_verify_counterparty(request: Request, auth: dict = Depends(auth_dep)):
    body = await json_object(request, max_bytes=8192)
    tier = _paid_access.quota_tier(_conn, auth) if hasattr(_paid_access, "quota_tier") else auth.get("tier", "free")
    mode = "production" if tier in _PAID_TIERS else "trial"
    saved = _owner_saved_vendors(auth.get("key_hash", ""))
    try:
        result = await counterparty_firewall.verify_counterparty(
            body,
            rdap_fn=_read_registration,
            wayback_fn=wayback_history,
            saved_known_vendors=saved,
            mode=mode,
        )
    except ValueError as err:
        raise HTTPException(400, detail={"error": "invalid_request", "message": str(err)}) from None
    request.state.rl_key = auth
    return ok(result, ruleset_version=signing.RULESET_VERSION, mode=mode)


@app.post("/v1/counterparty/verify-batch")
async def ep_verify_counterparty_batch(request: Request, auth: dict = Depends(auth_dep)):
    body = await json_object(request, max_bytes=131072)
    items = body.get("counterparties")
    if not isinstance(items, list) or not items:
        raise HTTPException(400, detail={"error": "invalid_request", "message": "counterparties must be a non-empty array."})
    tier = _paid_access.quota_tier(_conn, auth) if hasattr(_paid_access, "quota_tier") else auth.get("tier", "free")
    limit = _BATCH_LIMITS.get(tier, 3)
    if len(items) > limit:
        raise HTTPException(400, detail={"error": "batch_limit_exceeded", "limit": limit, "tier": tier})
    mode = "production" if tier in _PAID_TIERS else "trial"
    saved = _owner_saved_vendors(auth.get("key_hash", ""))
    sem = asyncio.Semaphore(4)

    async def _one(item):
        async with sem:
            try:
                return await counterparty_firewall.verify_counterparty(
                    item, rdap_fn=_read_registration, wayback_fn=wayback_history,
                    saved_known_vendors=saved, mode=mode,
                )
            except ValueError as err:
                return {"error": "invalid_item", "message": str(err)}

    results = await asyncio.gather(*[_one(i) for i in items])
    request.state.rl_key = auth
    return ok({"count": len(results), "tier": tier, "batch_limit": limit, "results": results})


@app.post("/v1/receipts/verify")
async def ep_verify_receipt(request: Request):
    body = await json_object(request, max_bytes=16384)
    receipt = body.get("receipt", body)
    pub_b64 = body.get("public_key_b64") if isinstance(body.get("receipt"), dict) else None
    return ok(signing.verify_receipt(receipt, public_key_b64=pub_b64))


@app.post("/v1/sanctions/screen")
async def ep_sanctions_screen(request: Request, auth: dict = Depends(auth_dep)):
    body = await json_object(request, max_bytes=2048)
    raw_name = body.get("name")
    if not isinstance(raw_name, str) or not 2 <= len(raw_name.strip()) <= 160:
        raise HTTPException(400, detail={"error": "invalid_name", "message": "Send a name between 2 and 160 characters."})
    try:
        result = sanctions_index.screen_name(raw_name.strip())
    except ValueError as err:
        raise HTTPException(400, detail={"error": "invalid_name", "message": str(err)}) from None
    request.state.rl_key = auth
    return ok(result, lists=["US_OFAC_SDN", "UK_FCDO", "UN_SC"])


@app.get("/v1/vendors")
async def ep_list_vendors(request: Request, auth: dict = Depends(auth_dep)):
    vendors = _owner_saved_vendors(auth["key_hash"])
    return ok({"known_vendors": vendors, "count": len(vendors), "max_vendors": 25})


@app.post("/v1/vendors")
async def ep_add_vendor(request: Request, auth: dict = Depends(auth_dep)):
    body = await json_object(request, max_bytes=2048)
    try:
        dom = domain_name(body.get("domain"))
    except ValueError as err:
        raise HTTPException(400, detail={"error": "invalid_domain", "message": str(err)}) from None
    with _LOCK, _conn() as c:
        existing = c.execute("SELECT COUNT(*) n FROM owned_known_vendors WHERE owner_key_hash=?", (auth["key_hash"],)).fetchone()["n"]
        if existing >= 25:
            raise HTTPException(400, detail={"error": "vendor_limit_reached", "max_vendors": 25})
        c.execute(
            "INSERT OR IGNORE INTO owned_known_vendors VALUES(?,?,?)",
            (auth["key_hash"], dom, datetime.now(timezone.utc).isoformat(timespec="seconds")),
        )
    return ok({"added": dom, "known_vendors": _owner_saved_vendors(auth["key_hash"])})


@app.delete("/v1/vendors/{dom}")
async def ep_delete_vendor(dom: str, auth: dict = Depends(auth_dep)):
    try:
        clean = domain_name(dom)
    except ValueError:
        raise HTTPException(400, detail={"error": "invalid_domain"}) from None
    with _LOCK, _conn() as c:
        c.execute("DELETE FROM owned_known_vendors WHERE owner_key_hash=? AND domain=?", (auth["key_hash"], clean))
    return ok({"removed": clean, "known_vendors": _owner_saved_vendors(auth["key_hash"])})


_public_counterparty_budget = None


@app.post("/api/public/counterparty-check", include_in_schema=False)
async def ep_public_counterparty_check(request: Request):
    global _public_counterparty_budget
    if _public_counterparty_budget is None:
        _public_counterparty_budget = PublicBudget()
    client_ip = (
        request.headers.get("cf-connecting-ip", "").strip()
        if (request.client and request.client.host in ("127.0.0.1", "::1"))
        else (request.client.host if request.client else "unknown")
    )
    _public_counterparty_budget.spend(client_ip)
    body = await json_object(request, max_bytes=4096)
    try:
        result = await counterparty_firewall.verify_counterparty(
            body,
            rdap_fn=_read_public_registration,
            wayback_fn=wayback_history,
            saved_known_vendors=[],
            mode="trial",
        )
    except ValueError as err:
        raise HTTPException(400, detail=str(err)) from None
    return ok(result, mode="trial", ruleset_version=signing.RULESET_VERSION)


_MCP_MANIFEST = json.loads((BASE_DIR / "sdks" / "mcp_manifest.json").read_text())
_MANIFEST_BY_NAME = {t["name"]: t for t in _MCP_MANIFEST["tools"]}

_MCP_TOOL_TABLE = [
    {"name": "rl_verify_counterparty", "method": "POST", "path": "/v1/counterparty/verify", "body": True},
    {"name": "rl_verify_receipt", "method": "POST", "path": "/v1/receipts/verify", "body": True},
    {"name": "rl_sanctions_check", "method": "POST", "path": "/v1/sanctions/screen", "body": True},
    {"name": "rl_vat_iban_check", "method": "POST", "path": "/v1/entities/vat-iban", "body": True},
    {"name": "rl_website_trust", "method": "POST", "path": "/v1/trust", "body": True},
    {"name": "rl_website_trust_compare", "method": "POST", "path": "/v1/trust/compare", "body": True},
]

def _mcp_handler(tool, args, caller_key):
    filled = {k: v for k, v in (args or {}).items()}
    path = format_tool_path(tool["path"], filled)
    payload = filled if tool["body"] is True else None
    out = _proxy(f"http://127.0.0.1:{_MCP_PORT}", path, token=caller_key, payload=payload)
    return out.get("data", out) if isinstance(out, dict) else out

def _account_status_handler(arguments, caller_key):
    rec = monthly_quota.receipt(
        arguments, caller_key, _verified_keys, TIERS,
        effective_tier=lambda key: _paid_access.quota_tier(_conn, key),
    )
    tier = rec.get("tier", "free")
    rec["batch_limit"] = _BATCH_LIMITS.get(tier, 3)
    rec["signed_receipt_mode"] = "production" if tier in _PAID_TIERS else "trial"
    rec["upgrade_url"] = "https://global-transit-authority.org/#pricing"
    return rec

_build_tools = []
for t in _MCP_TOOL_TABLE:
    spec = _MANIFEST_BY_NAME[t["name"]]
    _build_tools.append({
        "name": t["name"],
        "description": spec["description"],
        "inputSchema": spec["inputSchema"],
        "caller_bound": True,
        "handler": (lambda arguments, caller_key, t=t: _mcp_handler(t, arguments, caller_key)),
    })

_acct_spec = _MANIFEST_BY_NAME["rl_account_status"]
_build_tools.append({
    "name": "rl_account_status",
    "description": _acct_spec["description"],
    "inputSchema": _acct_spec["inputSchema"],
    "caller_bound": True,
    "handler": _account_status_handler,
})

_KEY_SIGNUP_HELP = email_signup_help(_MCP_MANIFEST["server"]["auth"]["free_key_signup"])
_PORTFOLIO_STATS = PortfolioStats(DB_PATH, "registrylens", lookup_key)
app.include_router(_PORTFOLIO_STATS.router())
app.include_router(build_mcp_router(
    _MCP_NAME, _MCP_VER, _MCP_DESC, _MCP_PORT, _build_tools,
    manifest=_MCP_MANIFEST, signup_help=_KEY_SIGNUP_HELP,
    lookup_key=lookup_key, portfolio_stats=_PORTFOLIO_STATS,
))



# ---- ownership proof files (Grok/Glama, static per Atlas) ----
_GLAMA_JSON = '{"$schema":"https://glama.ai/mcp/schemas/connector.json","claim":"glama_claim_Q6AAcY25nPulVnvCOiu3KagUTXl2RU4E"}'
_REGISTRY_AUTH = 'v=MCPv1; k=ed25519; p=szSrPH2q/K+rmyldoe9VweewFoEVPQvZ5yvS05NL8mg='

@app.get("/.well-known/glama.json", include_in_schema=False)
def _glama_json():
    return Response(content=_GLAMA_JSON, media_type="application/json")

@app.get("/.well-known/mcp-registry-auth", include_in_schema=False)
def _registry_auth():
    return Response(content=_REGISTRY_AUTH + "\n", media_type="text/plain")
# ---- SEO: sitemap.xml + robots.txt (shared module) ----
import sys as _sse
_sse.path.insert(0, str(_RUNTIME))
from _shared_mirror.public_utility import Observations, domain_name, mount_public_utilities
from _shared_mirror.registration_record import rdap_not_found, rdap_record
from _shared_mirror.registry_tools import REGISTRATION_PAGE, public_registration, registration_observation

_public_observations = Observations(parallel=2)
_agent_observations = Observations(parallel=3)


async def _read_registration(domain):
    return await registration_observation(domain, rdap_lookup, _agent_observations)


async def _read_renewal_registration(domain):
    return await renewal_rdap.observation(domain, _read_registration, _agent_observations)


async def _read_public_registration(domain):
    return await registration_observation(domain, rdap_lookup, _public_observations)


async def _public_registration(domain, body):
    return public_registration(await _read_public_registration(domain))


_public_pages = {
    "/domain-age-checker": {**REGISTRATION_PAGE, "read": _public_registration},
}
from _shared_mirror.public_utility import json_object
from _shared_mirror.trust_checks import TRUST_PAGE, public_address, website_evidence

_trust_observations = Observations(capacity=64, parallel=2)
_trust_agent_observations = Observations(capacity=64, parallel=3)


async def _read_trust(domain, body, *, agent=False):
    observations = _trust_agent_observations if agent else _trust_observations
    registration = _read_registration if agent else _read_public_registration
    return await observations.get(("trust", domain),
        lambda: website_evidence(domain, registration, wayback_history), ttl=300)


@app.post("/v1/trust")
async def trust_evidence(request: Request, auth: dict = Depends(auth_dep)):
    body = await json_object(request)
    try:
        result = await _read_trust(domain_name(body.get("domain")), body, agent=True)
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    request.state.rl_key = auth
    return ok(result)


_public_pages["/website-trust-checker"] = {**TRUST_PAGE, "read": _read_trust}

_public_paths = mount_public_utilities(
    app, origin="https://global-transit-authority.org", brand="RegistryLens",
    contact="support@global-transit-authority.org", static=STATIC, pages=_public_pages,
)

from _shared_mirror.seo import mount_seo_routes as _msr, audit_pages as _audp
from content_routes import ContentPaths, content_router
_SEO_INFO = _msr(app, 'registrylens', extra_paths=ContentPaths(STATIC, _public_paths))
app.include_router(content_router(STATIC))


from _shared_mirror.public_utility import PublicBudget

# Bound authenticated work before parsing. Existing metering applies only to successful results.
_entity_budget = PublicBudget()
_sdn_snapshots = Observations(capacity=1,parallel=1)


@app.post("/v1/entities/vat-iban",description=vat_iban.DESCRIPTION,
          openapi_extra={"requestBody":{"required":True,"content":{"application/json":{"schema":vat_iban.SCHEMA}}}})
async def vat_iban_evidence(request: Request, auth: dict = Depends(auth_dep)):
    _entity_budget.spend(auth["key_hash"])
    body = await json_object(request)
    try:
        result = await vat_iban.check(body)
    except ValueError as error:
        raise HTTPException(400,detail=str(error)) from None
    request.state.rl_key = auth
    return ok(result)


@app.post("/v1/entities/ofac-sdn",description=ofac_sdn.DESCRIPTION,
          openapi_extra={"requestBody":{"required":True,"content":{"application/json":{"schema":ofac_sdn.SCHEMA}}}})
async def ofac_name_evidence(request: Request, auth: dict = Depends(auth_dep)):
    _entity_budget.spend(auth["key_hash"])
    body = await json_object(request)
    try:
        name = ofac_sdn.request_name(body)
    except ValueError as error:
        raise HTTPException(400,detail=str(error)) from None
    try:
        publication = await _sdn_snapshots.get("sdn",lambda:asyncio.to_thread(ofac_sdn.snapshot),ttl=3600)
    except ofac_sdn.SourceUnavailable:
        result = {"status":"unavailable","source":"OFAC SDN","source_url":ofac_sdn.SOURCE,"matches":None}
    else:
        result = ofac_sdn.lookup(name,publication)
    request.state.rl_key = auth
    return ok(result)


# The rate cap bounds authenticated work. Successful-call metering is separate.
_trust_compare_budget = PublicBudget()


@app.post("/v1/trust/compare",description=trust_compare.DESCRIPTION,
          openapi_extra={"requestBody":{"required":True,"content":{"application/json":{"schema":trust_compare.SCHEMA}}}})
async def compare_trust_evidence(request: Request, auth: dict = Depends(auth_dep)):
    _trust_compare_budget.spend(auth["key_hash"])
    try:
        body = await json_object(request,max_bytes=trust_compare.MAX_BODY_BYTES)
        result = trust_compare.compare(body)
    except RecursionError:
        raise HTTPException(400,detail="Send two website trust receipt objects.") from None
    except ValueError as error:
        raise HTTPException(400,detail=str(error)) from None
    request.state.rl_key = auth
    return ok(result)


_renewal_budget = PublicBudget()


@app.post("/v1/domains/renewal-queue", description=renewal_queue.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": renewal_queue.SCHEMA}}}})
async def domain_renewal_queue(request: Request, auth: dict = Depends(auth_dep)):
    body = await json_object(request, max_bytes=4096)
    try:
        domains, horizon = renewal_queue.request_values(body)
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    _renewal_budget.spend(auth["key_hash"])
    result = await renewal_queue.review(domains, horizon, _read_renewal_registration)
    request.state.rl_key = auth
    return ok(result)


openapi_polish.polish_openapi(app, server_url="https://global-transit-authority.org", title="RegistryLens Counterparty & KYB Firewall API", version="2.0.0", public_v1_paths=("/v1/receipts/verify",))
