"""RegistryLens — Domain registration intelligence API (WHOIS/RDAP + Wayback history + drops).
Skeleton cloned from OnChain Watch. Data: RDAP (verisign/rfc), Wayback CDX, DNS-over-HTTPS.
"""
from __future__ import annotations

import asyncio, hashlib, json, os, re, secrets, socket as _sock_mod, sqlite3, threading, time
import urllib.error, urllib.parse, urllib.request
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, HTMLResponse, JSONResponse, RedirectResponse, PlainTextResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

# Force IPv4 for outbound sockets (VPS has flaky IPv6 resolution)
_orig_gai = _sock_mod.getaddrinfo
def _ipv4_only(host, port, family=0, type=0, proto=0, flags=0):
    return _orig_gai(host, port, _sock_mod.AF_INET, type, proto, flags)
_sock_mod.getaddrinfo = _ipv4_only

BASE_DIR = Path(__file__).resolve().parents[1]
DB_PATH = os.environ.get("RL_DB_PATH", str(BASE_DIR / "data" / "registrylens.db"))
ADMIN_USER = "rladmin"; ADMIN_PASS = os.environ.get("RL_ADMIN_PASS", "RegLens-adm1n-2026")
UA = {"User-Agent": "Mozilla/5.0 (compatible; RegistryLens/1.0; +https://global-transit-authority.org)"}

app = FastAPI(title="RegistryLens API", version="1.0.0", docs_url=None)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET", "POST"], allow_headers=["*"])


# ---- branding ----
import sys as _sb
_sb.path.insert(0, "/home/hermes/apps/_shared")
from branding import mount_brand_routes
mount_brand_routes(app, 'registrylens')

TIERS = {"free": {"monthly_quota": 30}, "scout": {"monthly_quota": 500}, "hunter": {"monthly_quota": 3000}}
TIER_PRICES_EUR = {"scout": 29, "hunter": 79}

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
        if not (isinstance(val, dict) and val.get("registration_status") == "unknown"):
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
    from http.client import HTTPException as HTTPClientError
    try:
        j = json.loads(http_get(_RDAP_BOOT + domain, timeout=25))
    except urllib.error.HTTPError as e:
        upstream_host = urllib.parse.urlsplit(e.geturl()).hostname
        bootstrap_host = urllib.parse.urlsplit(_RDAP_BOOT).hostname
        if e.code == 404 and upstream_host and upstream_host != bootstrap_host:
            return {"domain": domain, "registered": False, "registration_status": "not_found", "available_hint": True}
        return {"domain": domain, "registered": None, "registration_status": "unknown", "error": f"rdap_http_{e.code}"}
    except (OSError, ValueError, HTTPClientError):
        return {"domain": domain, "registered": None, "registration_status": "unknown", "error": "rdap_unavailable"}
    if not isinstance(j, dict) or j.get("objectClassName") != "domain":
        return {"domain": domain, "registered": None, "registration_status": "unknown", "error": "rdap_invalid_response"}
    return rdap_record(domain, j)

def dns_posture(domain: str) -> dict:
    """A/MX/NS + SPF via Cloudflare DoH — cheap liveness check."""
    recs = {}
    for rtype in ("A", "MX", "NS", "TXT"):
        try:
            q = urllib.parse.quote(domain)
            j = json.loads(http_get(f"https://cloudflare-dns.com/dns-query?name={q}&type={rtype}",
                                    timeout=15, headers={"Accept": "application/dns-json"}))
            ans = j.get("Answer") or []
            vals = [a.get("data", "") for a in ans if a.get("type") in
                    ({"A": 1, "MX": 15, "NS": 2, "TXT": 16}[rtype],)]
            recs[rtype] = vals[:6]
        except Exception:
            recs[rtype] = []
    spf = next((t for t in recs["TXT"] if t.lower().startswith("v=spf1")), None)
    has_mx = bool(recs["MX"])
    parked_signals = [t for t in recs["TXT"] if "parking" in t.lower() or "sedo" in t.lower() or "afternic" in t.lower()]
    return {"mx": has_mx, "mx_hosts": [m.split()[-1] for m in recs["MX"]][:4],
            "spf": spf, "has_website": bool(recs["A"]),
            "parked_signals": parked_signals[:2]}

def wayback_history(domain: str) -> dict:
    """Bounded Wayback CDX sample grouped by month."""
    try:
        url = (f"https://web.archive.org/cdx/search/cdx?url={domain}&output=json&fl=timestamp"
               "&collapse=timestamp:6&limit=200")
        rows = json.loads(http_get(url, timeout=30))
        ts = [r[0] for r in rows[1:]]
        if not ts: return {"snapshots": 0, "sample_limit": 200, "sample_limit_reached": False}
        years = sorted({int(t[:4]) for t in ts})
        first, last = ts[0], ts[-1]
        gaps = []
        for a, b in zip(years, years[1:]):
            if b - a > 2: gaps.append({"from": a, "to": b})
        return {"snapshots_yearly_sample": len(ts), "first_seen_year": years[0],
                "last_seen_year": years[-1], "sample_first_year": years[0],
                "sample_last_year": years[-1], "sample_limit": 200, "sample_limit_reached": len(ts) >= 200,
                "years_active": len(years),
                "year_span": years[-1] - years[0] + 1, "coverage_gaps_over_2yrs": gaps[:5],
                "history_score": min(100, len(years) * 8)}
    except Exception as e:
        return {"error": str(e)[:120]}

def domain_score(domain: str) -> dict:
    """Composite aged-domain score: RDAP age + Wayback continuity + liveness. Not backlink data."""
    w = rdap_lookup(domain)
    if w["registered"] is not True:
        return w
    wb = wayback_history(domain)
    dp = dns_posture(domain)
    age_y = w.get("age_years") or 0
    hist = wb.get("history_score", 0) if "error" not in wb else 0
    score = min(100, int(age_y * 4 + hist * 0.4 + (8 if dp["has_website"] else 0) + (6 if dp["mx"] else 0)))
    exp = w.get("days_until_expiry")
    flags = []
    if age_y >= 5: flags.append("aged_5y_plus")
    if (exp is not None) and exp < 60: flags.append("expiring_soon")
    if dp["parked_signals"]: flags.append("parked")
    if not dp["has_website"]: flags.append("no_site_live")
    if wb.get("coverage_gaps_over_2yrs"): flags.append("history_gap")
    return {"domain": domain, "composite_score": score, "registered": True, "registration_status": "registered",
            "components": {"age_years": age_y, "wayback_continuity": hist,
                            "website_live": dp["has_website"], "mail_setup": dp["mx"]},
            "flags": flags, "registrar": w.get("registrar"),
            "expires_utc": w.get("expires_utc"), "days_until_expiry": exp,
            "interpretation": ("strong candidate" if score >= 60 else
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
        """)
migrate()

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
    return _conn().execute("SELECT key_hash,tier,active FROM api_keys WHERE key_hash=?", (_h(raw),)).fetchone()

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

async def auth_dep(authorization: str | None = Header(default=None)):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, detail={"error": "missing_api_key",
            "free_key": "POST /keys/self-serve with {\"email\":\"...\"}"})
    row = lookup_key(authorization.split(None, 1)[1].strip())
    if row is None: raise HTTPException(401, detail={"error": "invalid_api_key"})
    if not row["active"]: raise HTTPException(403, detail={"error": "key_disabled"})
    if remaining(row["tier"], row["key_hash"]) <= 0:
        raise HTTPException(429, detail={"error": "quota_exceeded",
            "upgrade": "https://global-transit-authority.org/#pricing"})
    return row

@app.middleware("http")
async def meter_mw(request, call_next):
    resp = await call_next(request)
    kr = getattr(request.state, "rl_key", None)
    if kr is not None:
        with _LOCK, _conn() as c:
            c.execute("INSERT INTO usage_month VALUES(?,?,1) ON CONFLICT(month,key_hash) DO UPDATE SET calls=calls+1",
                      (_month(), kr["key_hash"]))
        resp.headers["X-QuotaRemaining"] = str(max(0, remaining(kr["tier"], kr["key_hash"])))
    return resp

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
def health(): return ok({"status": "up", "service": "RegistryLens", "version": "1.0.0"})

@app.get("/v1/domains/lookup")
async def ep_lookup(request: Request, d: str, auth: dict = Depends(auth_dep)):
    try:
        domain = domain_name(d)
    except ValueError:
        raise HTTPException(400, detail={"error": "invalid_domain"}) from None
    result = await _read_registration(domain)
    request.state.rl_key = auth
    return ok(result, source="RDAP")

@app.get("/v1/domains/history")
async def ep_history(request: Request, d: str, auth: dict = Depends(auth_dep)):
    request.state.rl_key = auth
    data = await cached(f"wb:{d}", 3600, lambda: asyncio.to_thread(wayback_history, d.strip().lower()))
    return ok(data, source="Internet Archive CDX")

@app.get("/v1/domains/posture")
async def ep_posture(request: Request, d: str, auth: dict = Depends(auth_dep)):
    request.state.rl_key = auth
    data = await cached(f"dns:{d}", 900, lambda: asyncio.to_thread(dns_posture, d.strip().lower()))
    return ok(data, source="Cloudflare DoH")

@app.get("/v1/domains/score")
async def ep_score(request: Request, d: str, auth: dict = Depends(auth_dep)):
    request.state.rl_key = auth
    d = d.strip().lower()
    tier_max = {"free": 2, "scout": 5, "hunter": 15}[auth["tier"]]  # per-request batch cap not used; single domain
    data = await cached(f"score:{d}", 1800, lambda: asyncio.to_thread(domain_score, d))
    return ok(data, source="RegistryLens composite")

@app.post("/v1/domains/score-batch")
async def ep_score_batch(request: Request, auth: dict = Depends(auth_dep)):
    """Batch score — hunter tier up to 25 domains per call."""
    request.state.rl_key = auth
    body = await request.json()
    domains = [x.strip().lower() for x in (body.get("domains") or []) if isinstance(x, str)][: (25 if auth["tier"] != "free" else 3)]
    if not domains: raise HTTPException(400, detail={"error": "need 'domains': [...] (3 free / 25 paid)"})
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
    results = []
    for r in rows:
        w = await cached(f"rdap:{r['domain']}", 900, lambda dm=r["domain"]: asyncio.to_thread(rdap_lookup, dm))
        dle = w.get("days_until_expiry")
        results.append({"domain": r["domain"], "days_until_expiry": dle,
                        "due": bool(dle is not None and dle <= r["notify_days"])})
    return ok({"checked": len(results), "due": [x for x in results if x["due"]], "all": results})

@app.post("/keys/self-serve")
async def self_serve(request: Request):
    _selfserve_ip_guard(request, conn() if callable(conn) else conn)
    try: body = await request.json()
    except Exception: body = {}
    email = (body.get("email") or "").strip().lower()
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        raise HTTPException(400, detail={"error": "invalid_email"})
    key = issue_key(tier="free", label=f"self-serve:{email}", email=email)
    record_inv(source="comp", ext=f"free:{email}", tier="free", email=email)
    return {"ok": True, "data": {"api_key": key, "tier": "free", "quota": 30,
            "docs": "https://global-transit-authority.org/docs"}}

@app.post("/checkout/{tier}")
async def checkout(tier: str):
    import httpx as _hx
    amt = TIER_PRICES_EUR.get(tier)
    if not amt: raise HTTPException(404, detail={"error": "unknown_tier", "valid": list(TIER_PRICES_EUR)})
    names = {"scout": ("RegistryLens Scout", "500 lookups/mo — RDAP, Wayback history, scores, expiry watches"),
             "hunter": ("RegistryLens Hunter", "3,000 calls/mo — batch scoring (25/call), full history, priority")}
    sk = os.environ.get("STRIPE_SECRET_KEY", "")
    form = {"mode": "subscription",
        "success_url": "https://global-transit-authority.org/thanks?session_id={CHECKOUT_SESSION_ID}",
        "cancel_url": "https://global-transit-authority.org/",
        "client_reference_id": tier,
        "line_items[0][quantity]": "1",
        "line_items[0][price_data][currency]": "eur",
        "line_items[0][price_data][unit_amount]": str(amt * 100),
        "line_items[0][price_data][recurring][interval]": "month",
        "line_items[0][price_data][product_data][name]": names[tier][0],
        "line_items[0][price_data][product_data][description]": names[tier][1]}
    async with _hx.AsyncClient(timeout=30) as cli:
        r = await cli.post("https://api.stripe.com/v1/checkout/sessions", data=form,
                           headers={"Authorization": f"Bearer {sk}"})
    if r.status_code >= 400: raise HTTPException(502, detail={"error": "stripe_error", "body": r.text[:200]})
    ss = r.json()
    return {"ok": True, "data": {"checkout_url": ss["url"], "session_id": ss["id"], "tier": tier, "price_eur": amt}}

@app.get("/pay/{tier}", include_in_schema=False)
async def pay_redirect(tier: str):
    j = await checkout(tier)
    return RedirectResponse(j["data"]["checkout_url"], status_code=303)

@app.get("/thanks", response_class=HTMLResponse)
async def thanks(request: Request, session_id: str = ""):
    sk = os.environ.get("STRIPE_SECRET_KEY", "")
    if session_id and sk:
        import httpx as _hx
        async with _hx.AsyncClient(timeout=30) as cli:
            r = await cli.get(f"https://api.stripe.com/v1/checkout/sessions/{session_id}",
                              headers={"Authorization": f"Bearer {sk}"})
        if r.status_code == 200:
            sess = r.json()
            if sess.get("payment_status") == "paid":
                email = (sess.get("customer_details") or {}).get("email", "")
                tier = sess.get("client_reference_id", "scout")
                key = issue_key(tier=tier, label=f"stripe:{sess['id']}", email=email)
                record_inv(source="stripe", ext=sess["id"], tier=tier, email=email, payload={"_issued_key": key})
                return (f"<h2>Welcome to RegistryLens!</h2><p>Tier: <b>{_htmlesc.escape(tier)}</b></p>"
                        f"<p>Your API key:</p><pre style='font-size:18px'>{_htmlesc.escape(key)}</pre>"
                        f"<p><a href='/docs'>API docs →</a></p>")
    return "<h2>Thanks!</h2><p>Key delivery in progress. Issues: support@global-transit-authority.org</p>"

@app.post("/webhooks/stripe")
async def stripe_webhook(request: Request):
    import hashlib, hmac as _hm
    payload = await request.body()
    sig = request.headers.get("Stripe-Signature", "")
    secret = os.environ.get("RL_STRIPE_WEBHOOK_SECRET", "")
    if secret and sig:
        parts = dict(p.split("=", 1) for p in sig.split(",") if "=" in p)
        calc = _hm.new(secret.encode(), f"{parts.get('t','')}.".encode() + payload, hashlib.sha256).hexdigest()
        if not _hm.compare_digest(calc, parts.get("v1", "")):
            return JSONResponse(status_code=400, content={"ok": False, "error": "bad_signature"})
    try: ev = json.loads(payload)
    except Exception: return JSONResponse(status_code=400, content={"ok": False, "error": "bad_json"})
    et = ev.get("type", ""); ob = (ev.get("data") or {}).get("object") or {}
    if et == "checkout.session.completed" and ob.get("payment_status") == "paid":
        ext = ob.get("id", "")
        if not invoice_seen(ext):
            email = (ob.get("customer_details") or {}).get("email", "")
            tier = ob.get("client_reference_id", "scout")
            key = issue_key(tier=tier, label=f"stripe:{ext}", email=email)
            record_inv(source="stripe", ext=ext, tier=tier, email=email, payload={"_issued_key": key})
            print(f"[billing] RegistryLens PAID {tier} by {email}", flush=True)
    return {"ok": True, "data": {"received": et}}

@app.get("/admin/stats", include_in_schema=False)
async def admin_stats(creds: HTTPBasicCredentials | None = Depends(HTTPBasic(auto_error=False))):
    if creds is None or not (creds.username == ADMIN_USER and creds.password == ADMIN_PASS):
        raise HTTPException(401, headers={"WWW-Authenticate": "Basic realm=rl-admin"})
    with _conn() as c:
        return ok({"paid": c.execute("SELECT COUNT(*) c FROM invoices WHERE source='stripe'").fetchone()["c"],
                   "keys": c.execute("SELECT COUNT(*) c FROM api_keys WHERE active=1").fetchone()["c"],
                   "watches": c.execute("SELECT COUNT(*) c FROM owned_expiry_watches").fetchone()["c"]})

@app.get("/bundle", response_class=HTMLResponse, include_in_schema=False)
def bundle_page(): return (STATIC / "bundle.html").read_text()


STATIC = BASE_DIR / "static"

@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def home(): return (STATIC / "rl_home.html").read_text()

@app.get("/docs", response_class=HTMLResponse)
def docs(): return (STATIC / "rl_docs.html").read_text()



# ---- MCP streamable-HTTP transport (/mcp and /v1/mcp) ----
import sys as _sys
_sys.path.insert(0, "/home/hermes/apps/_shared")
from mcp_transport import build_mcp_router, _proxy, format_tool_path


_MCP_PORT = 8806
_MCP_NAME, _MCP_VER, _MCP_DESC = ('registry-lens', '1.5.0', 'Domain registration, website trust and evidence comparison, EU VAT and IBAN checks, and OFAC SDN name evidence. Registrar renewal queue.')

from _shared_mirror import vat_iban, ofac_sdn, trust_compare

from _shared_mirror import renewal_queue

_MCP_TOOL_TABLE = [
    {"name": "rl_renewal_queue", "description": renewal_queue.DESCRIPTION, "method": "POST",
     "path": "/v1/domains/renewal-queue", "schema": renewal_queue.SCHEMA, "body": True},
    {"name": 'rl_lookup', "description": 'RDAP: registrar, dates, age, nameservers', "method": 'GET', "path": '/v1/domains/lookup?d={domain}',
     "schema": {'type': 'object', 'properties': {'domain': {'type': 'string'}}, 'required': ['domain']}, "body": None},
    {"name": 'rl_history', "description": 'Wayback continuity summary', "method": 'GET', "path": '/v1/domains/history?d={domain}',
     "schema": {'type': 'object', 'properties': {'domain': {'type': 'string'}}, 'required': ['domain']}, "body": None},
    {"name": 'rl_score', "description": 'Composite aged-domain score 0-100', "method": 'GET', "path": '/v1/domains/score?d={domain}',
     "schema": {'type': 'object', 'properties': {'domain': {'type': 'string'}}, 'required': ['domain']}, "body": None},
    {"name": 'rl_score_batch', "description": 'Rank domains best-first (up to 3 on free plans or 25 on paid plans)', "method": 'POST', "path": '/v1/domains/score-batch',
     "schema": {'type': 'object', 'properties': {'domains': {'type': 'array', 'items': {'type': 'string'}}}, 'required': ['domains']}, "body": {'domains': '{domains}'}},
    {'name': 'rl_website_trust', 'description': 'Get public registration, archive, DNS and HTTPS certificate evidence for a domain.', 'method': 'POST', 'path': '/v1/trust', 'schema': {'type': 'object', 'required': ['domain'], 'properties': {'domain': {'type': 'string'}}}, 'body': True},
    {"name":"rl_vat_iban_check","description":vat_iban.DESCRIPTION,"method":"POST",
     "path":"/v1/entities/vat-iban","schema":vat_iban.SCHEMA,"body":True},
    {"name":"rl_ofac_name_check","description":ofac_sdn.DESCRIPTION,"method":"POST",
     "path":"/v1/entities/ofac-sdn","schema":ofac_sdn.SCHEMA,"body":True},
    {"name":"rl_website_trust_compare","description":trust_compare.DESCRIPTION,"method":"POST",
     "path":"/v1/trust/compare","schema":trust_compare.SCHEMA,"body":True},
]

def _mcp_handler(tool, args, caller_key):
    props = (tool.get("schema") or {}).get("properties", {})
    filled = {k: v for k, v in args.items()}
    for k, spec_ in props.items():
        if k not in filled and isinstance(spec_, dict) and "default" in spec_:
            filled[k] = spec_["default"]
    path = format_tool_path(tool["path"], filled)
    payload = None
    if tool["name"] == "rl_score_batch":
        domains = filled.get("domains")
        if not isinstance(domains, list) or not domains or not all(isinstance(domain, str) for domain in domains):
            raise ValueError("domains must be a non-empty array of strings")
        payload = {"domains": domains}
    elif tool["name"] == "rl_website_trust":
        payload = {"domain": filled.get("domain")}
    elif tool["body"] is True:
        payload = filled
    out = _proxy(f"http://127.0.0.1:{_MCP_PORT}", path, token=caller_key, payload=payload)
    return out.get("data", out) if isinstance(out, dict) else out

_build_tools = [{"name": t["name"], "description": t["description"], "inputSchema": t["schema"],
                 "caller_bound": True, "handler": (lambda arguments, caller_key, t=t: _mcp_handler(t, arguments, caller_key))} for t in _MCP_TOOL_TABLE]
app.include_router(build_mcp_router(
    _MCP_NAME, _MCP_VER, _MCP_DESC, _MCP_PORT, _build_tools,
    manifest=json.loads((BASE_DIR / "sdks" / "mcp_manifest.json").read_text()),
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
_sse.path.insert(0, "/home/hermes/apps/_shared")
from _shared_mirror.public_utility import Observations, domain_name, mount_public_utilities
from _shared_mirror.registration_record import rdap_record
from _shared_mirror.registry_tools import REGISTRATION_PAGE, public_registration, registration_observation

_public_observations = Observations(parallel=2)
_agent_observations = Observations(parallel=3)


async def _read_registration(domain):
    return await registration_observation(domain, rdap_lookup, _agent_observations)


async def _read_public_registration(domain):
    return await registration_observation(domain, rdap_lookup, _public_observations)


async def _public_registration(domain, body):
    return public_registration(await _read_public_registration(domain))


_public_pages = {
    "/domain-age-checker": {**REGISTRATION_PAGE, "read": _public_registration},
}
from _shared_mirror.public_utility import json_object
from _shared_mirror.trust_checks import TRUST_PAGE, website_evidence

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
_SEO_INFO = _msr(app, 'registrylens', extra_paths=_public_paths)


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
    result = await renewal_queue.review(domains, horizon, _read_registration)
    request.state.rl_key = auth
    return ok(result)
