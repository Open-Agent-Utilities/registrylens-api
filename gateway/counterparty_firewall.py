"""RegistryLens v2.0.0 Pre-Payment Counterparty & KYB Firewall Engine.

Combines RDAP age/lifecycle, DNS/SPF/DMARC + SSRF-safe TLS, Wayback hijack
detection, BEC lookalike/homoglyph detection against known_vendors, EU VIES VAT
+ Swift IBAN r103 + country-mismatch/SEPA corridor analysis, GLEIF LEI lookup,
3-list sovereign sanctions screening (US OFAC SDN, UK FCDO, UN Security Council),
and Ed25519 cryptographically signed audit receipts.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import ipaddress
import re
import socket
import ssl
import unicodedata
from urllib.parse import quote

import httpx

import sanctions_index
import signing
from _shared_mirror import vat_iban
from _shared_mirror.public_utility import domain_name, utc_now

DISCLAIMER = (
    "Decision-support risk signal only, not legal, AML, or compliance advice; "
    "review sanctions hits manually."
)

LEI_RE = re.compile(r"^[A-Z0-9]{18}[0-9]{2}$")
GLEIF_BASE = "https://api.gleif.org/api/v1/lei-records"
DOH_URL = "https://cloudflare-dns.com/dns-query"

_CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u0458": "j", "\u04bb": "h",
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03b5": "e", "\u03b9": "i",
    "0": "o", "1": "l", "3": "e", "5": "s",
})

_CORP_SUFFIXES = frozenset({
    "ltd", "limited", "llc", "inc", "incorporated", "corp", "corporation", "co",
    "company", "gmbh", "ag", "kg", "ohg", "ug", "bv", "nv", "sa", "sas", "sarl",
    "srl", "spa", "sl", "plc", "lp", "llp", "ab", "as", "oy", "oyj", "aps",
    "uab", "mb", "ou", "sia", "sp", "zoo", "sro", "kft", "pte", "pty", "group",
    "holdings", "holding", "international", "intl", "europe", "eu", "uk", "us",
})

_SEPA_FINTECH_PREFIXES = (
    ("LT", "32500", "Revolut Bank UAB (SEPA cross-border fintech)"),
    ("BE", "967", "Wise Europe SA (SEPA cross-border fintech)"),
    ("BE", "905", "Wise Europe SA (SEPA cross-border fintech)"),
    ("IE", "990212", "Stripe Technology Europe / fintech corridor"),
    ("LU", "010", "Luxembourg cross-border payment institution"),
    ("NL", "ADYB", "Adyen N.V. (SEPA payment processor)"),
    ("NL", "BUNQ", "bunq B.V. (SEPA fintech bank)"),
    ("DE", "10011001", "N26 Bank (SEPA fintech bank)"),
    ("DE", "11010100", "Solaris SE (embedded fintech bank)"),
    ("DE", "20220800", "Banking Circle / fintech corridor"),
)

_LIFECYCLE_BLOCK_FLAGS = (
    "pending delete", "pendingdelete",
    "redemption period", "redemptionperiod",
    "client hold", "clienthold",
    "server hold", "serverhold",
)

_VAT_TO_ISO = {"EL": "GR", "XI": "GB"}

CRITICAL_GAPS = frozenset({
    "vies_unavailable",
    "gleif_unavailable",
    "rdap_unavailable",
    "sanctions_list_stale",
})

HARD_BLOCK_REASONS = frozenset({
    "sanctions_exact_match",
    "iban_invalid",
    "domain_lifecycle_alert",
    "bec_lookalike_vendor",
})


def _is_global_ip(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    if addr.version == 4 and addr in ipaddress.ip_network("100.64.0.0/10"):
        return False
    return addr.is_global and not (
        addr.is_private or addr.is_loopback or addr.is_link_local
        or addr.is_multicast or addr.is_reserved or addr.is_unspecified
    )


def _decode_domain_display(ascii_domain: str) -> str:
    try:
        return ascii_domain.encode("ascii").decode("idna")
    except Exception:
        return ascii_domain


def _skeleton(label: str) -> str:
    s = unicodedata.normalize("NFKD", label.casefold())
    s = "".join(ch for ch in s if not unicodedata.combining(ch))
    s = s.translate(_CONFUSABLES)
    s = s.replace("rn", "m").replace("vv", "w")
    return re.sub(r"[^a-z0-9]", "", s)


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    if abs(len(a) - len(b)) > 3:
        return 4
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _registrable_parts(dom: str) -> tuple[str, str]:
    parts = dom.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "gov", "ac") and len(parts[-1]) == 2:
        return parts[-3], ".".join(parts[-2:])
    if len(parts) >= 2:
        return parts[-2], parts[-1]
    return dom, ""


def _clean_vendor_entry(raw: str) -> str | None:
    if not isinstance(raw, str):
        return None
    s = raw.strip().lower()
    s = re.sub(r"^https?://", "", s)
    s = s.split("/", 1)[0].split(":", 1)[0].removeprefix("www.").strip(".")
    if not s or "." not in s or len(s) > 253:
        return None
    try:
        return domain_name(s)
    except ValueError:
        return None


def check_bec_lookalike(candidate_domain: str, known_vendors: list[str]) -> dict:
    """Detect typosquats, homoglyphs, TLD swaps, and hyphenated brand impersonation."""
    cleaned_vendors = []
    for v in known_vendors[:25]:
        c = _clean_vendor_entry(v)
        if c and c not in cleaned_vendors:
            cleaned_vendors.append(c)
    if not cleaned_vendors:
        return {"status": "not_checked", "known_vendor_count": 0, "matches": []}

    cand_display = _decode_domain_display(candidate_domain)
    cand_label, _ = _registrable_parts(cand_display)
    cand_ascii_label, cand_ascii_tld = _registrable_parts(candidate_domain)
    cand_skel = _skeleton(cand_label)

    exact = []
    suspicious = []
    for vendor in cleaned_vendors:
        if candidate_domain == vendor:
            exact.append(vendor)
            continue
        v_display = _decode_domain_display(vendor)
        v_label, v_tld = _registrable_parts(v_display)
        v_skel = _skeleton(v_label)

        reason = None
        if cand_skel == v_skel and cand_ascii_label != v_label:
            reason = "homoglyph_or_confusable_skeleton"
        elif cand_ascii_label == v_label and cand_ascii_tld != v_tld:
            reason = "tld_swap"
        elif len(v_skel) >= 4 and 1 <= _levenshtein(cand_skel, v_skel) <= (1 if len(v_skel) <= 5 else 2):
            reason = "typosquat_edit_distance"
        elif len(v_skel) >= 4 and (
            v_skel in cand_ascii_label.split("-")
            or cand_ascii_label.startswith(v_skel + "-")
            or cand_ascii_label.endswith("-" + v_skel)
            or (len(v_skel) >= 5 and v_skel in cand_skel and cand_skel != v_skel)
        ):
            reason = "brand_impersonation_compound"

        if reason:
            suspicious.append({
                "known_vendor": vendor,
                "candidate_domain": candidate_domain,
                "attack_type": reason,
            })

    if exact and not suspicious:
        return {"status": "matched_known_vendor", "known_vendor_count": len(cleaned_vendors), "exact_match": exact[0], "matches": []}
    if suspicious:
        return {"status": "lookalike_detected", "known_vendor_count": len(cleaned_vendors), "matches": suspicious[:5]}
    return {"status": "no_lookalike_match", "known_vendor_count": len(cleaned_vendors), "matches": []}


def _validate_lei_checksum(lei: str) -> bool:
    if not LEI_RE.fullmatch(lei):
        return False
    checksum = 0
    for ch in lei:
        checksum = (checksum * (10 if ch.isdigit() else 100) + int(ch, 36)) % 97
    return checksum == 1


async def _lookup_gleif(lei: str | None, legal_name: str | None) -> dict:
    if lei:
        norm_lei = lei.strip().upper()
        if not _validate_lei_checksum(norm_lei):
            return {"status": "invalid_lei_format", "lei": norm_lei, "source": "GLEIF"}
        try:
            async with httpx.AsyncClient(follow_redirects=False, timeout=1.8) as client:
                r = await client.get(
                    f"{GLEIF_BASE}/{norm_lei}",
                    headers={"Accept": "application/vnd.api+json", "User-Agent": "RegistryLens/2.0"},
                )
                if r.status_code == 404:
                    return {"status": "not_found", "lei": norm_lei, "source": "GLEIF"}
                r.raise_for_status()
                rec = r.json()["data"]
                attr = rec["attributes"]
                ent = attr["entity"]
                reg = attr["registration"]
                parent_rel = (rec.get("relationships") or {}).get("direct-parent", {}).get("links", {}).get("related")
                return {
                    "status": "found",
                    "source": "GLEIF",
                    "source_url": f"{GLEIF_BASE}/{norm_lei}",
                    "lei": norm_lei,
                    "legal_name": ent.get("legalName", {}).get("name"),
                    "jurisdiction": ent.get("jurisdiction"),
                    "entity_status": ent.get("status"),
                    "registration_status": reg.get("status"),
                    "next_renewal_utc": reg.get("nextRenewalDate"),
                    "has_direct_parent_link": bool(parent_rel),
                }
        except Exception:
            return {"status": "unavailable", "lei": norm_lei, "source": "GLEIF"}

    if legal_name:
        q = legal_name.strip()
        q_norm = sanctions_index.normalize_name(q)
        q_core = _core_tokens(q)
        try:
            async with httpx.AsyncClient(follow_redirects=False, timeout=1.8) as client:
                r = await client.get(
                    f"{GLEIF_BASE}?filter[entity.legalName]={quote(q)}&page[size]=10",
                    headers={"Accept": "application/vnd.api+json", "User-Agent": "RegistryLens/2.0"},
                )
                r.raise_for_status()
                items = r.json().get("data") or []
                if not items:
                    return {"status": "no_search_match", "source": "GLEIF", "query": q}
                ranked = []
                for it in items:
                    attr = it.get("attributes") or {}
                    ent = attr.get("entity") or {}
                    reg = attr.get("registration") or {}
                    lname = (ent.get("legalName") or {}).get("name") or ""
                    lnorm = sanctions_index.normalize_name(lname)
                    lcore = _core_tokens(lname)
                    exact = 1 if (lnorm == q_norm or (q_core and lcore == q_core)) else 0
                    overlap = (len(q_core & lcore) / len(q_core | lcore)) if (q_core and lcore) else 0.0
                    active_bonus = 1 if ent.get("status") == "ACTIVE" else 0
                    issued_bonus = 1 if reg.get("status") == "ISSUED" else 0
                    ranked.append(((exact, round(overlap, 3), active_bonus, issued_bonus), overlap, exact, it))
                ranked.sort(key=lambda x: x[0], reverse=True)
                _, best_overlap, is_exact, top = ranked[0]
                if not is_exact and best_overlap < 0.6:
                    return {"status": "no_exact_name_match", "source": "GLEIF", "query": q, "candidate_count": len(items)}
                attr = top["attributes"]
                ent = attr["entity"]
                reg = attr["registration"]
                return {
                    "status": "found_by_name",
                    "source": "GLEIF",
                    "lei": top.get("id"),
                    "legal_name": ent.get("legalName", {}).get("name"),
                    "jurisdiction": ent.get("jurisdiction"),
                    "entity_status": ent.get("status"),
                    "registration_status": reg.get("status"),
                    "exact_name_match": bool(is_exact),
                    "candidate_count": len(items),
                }
        except Exception:
            return {"status": "unavailable", "source": "GLEIF", "query": q}
    return {"status": "not_checked"}


async def _doh_query(client: httpx.AsyncClient, name: str, qtype: str) -> list[str] | None:
    try:
        r = await client.get(
            DOH_URL,
            params={"name": name, "type": qtype},
            headers={"Accept": "application/dns-json"},
        )
        r.raise_for_status()
        body = r.json()
        if body.get("Status") not in (0, 3):
            return None
        return [str(a.get("data", "")).strip('"') for a in (body.get("Answer") or []) if a.get("data")]
    except Exception:
        return None


def _tls_check_sync(domain: str, ip: str, timeout: float = 1.6) -> dict:
    if not _is_global_ip(ip):
        return {"status": "blocked_non_public_ip"}
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    ctx = ssl.create_default_context()
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, 443))
        with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
            cert = ssock.getpeercert()
            issuer_parts = dict(x[0] for x in cert.get("issuer", ()) if x)
            return {
                "status": "verified",
                "issuer": issuer_parts.get("organizationName") or issuer_parts.get("commonName"),
                "expires": cert.get("notAfter"),
                "tls_version": ssock.version(),
            }
    except ssl.SSLCertVerificationError as exc:
        return {"status": "certificate_unverified", "reason": str(exc)[:140]}
    except Exception:
        return {"status": "unknown"}
    finally:
        try:
            sock.close()
        except Exception:
            pass


async def _check_dns_and_tls(domain: str) -> dict:
    async with httpx.AsyncClient(follow_redirects=False, timeout=1.6) as client:
        a, aaaa, mx, txt, dmarc_txt = await asyncio.gather(
            _doh_query(client, domain, "A"),
            _doh_query(client, domain, "AAAA"),
            _doh_query(client, domain, "MX"),
            _doh_query(client, domain, "TXT"),
            _doh_query(client, f"_dmarc.{domain}", "TXT"),
        )
    raw_ips = [ip for ip in ((a or []) + (aaaa or [])) if ip]
    global_ips = [ip for ip in raw_ips if _is_global_ip(ip)]
    non_public_ips = [ip for ip in raw_ips if not _is_global_ip(ip)]

    spf_records = [t for t in (txt or []) if "v=spf1" in t.lower()]
    dmarc_records = [t for t in (dmarc_txt or []) if "v=dmarc1" in t.lower()]
    dmarc_policy = "missing"
    for rec in dmarc_records:
        m = re.search(r"\bp=([a-z]+)", rec.lower())
        if m:
            dmarc_policy = m.group(1)
            break

    tls_res = {"status": "not_checked"}
    if global_ips:
        try:
            tls_res = await asyncio.wait_for(
                asyncio.to_thread(_tls_check_sync, domain, global_ips[0], 1.5),
                timeout=1.8,
            )
        except asyncio.TimeoutError:
            tls_res = {"status": "unknown"}
    elif non_public_ips:
        tls_res = {"status": "blocked_non_public_ip"}

    return {
        "has_public_address": bool(global_ips),
        "public_address_count": len(global_ips),
        "non_public_address_blocked": bool(non_public_ips),
        "has_mx": bool(mx),
        "mx_count": len(mx or []),
        "has_spf": bool(spf_records),
        "dmarc_policy": dmarc_policy,
        "tls": tls_res,
    }


async def _check_vies_extended(raw_vat: str) -> dict:
    base = {"source": "European Commission VIES", "source_url": vat_iban.VIES}
    vat = raw_vat.replace(" ", "").upper() if raw_vat.isascii() else ""
    if not re.fullmatch(r"[A-Z]{2}[A-Z0-9]{2,14}", vat) or vat[:2] not in vat_iban.VAT_COUNTRIES:
        return {**base, "status": "invalid_input"}
    country, number = vat[:2], vat[2:]
    base["country"] = country
    try:
        async with httpx.AsyncClient(follow_redirects=False, timeout=2.4) as client:
            r = await client.post(
                vat_iban.VIES,
                json={"countryCode": country, "vatNumber": number},
                headers={"Accept": "application/json", "User-Agent": "RegistryLens/2.0"},
            )
            r.raise_for_status()
            payload = r.json()
        res = vat_iban.vat_result(payload, country, number)
        v_name = payload.get("name")
        v_addr = payload.get("address")
        if isinstance(v_name, str) and v_name.strip() and v_name.strip() != "---":
            res["registered_name"] = v_name.strip()
        if isinstance(v_addr, str) and v_addr.strip() and v_addr.strip() != "---":
            res["registered_address"] = " ".join(v_addr.split())
        return {**base, **res}
    except Exception:
        return {**base, "status": "unavailable"}


def _sepa_fintech_note(iban_raw: str) -> str | None:
    iban = iban_raw.replace(" ", "").upper()
    if len(iban) < 10:
        return None
    cc = iban[:2]
    bban = iban[4:]
    for country, prefix, note in _SEPA_FINTECH_PREFIXES:
        if cc == country and bban.startswith(prefix):
            return note
    return None


def _core_tokens(name: str) -> set[str]:
    norm = sanctions_index.normalize_name(name)
    return {t for t in norm.split() if len(t) >= 2 and t not in _CORP_SUFFIXES}


def _names_conflict(supplied: str, authoritative: str) -> bool:
    a = _core_tokens(supplied)
    b = _core_tokens(authoritative)
    if not a or not b:
        return False
    overlap = len(a & b) / min(len(a), len(b))
    return overlap < 0.4


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


async def verify_counterparty(
    body: dict,
    *,
    rdap_fn,
    wayback_fn,
    saved_known_vendors: list[str] | None = None,
    mode: str = "trial",
    sanctions_db=sanctions_index.DEFAULT_DB,
    signing_key_path=signing.DEFAULT_KEY_PATH,
) -> dict:
    if not isinstance(body, dict):
        raise ValueError("Request body must be a JSON object.")
    allowed_keys = {
        "domain", "legal_name", "vat", "iban", "lei",
        "claimed_country", "known_vendors", "include_signature",
    }
    extra = set(body) - allowed_keys
    if extra:
        raise ValueError(f"Unsupported fields: {', '.join(sorted(extra))}")

    raw_domain = body.get("domain")
    domain = domain_name(raw_domain) if raw_domain not in (None, "") else None

    legal_name = body.get("legal_name")
    if legal_name is not None:
        if not isinstance(legal_name, str) or len(legal_name.strip()) > 160:
            raise ValueError("legal_name must be text up to 160 characters.")
        legal_name = legal_name.strip() or None

    vat = body.get("vat")
    if vat is not None:
        if not isinstance(vat, str) or len(vat.strip()) > 32:
            raise ValueError("vat must be text up to 32 characters.")
        vat = vat.strip() or None

    iban = body.get("iban")
    if iban is not None:
        if not isinstance(iban, str) or len(iban.strip()) > 42:
            raise ValueError("iban must be text up to 42 characters.")
        iban = iban.strip() or None

    lei = body.get("lei")
    if lei is not None:
        if not isinstance(lei, str) or len(lei.strip()) > 24:
            raise ValueError("lei must be a 20-character ISO 17442 Legal Entity Identifier.")
        lei = lei.strip().upper() or None

    claimed_country = body.get("claimed_country")
    if claimed_country is not None:
        if not isinstance(claimed_country, str) or not re.fullmatch(r"[A-Za-z]{2}", claimed_country.strip()):
            raise ValueError("claimed_country must be a 2-letter ISO country code (e.g. DE, US, LT).")
        claimed_country = claimed_country.strip().upper()

    known_vendors_in = body.get("known_vendors") or []
    if not isinstance(known_vendors_in, list) or len(known_vendors_in) > 25 or not all(isinstance(x, str) for x in known_vendors_in):
        raise ValueError("known_vendors must be an array of up to 25 domain strings.")
    merged_vendors = list(known_vendors_in) + [v for v in (saved_known_vendors or []) if v not in known_vendors_in]

    include_signature = body.get("include_signature", True)
    if not isinstance(include_signature, bool):
        raise ValueError("include_signature must be a boolean.")

    if not any((domain, legal_name, vat, iban, lei)):
        raise ValueError("Supply at least one of: domain, legal_name, vat, iban, or lei.")

    async def _run_rdap():
        if not domain:
            return None
        try:
            return await asyncio.wait_for(rdap_fn(domain), timeout=1.8)
        except Exception:
            return {"registration_status": "unknown", "domain": domain}

    async def _run_wayback():
        if not domain:
            return None
        try:
            return await asyncio.wait_for(asyncio.to_thread(wayback_fn, domain), timeout=2.2)
        except Exception:
            return {"error": "archive_unavailable"}

    async def _run_dns_tls():
        if not domain:
            return None
        try:
            return await asyncio.wait_for(_check_dns_and_tls(domain), timeout=2.0)
        except Exception:
            return {"error": "dns_tls_unavailable"}

    async def _run_vies():
        if not vat:
            return None
        return await _check_vies_extended(vat)

    async def _run_gleif():
        if not (lei or legal_name):
            return None
        return await _lookup_gleif(lei, legal_name)

    rdap_res, wb_res, dns_res, vies_res, gleif_res = await asyncio.gather(
        _run_rdap(), _run_wayback(), _run_dns_tls(), _run_vies(), _run_gleif()
    )

    iban_res = vat_iban.iban_evidence(iban) if iban else None
    lookalike_res = (
        check_bec_lookalike(domain, merged_vendors)
        if domain
        else {"status": "not_checked", "known_vendor_count": len(merged_vendors), "matches": []}
    )

    names_to_screen = []
    for candidate in (
        legal_name,
        (vies_res or {}).get("registered_name"),
        (gleif_res or {}).get("legal_name"),
    ):
        if isinstance(candidate, str) and len(sanctions_index.normalize_name(candidate)) >= 2:
            if candidate not in names_to_screen:
                names_to_screen.append(candidate)

    sanctions_res = None
    if names_to_screen:
        best = None
        for nm in names_to_screen:
            sc = sanctions_index.screen_name(nm, db_path=sanctions_db)
            if (
                best is None
                or sc["status"] == "exact_match"
                or (sc["status"] == "possible_match" and best["status"] != "exact_match")
            ):
                best = sc
        sanctions_res = best

    risk_points = 0
    reasons: list[dict] = []
    evidence_gaps: list[str] = []

    def add_reason(code: str, points: int, severity: str, detail: str):
        nonlocal risk_points
        risk_points += points
        reasons.append({"code": code, "points": points, "severity": severity, "detail": detail})

    if domain and rdap_res:
        rstat = rdap_res.get("registration_status")
        if rstat == "unknown":
            evidence_gaps.append("rdap_unavailable")
        elif rstat == "not_found":
            add_reason("domain_not_registered", 55, "high", f"No current RDAP registration record found for {domain}.")
        else:
            flags_lower = [str(f).lower() for f in (rdap_res.get("status_flags") or [])]
            if any(any(bf in fl for bf in _LIFECYCLE_BLOCK_FLAGS) for fl in flags_lower):
                add_reason(
                    "domain_lifecycle_alert", 65, "critical",
                    f"RDAP status indicates deletion, redemption, or hold: {', '.join(rdap_res.get('status_flags') or [])}.",
                )
            age_days = rdap_res.get("age_days")
            if age_days is None and rdap_res.get("age_years") is not None:
                age_days = int(float(rdap_res["age_years"]) * 365.25)
            if isinstance(age_days, (int, float)):
                if age_days < 90:
                    add_reason("domain_newly_registered", 40, "high", f"Domain is only {int(age_days)} days old (< 90 days).")
                elif age_days < 365:
                    add_reason("domain_under_1_year", 15, "medium", f"Domain is {int(age_days)} days old (< 1 year).")

    if domain and dns_res:
        if dns_res.get("error"):
            evidence_gaps.append("dns_tls_unavailable")
        else:
            if dns_res.get("non_public_address_blocked"):
                add_reason("non_public_dns_address", 45, "high", "Domain resolved to a non-public/private IP address; TLS probe was blocked for safety.")
            if not dns_res.get("has_public_address") and not dns_res.get("has_mx"):
                add_reason("no_public_infrastructure", 20, "medium", "No public A/AAAA web address or MX mail records observed.")
            if not dns_res.get("has_spf"):
                add_reason("spf_missing", 10, "low", "No SPF TXT record observed for this domain.")
            if dns_res.get("dmarc_policy") in ("missing", "none"):
                add_reason("dmarc_missing_or_weak", 10, "low", f"DMARC policy is {dns_res.get('dmarc_policy')} (expected quarantine or reject for invoicing domains).")
            if (dns_res.get("tls") or {}).get("status") == "certificate_unverified":
                add_reason("tls_certificate_unverified", 30, "high", "HTTPS endpoint returned an unverified, expired, or mismatched TLS certificate.")

    hijack_signal = {"status": "not_checked"}
    if domain and wb_res:
        if wb_res.get("error"):
            evidence_gaps.append("wayback_unavailable")
            hijack_signal = {"status": "unavailable"}
        else:
            first_yr = wb_res.get("first_seen_year")
            last_yr = wb_res.get("last_seen_year")
            created_dt = _parse_iso_dt((rdap_res or {}).get("created_utc"))
            cur_year = datetime.now(timezone.utc).year
            if created_dt and isinstance(first_yr, int):
                first_dt = datetime(first_yr, 7, 1, tzinfo=timezone.utc)
                if (created_dt - first_dt).days > 180:
                    hijack_signal = {
                        "status": "dropped_and_reregistered",
                        "earliest_archive_year": first_yr,
                        "current_registration_utc": rdap_res.get("created_utc"),
                    }
                    add_reason(
                        "domain_dropped_and_reregistered", 45, "high",
                        f"Domain has Wayback archives from {first_yr} but was re-registered on {created_dt.date().isoformat()} (expired-domain hijack risk).",
                    )
            if hijack_signal["status"] == "not_checked" and wb_res.get("coverage_gaps_over_2yrs") and isinstance(last_yr, int) and last_yr >= cur_year - 1:
                hijack_signal = {
                    "status": "resurrection_gap",
                    "gaps": wb_res.get("coverage_gaps_over_2yrs"),
                }
                add_reason(
                    "wayback_resurrection_gap", 25, "medium",
                    "Domain had a >2-year archive gap followed by recent reappearance.",
                )
            if hijack_signal["status"] == "not_checked":
                hijack_signal = {"status": "consistent", "first_seen_year": first_yr, "last_seen_year": last_yr}

    if lookalike_res.get("status") == "lookalike_detected":
        top = lookalike_res["matches"][0]
        add_reason(
            "bec_lookalike_vendor", 65, "critical",
            f"Candidate domain {domain} closely mimics known vendor {top['known_vendor']} ({top['attack_type']}).",
        )

    corridor_note = None
    if iban_res:
        if iban_res.get("status") in ("invalid_format", "invalid_checksum"):
            add_reason("iban_invalid", 60, "critical", f"IBAN failed Swift r103 format or mod-97 checksum ({iban_res.get('status')}).")
        elif iban_res.get("status") == "unsupported_country":
            add_reason("iban_unsupported_country", 25, "medium", "IBAN country prefix is not in the Swift r103 registry.")
        else:
            corridor_note = _sepa_fintech_note(iban or "")
            if corridor_note:
                iban_res["sepa_fintech_corridor"] = corridor_note

    if vies_res:
        vstat = vies_res.get("status")
        if vstat == "invalid":
            add_reason("vat_invalid", 50, "high", "EU VIES confirmed this VAT number is not valid.")
        elif vstat == "invalid_input":
            add_reason("vat_invalid_format", 40, "high", "VAT number format or country prefix is invalid for EU VIES.")
        elif vstat == "unavailable":
            evidence_gaps.append("vies_unavailable")

    iban_cc = (iban_res or {}).get("country")
    vat_cc_raw = (vies_res or {}).get("country")
    vat_cc = _VAT_TO_ISO.get(vat_cc_raw, vat_cc_raw) if vat_cc_raw else None
    ref_cc = claimed_country or vat_cc
    country_mismatch = None
    if iban_cc and ref_cc and iban_cc != ref_cc:
        country_mismatch = {
            "iban_country": iban_cc,
            "reference_country": ref_cc,
            "reference_source": "claimed_country" if claimed_country else "vat_country",
            "sepa_fintech_corridor": corridor_note,
        }
        note_extra = (
            f" Detected SEPA fintech bank prefix ({corridor_note}); confirm out-of-band before releasing payment."
            if corridor_note
            else " Classic BEC wire-diversion indicator; confirm banking instructions out-of-band."
        )
        add_reason(
            "iban_country_mismatch", 30, "high",
            f"IBAN country ({iban_cc}) does not match expected country ({ref_cc}).{note_extra}",
        )

    if gleif_res:
        gstat = gleif_res.get("status")
        if gstat == "invalid_lei_format":
            add_reason("lei_invalid_format", 35, "high", "Supplied LEI failed ISO 17442 format or mod-97 checksum.")
        elif gstat == "not_found" and lei:
            add_reason("lei_not_found", 40, "high", f"LEI {lei} was not found in the GLEIF registry.")
        elif gstat == "unavailable" and lei:
            evidence_gaps.append("gleif_unavailable")
        elif gstat == "found":
            if gleif_res.get("entity_status") != "ACTIVE" or gleif_res.get("registration_status") in ("LAPSED", "RETIRED", "ANNULLED", "MERGED"):
                add_reason(
                    "lei_inactive_or_lapsed", 35, "high",
                    f"GLEIF entity status is {gleif_res.get('entity_status')} / registration {gleif_res.get('registration_status')}.",
                )
        elif gstat == "found_by_name":
            if gleif_res.get("entity_status") != "ACTIVE":
                add_reason(
                    "lei_inactive_or_lapsed", 35, "high",
                    f"GLEIF entity status for matched name is {gleif_res.get('entity_status')}.",
                )
            if legal_name and gleif_res.get("legal_name") and _names_conflict(legal_name, gleif_res["legal_name"]):
                add_reason(
                    "legal_name_mismatch", 25, "medium",
                    f"Supplied legal_name ({legal_name}) diverges from GLEIF record ({gleif_res['legal_name']}).",
                )

    if legal_name and (vies_res or {}).get("registered_name") and _names_conflict(legal_name, vies_res["registered_name"]):
        if not any(r["code"] == "legal_name_mismatch" for r in reasons):
            add_reason(
                "legal_name_mismatch", 25, "medium",
                f"Supplied legal_name ({legal_name}) diverges from VIES VAT record ({vies_res['registered_name']}).",
            )

    if sanctions_res:
        sstat = sanctions_res.get("status")
        if sanctions_res.get("stale_lists"):
            evidence_gaps.append("sanctions_list_stale")
        if sstat == "exact_match":
            top = sanctions_res["matches"][0]
            add_reason(
                "sanctions_exact_match", 100, "critical",
                f"Exact normalized match on {top['list_id']} ({top['primary_name']}). Mandatory human review required.",
            )
        elif sstat == "possible_match":
            top = sanctions_res["matches"][0]
            add_reason(
                "sanctions_possible_match", 45, "high",
                f"Possible token match on {top['list_id']} ({top['primary_name']}). Mandatory human review required.",
            )

    risk_score = min(100, risk_points)
    reason_codes = [r["code"] for r in reasons]
    critical_gaps_hit = [g for g in evidence_gaps if g in CRITICAL_GAPS]

    if any(c in HARD_BLOCK_REASONS for c in reason_codes) or risk_score >= 70:
        verdict = "BLOCK"
    elif (
        risk_score >= 30
        or critical_gaps_hit
        or "sanctions_possible_match" in reason_codes
        or "domain_dropped_and_reregistered" in reason_codes
        or "iban_country_mismatch" in reason_codes
    ):
        verdict = "REVIEW"
    else:
        verdict = "ALLOW"

    if critical_gaps_hit:
        confidence = "low"
    elif evidence_gaps:
        confidence = "medium"
    else:
        confidence = "high"

    clean_inputs = {
        k: v for k, v in {
            "domain": domain,
            "legal_name": legal_name,
            "vat": vat,
            "iban_country": iban_cc,
            "lei": lei,
            "claimed_country": claimed_country,
            "known_vendor_count": len(merged_vendors),
        }.items() if v is not None
    }

    assessment = {
        "verdict": verdict,
        "risk_score": risk_score,
        "confidence": confidence,
        "observed_utc": utc_now(),
        "ruleset_version": signing.RULESET_VERSION,
        "reason_codes": reason_codes,
        "reasons": reasons,
        "evidence_gaps": evidence_gaps,
        "checks": {
            "rdap": rdap_res,
            "dns_tls": dns_res,
            "wayback_hijack": hijack_signal,
            "bec_lookalike": lookalike_res,
            "vat": vies_res,
            "iban": iban_res,
            "country_mismatch": country_mismatch,
            "gleif_lei": gleif_res,
            "sanctions": sanctions_res,
        },
        "disclaimer": DISCLAIMER,
    }

    receipt = None
    if include_signature:
        receipt = signing.sign_receipt(
            inputs=clean_inputs,
            assessment=assessment,
            mode=mode,
            key_path=signing_key_path,
        )

    return {
        **assessment,
        "signed_receipt": receipt,
    }
