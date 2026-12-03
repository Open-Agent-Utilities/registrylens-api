"""Normalize optional public RDAP metadata without discarding partial records."""
from datetime import datetime, timezone
from http.client import HTTPException as HTTPClientError
import json
from pathlib import Path
from urllib.parse import unquote, urlsplit

from .public_utility import domain_name
from .registry_tools import event_date

_RDAP_MEDIA = ("application/rdap+json", "application/json")
_MAX_ERROR_BYTES = 8192
_REGISTRY_ENDPOINTS = json.loads(Path(__file__).with_name("rdap_bootstrap.json").read_text())["services"]


def objects(value):
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _date_evidence(events, action):
    matches = [event_date(item.get("eventDate")) for item in events if item.get("eventAction") == action]
    if not matches:
        return {"status": "missing", "date_utc": None}
    dates = {date for date in matches if date is not None}
    if len(dates) > 1:
        return {"status": "conflict", "date_utc": None}
    if None in matches:
        return {"status": "invalid", "date_utc": None}
    return {"status": "reported", "date_utc": dates.pop().isoformat()}


def rdap_not_found(error, domain):
    """Treat only a registry's exact-name RDAP 404 as a negative observation."""
    if error.code != 404 or error.headers is None:
        return False
    try:
        url = urlsplit(error.geturl())
        base, _, name = url.path.rpartition("/")
        media = error.headers.get_content_type()
        suffix = domain.rsplit(".", 1)[-1]
        endpoint = f"{url.scheme}://{url.netloc.lower()}{base}/"
        if (endpoint not in _REGISTRY_ENDPOINTS.get(suffix, ()) or url.query or url.fragment
                or unquote(name).lower() != domain or media not in _RDAP_MEDIA):
            return False
        raw = error.read(_MAX_ERROR_BYTES + 1)
        if len(raw) > _MAX_ERROR_BYTES:
            return False
        if (not raw and media == "application/rdap+json" and url.netloc == "rdap.verisign.com"
                and base in ("/com/v1/domain", "/net/v1/domain")):
            return True
        body = json.loads(raw)
    except (OSError, ValueError, RecursionError, HTTPClientError):
        return False
    return isinstance(body, dict) and body.get("errorCode") == 404 and "objectClassName" not in body


def rdap_record(domain, data):
    try:
        exact = domain_name(data.get("ldhName")) == domain
    except ValueError:
        exact = False
    if not exact:
        return {"domain": domain, "registered": None, "registration_status": "unknown",
                "error": "rdap_identity_unconfirmed", "rdap_identity_verified": False}
    event_records = objects(data.get("events"))
    creation = next((result for action in ("registration", "created", "activated")
                     if (result := _date_evidence(event_records, action))["status"] != "missing"),
                    {"status": "missing", "date_utc": None})
    expiry = _date_evidence(event_records, "expiration")
    created = event_date(creation["date_utc"])
    expires = event_date(expiry["date_utc"])
    updated = _date_evidence(event_records, "last changed")
    registrar = ""
    for entity in objects(data.get("entities")):
        roles = entity.get("roles")
        card = entity.get("vcardArray")
        if not isinstance(roles, list) or "registrar" not in roles or not isinstance(card, list):
            continue
        if len(card) > 1 and isinstance(card[1], list):
            registrar = next((item[3] for item in card[1] if isinstance(item, list) and len(item) > 3
                              and item[0] == "fn" and isinstance(item[3], str)), "")
            if registrar:
                break
    now = datetime.now(timezone.utc)
    age = (now - created).days if created and created <= now else None
    status = data.get("status")
    return {
        "domain": domain, "registered": True, "registration_status": "registered", "registrar": registrar,
        "created_utc": creation["date_utc"], "expires_utc": expiry["date_utc"],
        "updated_utc": updated["date_utc"], "age_days": age,
        "age_years": round(age / 365.25, 1) if age is not None else None,
        "days_until_expiry": (expires - now).days if expires else None,
        "nameservers": [item["ldhName"] for item in objects(data.get("nameservers"))
                        if isinstance(item.get("ldhName"), str)][:8],
        "rdap_identity_verified": True,
        "expiration_evidence": {"registrar": _date_evidence(event_records, "registrar expiration"),
                                "registry": expiry},
        "status_flags": [item for item in status if isinstance(item, str)][:8] if isinstance(status, list) else [],
    }
