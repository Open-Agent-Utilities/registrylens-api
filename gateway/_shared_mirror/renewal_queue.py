"""Prioritize explicitly reported registrar expiry dates in bounded RDAP receipts."""
import asyncio
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException

from .public_utility import domain_name
from .registry_tools import event_date

DESCRIPTION = "Review up to six domain renewals using separate registrar and registry RDAP expiration evidence."
MAX_DOMAINS = 6
MAX_AGE = timedelta(minutes=15)
SCHEMA = {"type": "object", "required": ["domains"], "additionalProperties": False, "properties": {
    "domains": {"type": "array", "minItems": 1, "maxItems": MAX_DOMAINS, "uniqueItems": True,
                "items": {"type": "string", "maxLength": 254}},
    "horizon_days": {"type": "integer", "minimum": 1, "maximum": 365, "default": 30},
}}


def request_values(body):
    domains, horizon = body.get("domains"), body.get("horizon_days", 30)
    if (set(body) - SCHEMA["properties"].keys() or not isinstance(domains, list)
            or not 1 <= len(domains) <= MAX_DOMAINS or type(horizon) is not int or not 1 <= horizon <= 365):
        raise ValueError("Send one to six domain names and a horizon from 1 to 365 days.")
    names = [domain_name(domain) for domain in domains]
    if len(set(names)) != len(names):
        raise ValueError("Each canonical domain must be distinct.")
    return names, horizon


async def _read(domain, read):
    try:
        return await asyncio.wait_for(read(domain), timeout=12)
    except TimeoutError:
        reason = "rdap_timeout"
    except HTTPException as error:
        if error.status_code != 503:
            raise
        reason = "rdap_busy"
    return {"registration_status": "unknown", "error": reason}


def _entry(domain, data, now, horizon):
    observed = event_date(data.get("observed_at"))
    registrar = data.get("expiration_evidence", {}).get("registrar", {"status": "missing", "date_utc": None})
    registry = data.get("expiration_evidence", {}).get("registry", {"status": "missing", "date_utc": None})
    registration = data.get("registration_status", "unknown")
    expiry = event_date(registrar["date_utc"]) if registrar["status"] == "reported" else None
    status, reason = "unknown", None
    if registration == "unknown":
        reason = data.get("error", "rdap_unavailable")
    elif observed is None or observed > now or now - observed > MAX_AGE:
        status, reason = "stale_evidence", "rdap_observation_stale_or_undated"
    elif registration == "not_found":
        status = "not_found"
    elif not data.get("rdap_identity_verified"):
        reason, registration = "rdap_identity_unconfirmed", "unknown"
        registrar = registry = {"status": "unknown", "date_utc": None}
    elif registrar["status"] == "conflict":
        status = "conflicting_registrar_dates"
    elif expiry is None:
        status = "registrar_date_unknown"
    elif expiry <= now:
        status = "registrar_date_passed"
    elif expiry <= now + timedelta(days=horizon):
        status = "due_within_horizon"
    else:
        status = "outside_horizon"
    return {"domain": domain, "source": "RDAP", "observed_at": observed.isoformat() if observed else None,
            "registration_status": registration, "status": status, "reason": reason,
            "registrar_expiration": registrar, "registry_expiration": registry}


async def review(domains, horizon, read, *, now=None):
    records = []
    for start in range(0, len(domains), 3):
        records.extend(await asyncio.gather(*(_read(domain, read) for domain in domains[start:start + 3])))
    now = now or datetime.now(timezone.utc)
    rows = [_entry(domain, record, now, horizon) for domain, record in zip(domains, records)]
    dated = {"registrar_date_passed", "due_within_horizon", "outside_horizon"}
    rows.sort(key=lambda row: (row["status"] not in dated,
                               row["registrar_expiration"]["date_utc"] if row["status"] in dated else "",
                               row["domain"]))
    return {"receipt_version": 1, "observed_utc": now.isoformat(timespec="seconds"),
            "horizon_days": horizon, "requested": len(rows),
            "registrar_dates_established": sum(row["status"] in dated for row in rows), "rows": rows}
