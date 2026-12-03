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


def _is_fresh(observed, now):
    return observed is not None and observed <= now and now - observed <= MAX_AGE


def _within_horizon(date, now, days):
    return (date - now).total_seconds() <= days * 86_400


def _entry(domain, data, now, horizon):
    observed = event_date(data.get("observed_at"))
    registrar = data.get("expiration_evidence", {}).get("registrar", {"status": "missing", "date_utc": None})
    registry = data.get("expiration_evidence", {}).get("registry", {"status": "missing", "date_utc": None})
    provider_registration = data.get("expiration_evidence", {}).get("registrar_published_registration")
    registration = data.get("registration_status", "unknown")
    expiry = event_date(registrar["date_utc"]) if registrar["status"] == "reported" else None
    registrar_observed = event_date(registrar.get("observed_at", data.get("observed_at")))
    registry_observed = event_date(registry.get("observed_at", data.get("observed_at")))
    status, reason = "unknown", None
    registry_review_hint = None
    registration_expiry_triage = None
    if registration == "unknown":
        reason = data.get("error", "rdap_unavailable")
    elif not _is_fresh(observed, now):
        status, reason = "stale_evidence", "rdap_observation_stale_or_undated"
    elif registration == "not_found":
        status = "not_found"
    elif not data.get("rdap_identity_verified"):
        reason, registration = "rdap_identity_unconfirmed", "unknown"
        registrar = registry = {"status": "unknown", "date_utc": None}
    elif registrar["status"] == "conflict":
        status = "conflicting_registrar_dates"
    elif expiry is None:
        status, reason = "registrar_date_unknown", registrar.get("reason")
        registry_date = event_date(registry["date_utc"]) if registry["status"] == "reported" else None
        registry_date = registry_date if _is_fresh(registry_observed, now) else None
        if registry_date and now < registry_date and _within_horizon(registry_date, now, horizon):
            registry_review_hint = {"type": "registry_expiration_within_horizon", **registry}
        provider_date = None
        if provider_registration and provider_registration["status"] == "reported":
            provider_seen = event_date(provider_registration["observed_at"])
            if _is_fresh(provider_seen, now):
                provider_date = event_date(provider_registration["date_utc"])
        date = provider_date or registry_date
        if date is not None:
            relation = ("passed" if date <= now else "within_horizon"
                        if _within_horizon(date, now, horizon) else "outside_horizon")
            registration_expiry_triage = {
                "basis": "registrar_published_registration" if provider_date else "registry_registration",
                "date_utc": date.isoformat(),
                "status": relation,
                "reports_differ": provider_date != registry_date if provider_date and registry_date else None,
            }
    elif not _is_fresh(registrar_observed, now):
        status, reason = "stale_evidence", "registrar_observation_stale_or_undated"
    elif expiry <= now:
        status = "registrar_date_passed"
    elif _within_horizon(expiry, now, horizon):
        status = "due_within_horizon"
    else:
        status = "outside_horizon"
    return {"domain": domain, "source": "RDAP", "observed_at": observed.isoformat() if observed else None,
            "registration_status": registration, "status": status, "reason": reason,
            "registrar_expiration": registrar, "registry_expiration": registry,
            "registry_review_hint": registry_review_hint,
            "registrar_published_registration_expiration": provider_registration,
            "registration_expiry_triage": registration_expiry_triage}


async def _observations(domains, read):
    records = []
    for start in range(0, len(domains), 3):
        records.extend(await asyncio.gather(*(_read(domain, read) for domain in domains[start:start + 3])))
    return records


async def review(domains, horizon, read, *, now=None):
    records = await _observations(domains, read)
    now = now or datetime.now(timezone.utc)
    rows = [_entry(domain, record, now, horizon) for domain, record in zip(domains, records)]
    dated = {"registrar_date_passed", "due_within_horizon", "outside_horizon"}
    rows.sort(key=lambda row: (row["status"] not in dated,
                               row["registrar_expiration"]["date_utc"] if row["status"] in dated else "",
                               row["domain"]))
    return {"receipt_version": 1, "observed_utc": now.isoformat(timespec="seconds"),
            "horizon_days": horizon, "requested": len(rows),
            "registrar_dates_established": sum(row["status"] in dated for row in rows), "rows": rows}


async def saved_watches(watches, read, *, now=None):
    domains = [watch["domain"] for watch in watches]
    records = await _observations(domains, read)
    now = now or datetime.now(timezone.utc)
    results = []
    for watch, record in zip(watches, records):
        evidence = _entry(watch["domain"], record, now, watch["notify_days"])
        status = evidence["status"]
        expiry = None
        due = None
        if status in {"registrar_date_passed", "due_within_horizon", "outside_horizon"}:
            expiry = event_date(evidence["registrar_expiration"]["date_utc"])
            due = status != "outside_horizon"
        elif status == "not_found":
            due = False
        results.append({**evidence, "notify_days": watch["notify_days"], "due": due,
                        "days_until_expiry": (expiry - now).days if expiry else None})
    return results
