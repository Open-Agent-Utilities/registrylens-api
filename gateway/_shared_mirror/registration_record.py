"""Normalize optional public RDAP metadata without discarding partial records."""
from datetime import datetime, timezone

from .registry_tools import event_date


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


def rdap_record(domain, data):
    event_records = objects(data.get("events"))
    events = {item["eventAction"]: item.get("eventDate") for item in event_records
              if isinstance(item.get("eventAction"), str)}
    created = next((stamp for key in ("registration", "created", "activated")
                    if (stamp := event_date(events.get(key))) is not None), None)
    expires = event_date(events.get("expiration"))
    updated = event_date(events.get("last changed"))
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
    name = data.get("ldhName")
    identity_verified = isinstance(name, str) and name.rstrip(".").lower() == domain.rstrip(".").lower()
    return {
        "domain": domain, "registered": True, "registration_status": "registered", "registrar": registrar,
        "created_utc": created.isoformat() if created else None, "expires_utc": expires.isoformat() if expires else None,
        "updated_utc": updated.isoformat() if updated else None, "age_days": age,
        "age_years": round(age / 365.25, 1) if age is not None else None,
        "days_until_expiry": (expires - now).days if expires else None,
        "nameservers": [item["ldhName"] for item in objects(data.get("nameservers"))
                        if isinstance(item.get("ldhName"), str)][:8],
        "rdap_identity_verified": identity_verified,
        "expiration_evidence": {"registrar": _date_evidence(event_records, "registrar expiration"),
                                "registry": _date_evidence(event_records, "expiration")},
        "status_flags": [item for item in status if isinstance(item, str)][:8] if isinstance(status, list) else [],
    }
