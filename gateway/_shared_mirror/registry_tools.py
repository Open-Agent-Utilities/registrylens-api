"""RegistryLens public registration dates."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from .public_utility import utc_now


def event_date(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        date = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if date.tzinfo is None:
            return None
        return date.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


async def registration_observation(domain, rdap_lookup, observations):
    async def lookup():
        result = await asyncio.to_thread(rdap_lookup, domain)
        return {**result, "source": "RDAP", "observed_at": utc_now()}
    return await observations.get(("registration", domain), lookup, ttl=900,
                                  cache_if=lambda result: result["registration_status"] != "unknown")


def public_registration(result):
    fields = ("domain", "registration_status", "created_utc", "expires_utc", "age_days",
              "days_until_expiry", "registrar", "source", "observed_at")
    return {**{name: result.get(name) for name in fields},
            "expiry_status": result.get("expiration_evidence", {}).get("registry", {}).get("status", "unknown")}


REGISTRATION_PAGE = {
    "title": "Domain age and expiry checker",
    "nav": "Domain age & expiry",
    "description": "Check when the current domain registration began, when it expires, and how many days remain.",
    "button": "Check domain",
    "kind": "registration",
    "notes": (
        "RegistryLens reads public Registration Data Access Protocol (RDAP) records. The registration date refers to the current registration. A domain can have earlier owners or registration periods.",
        "Some registries omit dates. A missing record can be a hint to check availability with a registrar. The published expiry date does not tell you when a name could be purchased.",
    ),
}
