"""Resolve a registrar date through a bounded, trusted RDAP referral."""
import asyncio
from collections import deque
from http.client import HTTPException as HTTPClientError
import json
from threading import BoundedSemaphore
from time import monotonic
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .public_utility import utc_now
from .registration_record import objects, rdap_not_found, rdap_record

_REGISTRIES = {
    "com": "https://rdap.verisign.com/com/v1/domain/",
    "net": "https://rdap.verisign.com/net/v1/domain/",
}
_REGISTRARS = {
    "1068": "https://rdap.namecheap.com/domain/",
    "1910": "https://rdap.cloudflare.com/rdap/v1/domain/",
}
_MAX_BYTES = 256 * 1024
_REFERRAL_INTERVAL = 1.0
_LOOKUP_TIMEOUT = 4
_fetch_slots = BoundedSemaphore(3)
_referral_times = deque()


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_opener = build_opener(ProxyHandler({}), _NoRedirect())


def _fetch(url):
    request = Request(url, headers={"Accept": "application/rdap+json", "User-Agent": "RegistryLens/1.0"})
    try:
        # Bound both blocking I/O and the total time spent reading a response.
        deadline = monotonic() + 3
        with _opener.open(request, timeout=3) as response:
            payload = bytearray()
            while monotonic() < deadline:
                chunk = response.read1(min(8192, _MAX_BYTES + 1 - len(payload)))
                if not chunk:
                    data = json.loads(payload)
                    return (data, None) if isinstance(data, dict) else (None, "rdap_invalid_response")
                payload.extend(chunk)
                if len(payload) > _MAX_BYTES:
                    return None, "rdap_invalid_response"
        return None, "rdap_timeout"
    except HTTPError as error:
        with error:
            if error.geturl() == url and rdap_not_found(error, url.rsplit("/", 1)[-1]):
                return None, "rdap_not_found"
            return None, f"rdap_http_{error.code}"
    except (OSError, ValueError, RecursionError, HTTPClientError):
        return None, "rdap_unavailable"


def _registrar_ids(data):
    return {
        str(public_id.get("identifier"))
        for entity in objects(data.get("entities"))
        if isinstance(entity.get("roles"), list) and "registrar" in entity["roles"]
        for public_id in objects(entity.get("publicIds"))
        if public_id.get("type") == "IANA Registrar ID"
    }


def _registrar_url(domain, data):
    ids = _registrar_ids(data)
    if len(ids) != 1:
        return None
    registrar_id, = ids
    base = _REGISTRARS.get(registrar_id)
    if base is None:
        return None
    for link in objects(data.get("links")):
        href = link.get("href")
        if (link.get("rel") == "related" and link.get("type") == "application/rdap+json"
                and isinstance(href, str) and href.startswith(base)
                and href[len(base):].lower() == domain):
            # Build the outbound URL from the pinned origin and validated name.
            return registrar_id, base + domain
    return None


async def _fetch_bounded(url):
    if not _fetch_slots.acquire(blocking=False):
        return None, "rdap_busy"

    def fetch():
        try:
            return _fetch(url)
        finally:
            _fetch_slots.release()

    # A caller deadline can end before the blocking socket operation returns.
    worker = asyncio.get_running_loop().run_in_executor(None, fetch)
    try:
        return await asyncio.wait_for(asyncio.shield(worker), timeout=_LOOKUP_TIMEOUT)
    except TimeoutError:
        return None, "rdap_timeout"


async def _reserve_referral():
    now = monotonic()
    while _referral_times and now - _referral_times[0] >= 60:
        _referral_times.popleft()
    start = max(now, _referral_times[-1] + _REFERRAL_INTERVAL) if _referral_times else now
    if len(_referral_times) >= 12 or start - now > 2:
        return False
    _referral_times.append(start)
    if start > now:
        await asyncio.sleep(start - now)
    return True


def _domain_record(domain, data):
    if data is None or data.get("objectClassName") != "domain":
        return None
    record = rdap_record(domain, data)
    return record if record["rdap_identity_verified"] else None


def _prefer_registrar(registry, registrar):
    observations = [registry, registrar]
    dates = {item["date_utc"] for item in observations if item["status"] == "reported"}
    if len(dates) > 1 or any(item["status"] == "conflict" for item in observations):
        return {"status": "conflict", "date_utc": None, "observations": observations}
    if registrar["status"] == "reported" or registry["status"] == "missing":
        return registrar
    return registry


async def observation(domain, fallback, observations):
    labels = domain.split(".")
    base = _REGISTRIES.get(labels[-1]) if len(labels) == 2 else None
    if not base:
        return await fallback(domain)

    async def read():
        result = await _lookup(domain, base + domain)
        return {**result, "observed_at": utc_now()}
    return await observations.get(("renewal-registration", domain), read, ttl=900,
                                  cache_if=lambda result: result["registration_status"] != "unknown")


async def _lookup(domain, registry_url):
    data, error = await _fetch_bounded(registry_url)
    record = _domain_record(domain, data)
    if record is None:
        return {"domain": domain, "registration_status": "not_found" if error == "rdap_not_found" else "unknown",
                "error": error or "rdap_identity_unconfirmed"}

    evidence = record["expiration_evidence"]
    provenance = {"source": "registry_rdap", "source_url": registry_url, "observed_at": utc_now()}
    evidence["registry"].update(provenance)
    if evidence["registrar"]["status"] != "missing":
        evidence["registrar"].update(provenance)
    referral = _registrar_url(domain, data)
    if referral is None:
        return record
    registrar_id, registrar_url = referral

    if await _reserve_referral():
        data, error = await _fetch_bounded(registrar_url)
    else:
        data, error = None, "rdap_busy"
    referred = _domain_record(domain, data)
    source = {"source": "registrar_rdap", "source_url": registrar_url, "observed_at": utc_now()}
    if referred is None or _registrar_ids(data) != {registrar_id}:
        registrar = {"status": "unknown", "date_utc": None, "reason": error or "rdap_identity_unconfirmed"}
    else:
        referred_evidence = referred["expiration_evidence"]
        registrar = referred_evidence["registrar"]
        provider_expiration = referred_evidence["registry"]
        if registrar_id == "1910" and provider_expiration["status"] != "missing":
            evidence["registrar_published_registration"] = {
                **provider_expiration, **source, "event_action": "expiration"}
        if registrar["status"] != "missing":
            registrar = {**registrar, **source}
    evidence["registrar"] = _prefer_registrar(evidence["registrar"], registrar)
    return record
