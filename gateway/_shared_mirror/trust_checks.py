"""Website evidence from fixed public sources and a pinned TLS connection."""
from __future__ import annotations

import asyncio
from http.client import HTTPException as HTTPClientError
import ipaddress
import json
import socket
import ssl
import urllib.parse
import urllib.request

from .public_utility import utc_now

RECEIPT_VERSION = 1
DNS_SOURCE = "Cloudflare public DNS"
TLS_SOURCE = "Live TLS on port 443"
ARCHIVE_SOURCE = "Internet Archive Wayback CDX"
SPECIAL_IPV6 = tuple(ipaddress.ip_network(value) for value in ("64:ff9b::/96", "64:ff9b:1::/48", "2001::/32", "2002::/16"))


def public_address(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if not address.is_global or address.is_multicast or address.is_reserved:
        return None
    if isinstance(address, ipaddress.IPv6Address) and (
            address.is_site_local or address.ipv4_mapped or address.scope_id is not None
            or any(address in network for network in SPECIAL_IPV6)):
        return None
    return address


def dns_query(domain, record_type):
    code = {"A": 1, "AAAA": 28}[record_type]
    query = urllib.parse.urlencode({"name": domain, "type": record_type})
    request = urllib.request.Request("https://cloudflare-dns.com/dns-query?" + query,
                                     headers={"Accept": "application/dns-json"})
    try:
        with urllib.request.urlopen(request, timeout=4) as response:
            payload = response.read(64 * 1024 + 1)
        if len(payload) > 64 * 1024:
            return None
        result = json.loads(payload)
    except (OSError, ValueError, HTTPClientError):
        return None
    if not isinstance(result, dict) or result.get("TC") or result.get("Status") not in (0, 3):
        return None
    answers = result.get("Answer", [])
    if not isinstance(answers, list):
        return None
    if result["Status"] == 3:
        return []
    return [entry["data"] for entry in answers if isinstance(entry, dict)
            and entry.get("type") == code and isinstance(entry.get("data"), str)]


def tls_certificate(domain, addresses):
    """The socket uses the validated numeric destination. Only SNI uses the domain."""
    context = ssl.create_default_context()
    invalid = False
    for address in addresses[:2]:
        if not (address := public_address(str(address))):
            continue
        ip = str(address)
        ipv4 = isinstance(address, ipaddress.IPv4Address)
        destination = (ip, 443) if ipv4 else (ip, 443, 0, 0)
        try:
            with socket.socket(socket.AF_INET if ipv4 else socket.AF_INET6, socket.SOCK_STREAM) as raw:
                raw.settimeout(4)
                raw.connect(destination)
                with context.wrap_socket(raw, server_hostname=domain) as client:
                    certificate = client.getpeercert()
                    issuer = next((value for group in certificate.get("issuer", ())
                                   for key,value in group if key == "organizationName"), None)
                    return {"status": "verified", "expires": certificate.get("notAfter"),
                            "issuer": issuer, "tls_version": client.version()}
        except ssl.SSLCertVerificationError:
            invalid = True
        except OSError:
            continue
    return {"status": "certificate_unverified" if invalid else "unknown"}


def finding(label, status, summary, source, timestamp, **evidence):
    return {"label":label, "status":status, "summary":summary, "source":source,
            "observed_at":timestamp, "evidence":evidence}


async def website_evidence(domain, registration_lookup, archive_lookup, *, dns=dns_query, tls=tls_certificate):
    async def connections():
        a, aaaa = await asyncio.gather(asyncio.to_thread(dns, domain, "A"), asyncio.to_thread(dns, domain, "AAAA"))
        stamp = utc_now()
        addresses = list(dict.fromkeys(address for records in (a, aaaa) for value in records or ()
                                       if (address := public_address(value)) is not None))
        selected = [next((address for address in addresses if address.version == v), None) for v in (4, 6)]
        selected = [value for value in selected if value is not None]
        if addresses:
            dns_status = "partial" if a is None or aaaa is None else "observed"
            dns_summary = "Public address records were observed."
        elif a is None or aaaa is None:
            dns_status, dns_summary = "unknown", "Public DNS did not return a usable address result."
        else:
            dns_status, dns_summary = "no_public_address", "No public address was observed for this name."
        dns_finding = finding("Public DNS", dns_status, dns_summary, DNS_SOURCE, stamp,
                              public_address_count=len(addresses), families=["A", "AAAA"])
        result = await asyncio.to_thread(tls, domain, selected) if selected else {"status":"unknown"}
        message = {"verified":"The endpoint presented a certificate verified for this domain.",
                   "certificate_unverified":"A connection returned a certificate that could not be verified for this domain.",
                   "unknown":"A verified TLS handshake could not be completed."}[result["status"]]
        tls_finding = finding("HTTPS certificate", result["status"], message, TLS_SOURCE, utc_now(),
                              expires=result.get("expires"), issuer=result.get("issuer"),
                              protocol=result.get("tls_version"))
        return dns_finding, tls_finding

    registration, archived, connection = await asyncio.gather(
        registration_lookup(domain), asyncio.to_thread(archive_lookup, domain), connections())
    registration_status = registration["registration_status"]
    registration_finding = finding(
        "Registration record", registration_status,
        {"registered":"The registry returned a current registration record.",
         "not_found":"No current RDAP domain object was returned by the registry.",
         "unknown":"Registration status could not be determined."}[registration_status],
        "RDAP", registration["observed_at"], created_utc=registration.get("created_utc"),
        expires_utc=registration.get("expires_utc"), registrar=registration.get("registrar"))
    if "error" in archived:
        archive_status, archive_summary = "unknown", "The public archive did not return a usable sample."
    elif archived.get("snapshots_yearly_sample"):
        archive_status = "observed"
        archive_summary = ("The archive sample reached its limit. More recent captures may exist."
                           if archived.get("sample_limit_reached") else "The archive returned a historical sample for this domain.")
    else:
        archive_status, archive_summary = "no_sample", "The archive returned an empty sample."
    archive_finding = finding("Public archive history", archive_status, archive_summary, ARCHIVE_SOURCE, utc_now(),
                              sample_first_year=archived.get("sample_first_year"),
                              sample_last_year=archived.get("sample_last_year"),
                              sample_count=archived.get("snapshots_yearly_sample", archived.get("snapshots")),
                              sample_limit=archived.get("sample_limit"),
                              sample_limit_reached=archived.get("sample_limit_reached"))
    findings = [registration_finding, archive_finding, *connection]
    completed = sum(item["status"] != "unknown" for item in findings)
    return {"domain":domain, "observed_at":utc_now(), "receipt_version":RECEIPT_VERSION,
            "summary":f"{completed} of {len(findings)} checks returned evidence. Review the findings together before relying on a site.",
            "coverage":{"checks":len(findings),"with_evidence":completed},"findings":findings,
            "limits":["This report evaluates public technical signals at the observed time.",
                      "It cannot establish merchant identity, website content safety, or transaction outcome."]}


TRUST_PAGE = {
    "title":"Website trust checker",
    "nav":"Website trust",
    "description":"Review registration, public archive, DNS and HTTPS certificate evidence before relying on a website.",
    "button":"Check website",
    "kind":"trust",
    "notes":(
        "A finding tells you what a source returned at the stated time. Missing evidence is shown as unknown when a source cannot be checked.",
        "RegistryLens checks RDAP, the Internet Archive, Cloudflare public DNS and the certificate presented on port 443. Certificate verification describes the connection endpoint.",
        "Confirm a merchant’s identity and payment arrangements independently. This report covers public technical observations.",
    ),
}
