from datetime import datetime, timedelta, timezone
from email.message import Message
from io import BytesIO
import json
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

from fastapi.testclient import TestClient
from unittest.mock import patch

import main as gateway
from _shared_mirror import renewal_rdap
from _shared_mirror.public_utility import domain_name


def negative(url, mime, body):
    headers = Message()
    headers.add_header("Content-Type", mime)
    return HTTPError(url, 404, "Not Found", headers, BytesIO(body))


def register(name="example.com", events=()):
    return {"objectClassName": "domain", "ldhName": name, "events": [
        {"eventAction": action, "eventDate": date} for action, date in events
    ]}


def test_negative_response_needs_exact_rdap_record():
    base = "https://rdap.verisign.com/com/v1/domain/"
    for url, mime, content, status in (
        (base + "example.com", "application/rdap+json", b"", "not_found"),
        (base + "example.com", "application/json", b'{"errorCode":404}', "not_found"),
        (base + "other.com", "application/rdap+json", b'{"errorCode":404}', "unknown"),
        (base + "example.com", "text/html", b"<h1>Unavailable</h1>", "unknown"),
        ("https://rdap.org/domain/example.com", "application/rdap+json", b'{"errorCode":404}', "unknown"),
    ):
        with patch.object(gateway, "http_get", side_effect=negative(url, mime, content)):
            result = gateway.rdap_lookup("example.com")
            assert result["registration_status"] == status
            assert result.get("available_hint", False) is (status == "not_found")
    url = base + "example.com"
    with patch.object(renewal_rdap._opener, "open", side_effect=negative(url, "text/html", b"error")):
        assert renewal_rdap._fetch(url) == (None, "rdap_http_404")
    with patch.object(renewal_rdap._opener, "open", side_effect=negative(url, "application/rdap+json", b"")):
        assert renewal_rdap._fetch(url) == (None, "rdap_not_found")


def test_exact_domain_and_conflicting_public_expiry():
    assert domain_name("faß.com") == domain_name("XN--FA-HIA.COM.") == "xn--fa-hia.com"
    assert domain_name("fass.com") != domain_name("faß.com")
    with patch.object(gateway, "http_get", return_value=json.dumps(register("other.com")).encode()):
        result = gateway.rdap_lookup("example.com")
        assert result["registration_status"] == "unknown"
        assert result["registered"] is None
        assert "expires_utc" not in result
    events = [("expiration", "2030-01-01T00:00:00+00:00"), ("expiration", "2030-02-01T00:00:00+00:00")]
    with patch.object(gateway, "http_get", return_value=json.dumps(register(events=events)).encode()):
        result = gateway.public_registration(gateway.rdap_lookup("example.com"))
        assert result["registration_status"] == "registered"
        assert result["expires_utc"] is None
        assert result["days_until_expiry"] is None
        assert result["expiry_status"] == "conflict"


def test_null_mx_quoted_spf_and_ipv6_are_distinct_from_website_claims():
    answers = {
        "A": [],
        "AAAA": [{"type": 28, "data": "2606:4700:4700::1111"}],
        "MX": [{"type": 15, "data": "0  ."}],
        "TXT": [{"type": 16, "data": '"v=spf1 " "-all"'}],
    }

    def dns(url, **kwargs):
        kind = parse_qs(urlsplit(url).query)["type"][0]
        return json.dumps({"Status": 0, "Answer": answers[kind]}).encode()

    with patch.object(gateway, "http_get", side_effect=dns):
        posture = gateway.dns_posture("example.com")
    assert posture["has_public_address"] is True
    assert posture["has_website"] is None
    assert posture["mx"] is False
    assert posture["mx_status"] == "null_mx"
    assert posture["spf"] == "v=spf1 -all"


def test_incomplete_score_is_unrankable_but_valid_empty_archive_counts():
    events = [("registration", "2016-01-01T00:00:00+00:00")]

    def read(url, **kwargs):
        if "rdap.org" in url:
            return json.dumps(register(events=events)).encode()
        if "web.archive.org" in url:
            raise OSError("fixture outage")
        return b'{"Status":2}'

    with patch.object(gateway, "http_get", side_effect=read):
        score = gateway.domain_score("example.com")
    assert score["score_status"] == "incomplete"
    assert score["composite_score"] is None
    assert score["components"]["public_address"] is None
    assert score["components"]["mail_setup"] is None
    assert "no_site_live" not in score["flags"]
    with patch.object(gateway, "http_get", return_value=b'[["timestamp"]]'):
        assert gateway.wayback_history("example.com")["history_score"] == 0


def test_saved_renewals_remain_owned_and_use_registrar_date():
    first = {"Authorization": "Bearer " + gateway.issue_key("free")}
    second = {"Authorization": "Bearer " + gateway.issue_key("free")}
    now = datetime.now(timezone.utc)
    observed = now.isoformat()

    async def evidence(domain):
        if domain == "uncertain.com":
            return {"registration_status": "unknown", "error": "rdap_timeout"}
        record = register(domain, [("expiration", (now + timedelta(days=180)).isoformat()),
                                   ("registrar expiration", (now + timedelta(days=3)).isoformat())])
        return {**gateway.rdap_record(domain, record), "observed_at": observed}

    with TestClient(gateway.app) as client, patch.object(gateway, "_read_renewal_registration", side_effect=evidence):
        for domain in ("known.com", "uncertain.com"):
            response = client.post("/v1/watches", headers=first, json={"domain": domain, "notify_days": 7})
            assert response.status_code == 200
        response = client.get("/v1/watches/check", headers=first)
        assert response.status_code == 200
        assert response.headers["cache-control"] == "private, no-store"
        result = response.json()["data"]
        assert [row["domain"] for row in result["due"]] == ["known.com"]
        assert result["due"][0]["days_until_expiry"] in (2, 3)
        assert [row["domain"] for row in result["unknown"]] == ["uncertain.com"]
        assert result["unknown"][0]["due"] is None
        assert client.get("/v1/watches/check", headers=second).json()["data"]["all"] == []
