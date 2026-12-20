"""Unit tests for RegistryLens v2.0.0 Counterparty & KYB Firewall."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

GATEWAY_DIR = Path(__file__).resolve().parents[1] / "gateway"
SHARED_DIR = Path(__file__).resolve().parents[2] / "_shared"
sys.path.insert(0, str(GATEWAY_DIR))
sys.path.insert(0, str(SHARED_DIR))

import counterparty_firewall as cf
import paid_catalog
import sanctions_index
import signing


def _clean_rdap(domain="acme-industrial.de", age_days=1800, flags=None, created_utc="2020-01-15T00:00:00Z"):
    return {
        "domain": domain,
        "registration_status": "registered",
        "registered": True,
        "created_utc": created_utc,
        "age_days": age_days,
        "registrar": "Example Registrar GmbH",
        "status_flags": flags or ["client transfer prohibited"],
    }


def _clean_dns():
    return {
        "has_public_address": True,
        "public_address_count": 2,
        "non_public_address_blocked": False,
        "has_mx": True,
        "mx_count": 2,
        "has_spf": True,
        "dmarc_policy": "reject",
        "tls": {"status": "verified", "issuer": "DigiCert", "tls_version": "TLSv1.3"},
    }


def _clean_wb(first=2020, last=2026, gaps=None):
    return {
        "snapshots_yearly_sample": 60,
        "first_seen_year": first,
        "last_seen_year": last,
        "years_active": 7,
        "coverage_gaps_over_2yrs": gaps or [],
    }


def _build_test_sanctions_db(tmp_dir: Path, stale: bool = False) -> Path:
    db = tmp_dir / "sanctions.db"
    ofac_xml = b"""<?xml version="1.0"?>
    <sdnList>
      <publshInformation><Publish_Date>12/18/2026</Publish_Date><Record_Count>1</Record_Count></publshInformation>
      <sdnEntry>
        <uid>1001</uid><lastName>BAD ACTOR TRADING LLC</lastName><sdnType>Entity</sdnType>
        <programList><program>SDGT</program></programList>
        <akaList><aka><lastName>SHADOW WIRE CORP</lastName></aka></akaList>
      </sdnEntry>
    </sdnList>"""
    uk_xml = b"""<?xml version="1.0"?>
    <Designations>
      <DateGenerated>17/12/2026</DateGenerated>
      <Designation>
        <UniqueID>UK001</UniqueID><IndividualEntityShip>Entity</IndividualEntityShip>
        <RegimeName>Test Sanctions Regime</RegimeName>
        <Names>
          <Name><Name6>CRIMSON SHELL LTD</Name6><NameType>Primary Name</NameType></Name>
          <Name><Name6>ALPHA CRIMSON HOLDINGS</Name6><NameType>Alias</NameType></Name>
        </Names>
      </Designation>
    </Designations>"""
    un_xml = b"""<?xml version="1.0"?>
    <CONSOLIDATED_LIST dateGenerated="2026-12-20T00:00:00Z">
      <ENTITIES>
        <ENTITY>
          <DATAID>UN99</DATAID><FIRST_NAME>ROGUE FREIGHT LINE</FIRST_NAME><UN_LIST_TYPE>UN-TEST</UN_LIST_TYPE>
          <ENTITY_ALIAS><ALIAS_NAME>FREIGHT ROGUE INTL</ALIAS_NAME></ENTITY_ALIAS>
        </ENTITY>
      </ENTITIES>
    </CONSOLIDATED_LIST>"""
    parsed = {
        "US_OFAC_SDN": (*sanctions_index.parse_ofac_sdn(ofac_xml), "aaa"),
        "UK_FCDO": (*sanctions_index.parse_uk_fcdo(uk_xml), "bbb"),
        "UN_SC": (*sanctions_index.parse_un_consolidated(un_xml), "ccc"),
    }
    sanctions_index.build_index_from_parsed(parsed, db_path=db)
    if stale:
        import sqlite3
        old_ts = (datetime.now(timezone.utc) - timedelta(hours=100)).isoformat(timespec="seconds")
        with sqlite3.connect(str(db)) as c:
            c.execute("UPDATE lists SET fetched_utc = ?", (old_ts,))
    return db


class CounterpartyFirewallTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.sanctions_db = _build_test_sanctions_db(self.tmp_path, stale=False)
        self.key_path = self.tmp_path / "test-ed25519.pem"

    def tearDown(self):
        self.tmp.cleanup()

    def test_ssrf_ip_guard(self):
        for bad in ("127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "fe80::1"):
            self.assertFalse(cf._is_global_ip(bad), f"Expected non-global rejection for {bad}")
        for good in ("1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"):
            self.assertTrue(cf._is_global_ip(good), f"Expected global pass for {good}")

    async def test_rejects_raw_ip_and_localhost_domain(self):
        for bad_dom in ("127.0.0.1", "localhost", "internal.local", "https://stripe.com/pay"):
            with self.assertRaises(ValueError):
                await cf.verify_counterparty(
                    {"domain": bad_dom},
                    rdap_fn=AsyncMock(), wayback_fn=lambda d: {},
                    sanctions_db=self.sanctions_db, signing_key_path=self.key_path,
                )

    def test_bec_lookalike_confusables_and_compounds(self):
        # Homoglyph (Cyrillic 'і' U+0456 in strіpe.com -> punycode)
        homoglyph = cf.domain_name("str\u0456pe.com")
        r1 = cf.check_bec_lookalike(homoglyph, ["stripe.com"])
        self.assertEqual(r1["status"], "lookalike_detected")
        self.assertEqual(r1["matches"][0]["attack_type"], "homoglyph_or_confusable_skeleton")

        # Typosquat Levenshtein 1-2
        r2 = cf.check_bec_lookalike("strpie.com", ["stripe.com"])
        self.assertEqual(r2["status"], "lookalike_detected")

        # TLD swap
        r3 = cf.check_bec_lookalike("stripe.co", ["stripe.com"])
        self.assertEqual(r3["status"], "lookalike_detected")
        self.assertEqual(r3["matches"][0]["attack_type"], "tld_swap")

        # Hyphen brand impersonation
        r4 = cf.check_bec_lookalike("stripe-billing.com", ["stripe.com"])
        self.assertEqual(r4["status"], "lookalike_detected")
        self.assertEqual(r4["matches"][0]["attack_type"], "brand_impersonation_compound")

        # Exact match is safe
        r5 = cf.check_bec_lookalike("stripe.com", ["stripe.com"])
        self.assertEqual(r5["status"], "matched_known_vendor")

    async def test_iban_vat_mismatch_and_sepa_fintech_corridor(self):
        # Valid LT Revolut IBAN (checksum valid: LT603250081111111111 -> compute real mod-97!)
        bban = "3250081111111111"
        rem = 0
        for ch in bban + "LT00":
            rem = (rem * (10 if ch.isdigit() else 100) + int(ch, 36)) % 97
        lt_iban = f"LT{98 - rem:02d}{bban}"

        with (
            patch.object(cf, "_check_dns_and_tls", new=AsyncMock(return_value=_clean_dns())),
            patch.object(cf, "_check_vies_extended", new=AsyncMock(return_value={"status": "valid", "country": "DE", "registered_name": "Acme Industrial GmbH"})),
            patch.object(cf, "_lookup_gleif", new=AsyncMock(return_value={"status": "no_search_match"})),
        ):
            res = await cf.verify_counterparty(
                {"domain": "acme-industrial.de", "legal_name": "Acme Industrial GmbH", "vat": "DE123456789", "iban": lt_iban},
                rdap_fn=AsyncMock(return_value=_clean_rdap()),
                wayback_fn=lambda d: _clean_wb(),
                sanctions_db=self.sanctions_db,
                signing_key_path=self.key_path,
                mode="production",
            )
        self.assertEqual(res["verdict"], "REVIEW")
        self.assertIn("iban_country_mismatch", res["reason_codes"])
        self.assertIn("Revolut", res["checks"]["iban"]["sepa_fintech_corridor"])
        self.assertEqual(res["signed_receipt"]["mode"], "production")

    async def test_invalid_iban_forces_block(self):
        res = await cf.verify_counterparty(
            {"iban": "GB83WEST12345698765432"},
            rdap_fn=AsyncMock(), wayback_fn=lambda d: {},
            sanctions_db=self.sanctions_db, signing_key_path=self.key_path,
        )
        self.assertEqual(res["verdict"], "BLOCK")
        self.assertIn("iban_invalid", res["reason_codes"])

    async def test_wayback_dropped_and_reregistered_hijack(self):
        with patch.object(cf, "_check_dns_and_tls", new=AsyncMock(return_value=_clean_dns())):
            res = await cf.verify_counterparty(
                {"domain": "old-vendor.com"},
                rdap_fn=AsyncMock(return_value=_clean_rdap("old-vendor.com", age_days=200, created_utc="2026-06-01T00:00:00Z")),
                wayback_fn=lambda d: _clean_wb(first=2015, last=2026),
                sanctions_db=self.sanctions_db,
                signing_key_path=self.key_path,
            )
        self.assertEqual(res["verdict"], "REVIEW")
        self.assertIn("domain_dropped_and_reregistered", res["reason_codes"])
        self.assertEqual(res["checks"]["wayback_hijack"]["status"], "dropped_and_reregistered")

    async def test_multi_list_sanctions_exact_alias_and_stale(self):
        with patch.object(cf, "_lookup_gleif", new=AsyncMock(return_value={"status": "no_search_match"})):
            # UK FCDO alias exact match -> BLOCK
            r_uk = await cf.verify_counterparty(
                {"legal_name": "Alpha Crimson Holdings"},
                rdap_fn=AsyncMock(), wayback_fn=lambda d: {},
                sanctions_db=self.sanctions_db, signing_key_path=self.key_path,
            )
            self.assertEqual(r_uk["verdict"], "BLOCK")
            self.assertEqual(r_uk["checks"]["sanctions"]["matches"][0]["list_id"], "UK_FCDO")

            # UN SC reordered tokens -> REVIEW
            r_un = await cf.verify_counterparty(
                {"legal_name": "Line Freight Rogue"},
                rdap_fn=AsyncMock(), wayback_fn=lambda d: {},
                sanctions_db=self.sanctions_db, signing_key_path=self.key_path,
            )
            self.assertEqual(r_un["verdict"], "REVIEW")
            self.assertIn("sanctions_possible_match", r_un["reason_codes"])

            # Stale sanctions DB (>72h) MUST NOT return ALLOW
            stale_db = _build_test_sanctions_db(self.tmp_path / "stale", stale=True)
            r_stale = await cf.verify_counterparty(
                {"legal_name": "Totally Benign Bakery GmbH"},
                rdap_fn=AsyncMock(), wayback_fn=lambda d: {},
                sanctions_db=stale_db, signing_key_path=self.key_path,
            )
            self.assertEqual(r_stale["verdict"], "REVIEW")
            self.assertIn("sanctions_list_stale", r_stale["evidence_gaps"])

    async def test_vies_unavailable_caps_allow_to_review_while_wayback_allows_medium(self):
        with (
            patch.object(cf, "_check_dns_and_tls", new=AsyncMock(return_value=_clean_dns())),
            patch.object(cf, "_check_vies_extended", new=AsyncMock(return_value={"status": "unavailable"})),
        ):
            r_vies = await cf.verify_counterparty(
                {"domain": "acme-industrial.de", "vat": "DE123456789"},
                rdap_fn=AsyncMock(return_value=_clean_rdap()),
                wayback_fn=lambda d: _clean_wb(),
                sanctions_db=self.sanctions_db, signing_key_path=self.key_path,
            )
        self.assertEqual(r_vies["verdict"], "REVIEW")
        self.assertIn("vies_unavailable", r_vies["evidence_gaps"])

        with patch.object(cf, "_check_dns_and_tls", new=AsyncMock(return_value=_clean_dns())):
            r_wb = await cf.verify_counterparty(
                {"domain": "acme-industrial.de"},
                rdap_fn=AsyncMock(return_value=_clean_rdap()),
                wayback_fn=lambda d: {"error": "archive_unavailable"},
                sanctions_db=self.sanctions_db, signing_key_path=self.key_path,
            )
        self.assertEqual(r_wb["verdict"], "ALLOW")
        self.assertEqual(r_wb["confidence"], "medium")
        self.assertEqual(r_wb["evidence_gaps"], ["wayback_unavailable"])

    def test_ed25519_sign_verify_and_tamper_detection(self):
        receipt = signing.sign_receipt(
            inputs={"domain": "stripe.com"},
            assessment={"verdict": "ALLOW", "risk_score": 0, "confidence": "high", "reason_codes": [], "evidence_gaps": []},
            mode="production",
            key_path=self.key_path,
        )
        ok_res = signing.verify_receipt(receipt, key_path=self.key_path)
        self.assertTrue(ok_res["valid"])

        tampered = dict(receipt, verdict="BLOCK")
        bad_res = signing.verify_receipt(tampered, key_path=self.key_path)
        self.assertFalse(bad_res["valid"])
        self.assertEqual(bad_res["reason"], "signature_mismatch")

    def test_registrylens_pricing_and_legacy_retention(self):
        self.assertEqual(paid_catalog.price_euros("registrylens", "starter"), 39)
        self.assertEqual(paid_catalog.price_euros("registrylens", "builder"), 99)
        self.assertEqual(paid_catalog.price_euros("registrylens", "pro"), 249)
        self.assertEqual(paid_catalog.allowed_amounts_cents("registrylens", "starter"), {900, 3900})
        self.assertEqual(paid_catalog.allowed_amounts_cents("registrylens", "builder"), {1900, 9900})
        self.assertEqual(paid_catalog.allowed_amounts_cents("registrylens", "pro"), {4900, 24900})
        # Ensure MIG and siblings unaffected
        self.assertEqual(paid_catalog.price_euros("mig", "starter"), 29)
        self.assertEqual(paid_catalog.price_euros("edgescope", "starter"), 9)


if __name__ == "__main__":
    unittest.main()
