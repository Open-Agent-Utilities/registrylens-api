from copy import deepcopy
from unittest import IsolatedAsyncioTestCase, TestCase
from unittest.mock import patch

from _shared_mirror import trust_compare as compare, trust_checks as source


BASE="2026-10-01T10:00:00Z"
NOW="2026-12-01T10:00:00Z"


def report(stamp,domain="example.com"):
    return {"domain":domain,"observed_at":stamp,"findings":[
        source.finding("Registration record","registered","fixture","RDAP",stamp,
                       created_utc="2020-03-01T00:00:00Z",expires_utc="2027-03-01T00:00:00Z",registrar="Old Registrar"),
        source.finding("Public archive history","observed","fixture",source.ARCHIVE_SOURCE,stamp,
                       sample_count=10,sample_limit=200,sample_first_year=2020,sample_last_year=2024,sample_limit_reached=False),
        source.finding("Public DNS","observed","fixture",source.DNS_SOURCE,stamp,
                       public_address_count=2,families=["A","AAAA"]),
        source.finding("HTTPS certificate","verified","fixture",source.TLS_SOURCE,stamp,
                       expires="Mar  1 00:00:00 2027 GMT",issuer="Old Issuer",protocol="TLSv1.3"),
    ]}


def diff(old,new):
    result=compare.compare({"baseline":old,"current":new})
    return result,{item["check"]:item for item in result["findings"]}


class TrustComparisonTests(TestCase):
    def test_compare_four_sources_and_existing_unversioned_receipts(self):
        old=report(BASE,domain="Example.COM.")
        new=report(NOW)
        fields=[finding["evidence"] for finding in new["findings"]]
        fields[0]["registrar"]="New Registrar"
        fields[1]["sample_last_year"]=2025
        fields[2]["public_address_count"]=3
        fields[3]["expires"]="Mar  1 00:00:00 2028 GMT"
        result,checks=diff(old,new)
        self.assertEqual((result["domain"],result["status"],result["coverage"]["with_changes"]),
                         ("example.com","complete",4))
        for check,field in (("registration","registrar"),("archive","sample_last_year"),
                            ("dns","public_address_count"),("certificate","expires_utc")):
            self.assertEqual(checks[check]["status"],"changed")
            self.assertEqual(checks[check]["changes"][0]["field"],field)

    def test_partial_sources_and_missing_optional_field_preserve_known_evidence(self):
        old,new=report(BASE),report(NOW)
        new["findings"][0]["evidence"]["expires_utc"]=None
        new["findings"][0]["evidence"]["registrar"]="New Registrar"
        new["findings"][1]["evidence"]["sample_limit_reached"]=True
        new["findings"][2]["status"]="partial"
        new["findings"][3]["status"]="unknown"
        result,checks=diff(old,new)
        self.assertEqual(result["status"],"partial")
        self.assertEqual(checks["registration"]["unknown_fields"],["expires_utc"])
        self.assertEqual(checks["registration"]["changes"][0]["field"],"registrar")
        self.assertEqual(checks["archive"]["reason"],"archive_sample_incomplete")
        for check in ("archive","dns","certificate"):
            self.assertEqual(checks[check]["changes"],[])

    def test_determinate_status_transitions_are_source_observations(self):
        old,new=report(BASE),report(NOW)
        new["findings"][0].update(status="not_found",evidence={})
        new["findings"][1].update(status="no_sample",evidence={"sample_count":0,"sample_limit":200,
                                                               "sample_limit_reached":False})
        new["findings"][2].update(status="no_public_address",evidence={"public_address_count":0,"families":["A","AAAA"]})
        new["findings"][3].update(status="certificate_unverified",evidence={})
        _,checks=diff(old,new)
        self.assertEqual([item["status"] for item in checks.values()],["changed"]*4)
        self.assertEqual(checks["registration"]["changes"][0]["after"],"not_found")

    def test_reject_incompatible_or_ambiguous_shape(self):
        old=report(BASE)
        for new in (report(NOW,"another.example.com"),report("2026-09-01T10:00:00Z"),{**report(NOW),"receipt_version":2},
                    {**report(NOW),"domain":123}):
            with self.assertRaises(ValueError):
                diff(old,new)
        new=report(NOW)
        new["findings"][1]=deepcopy(new["findings"][0])
        with self.assertRaises(ValueError):
            diff(old,new)

    def test_stale_mismatched_and_missing_findings_remain_unknown(self):
        old,new=report(BASE),report(NOW)
        new["findings"][0]["observed_at"]="2026-09-01T10:00:00Z"
        new["findings"][1]["source"]="other provider"
        new["findings"][2]["observed_at"]="2027-01-01T10:00:00Z"
        del new["findings"][3]
        result,checks=diff(old,new)
        self.assertEqual(result["status"],"unknown")
        self.assertEqual([item["reason"] for item in checks.values()],
                         ["current_finding_older","source_mismatch","finding_after_receipt","finding_missing"])
        self.assertEqual(checks["certificate"]["baseline_observed_at"],"2026-10-01T10:00:00+00:00")
        self.assertIsNone(checks["certificate"]["current_observed_at"])

    def test_equal_source_timestamp_can_check_identity_but_not_changed_data(self):
        old,new=report(BASE),report(BASE)
        new["findings"][2]["evidence"]["public_address_count"]=3
        result,checks=diff(old,new)
        self.assertEqual(result["status"],"partial")
        self.assertEqual(checks["registration"]["status"],"unchanged")
        self.assertEqual(checks["dns"]["reason"],"conflicting_equal_observation_time")

    def test_archive_cap_and_scope_and_invalid_dns_count(self):
        old,new=report(BASE),report(NOW)
        new["findings"][1]["evidence"]["sample_limit"]=201
        new["findings"][2]["evidence"]["public_address_count"]=True
        _,checks=diff(old,new)
        self.assertEqual(checks["archive"]["reason"],"archive_sample_scope_changed")
        self.assertEqual(checks["dns"]["reason"],"dns_evidence_incomplete")


class TrustProducerTests(IsolatedAsyncioTestCase):
    async def test_real_producer_shape_round_trips_with_and_without_version(self):
        async def make_receipt(stamp, count):
            async def registration(_domain):
                return {"registration_status":"registered","observed_at":stamp,
                        "created_utc":"2020-03-01T00:00:00+00:00","expires_utc":"2027-03-01T00:00:00+00:00",
                        "registrar":"Fixture Registrar"}
            def archive(_domain):
                return {"snapshots_yearly_sample":count,"sample_limit":200,
                        "sample_limit_reached":False,"sample_first_year":2020,"sample_last_year":2025}
            def dns(_domain,family):
                return ["1.1.1.1"] if family=="A" else ["2606:4700:4700::1111"]
            def tls(_domain,_addresses):
                return {"status":"verified","expires":"Mar  1 00:00:00 2027 GMT",
                        "issuer":"Fixture Issuer","tls_version":"TLSv1.3"}
            with patch.object(source,"utc_now",return_value=stamp):
                return await source.website_evidence("example.com",registration,archive,dns=dns,tls=tls)

        old=await make_receipt(BASE,12)
        new=await make_receipt(NOW,13)
        self.assertEqual(old.pop("receipt_version"),new["receipt_version"])
        result,checks=diff(old,new)
        self.assertEqual(result["coverage"],{"checks":4,"fully_comparable":4,"with_changes":1})
        self.assertEqual(checks["archive"]["changes"],[{"field":"sample_count","before":12,"after":13}])
