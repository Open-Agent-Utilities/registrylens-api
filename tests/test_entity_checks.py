from unittest import IsolatedAsyncioTestCase, TestCase
from unittest.mock import AsyncMock, patch

from _shared_mirror import ofac_sdn as ofac, vat_iban


SDN = b"""<sdnList xmlns="urn:us:sdn"><publshInformation><Publish_Date>11/23/2026</Publish_Date>
<Record_Count>2</Record_Count></publshInformation><sdnEntry><uid>2</uid><firstName>Jose</firstName>
<lastName>Garcia</lastName><akaList><aka><type>a.k.a.</type><category>weak</category><firstName>Pablo</firstName><lastName>Garcia</lastName></aka>
</akaList></sdnEntry><sdnEntry><uid>3</uid><firstName>Garcia</firstName><lastName>Jose</lastName></sdnEntry></sdnList>"""


class EntityTests(TestCase):
    def test_iban_requires_structure_and_checksum(self):
        for value in ("GB82 WEST 1234 5698 7654 32","DE89 3704 0044 0532 0130 00","LT12 1000 0111 0100 1000"):
            output=vat_iban.iban_evidence(value)
            self.assertEqual(output["status"],"valid_format",output)
            self.assertNotIn(value,str(output))
        self.assertEqual(vat_iban.iban_evidence("GB83WEST12345698765432")["status"],"invalid_checksum")
        self.assertEqual(vat_iban.iban_evidence("GB82W3ST12345698765432")["status"],"invalid_format")
        self.assertEqual(vat_iban.iban_evidence("ZZ12345678")["status"],"unsupported_country")

    def test_vies_does_not_convert_failure_to_invalid(self):
        valid={"countryCode":"DE","vatNumber":"000000000","requestDate":"2026-12-01T10:00:00Z","valid":False}
        self.assertEqual(vat_iban.vat_result(valid,"DE","000000000")["status"],"invalid")
        with self.assertRaises(ValueError):
            vat_iban.vat_result({**valid,"errorWrappers":[{"error":"MS_UNAVAILABLE"}]},"DE","000000000")
        with self.assertRaises(ValueError):
            vat_iban.vat_result(valid,"DK","000000000")

    def test_sdn_ambiguous_names_aliases_and_publication_count(self):
        data=ofac.parse(SDN)
        hits=ofac.lookup(ofac.normalized("José Garcia"),data)
        self.assertEqual(hits["match_count"],2)
        self.assertTrue(all(match["human_review_required"] for match in hits["matches"]))
        self.assertEqual(hits["matches"][0]["matched_fields"][0]["basis"],"normalized_exact")
        alias=ofac.lookup("pablo garcia",data)["matches"][0]["matched_fields"][0]
        self.assertEqual((alias["field"],alias["alias_category"],alias["alias_type"]),("alias","weak","a.k.a."))
        self.assertEqual(ofac.lookup("unlisted",data)["status"],"no_name_match")
        with self.assertRaises(ValueError):
            ofac.parse(SDN.replace(b"Count>2",b"Count>3"))
        with self.assertRaises(ValueError):
            ofac._publisher_redirect("https://example.net/list.xml")


class OfflineIbanTests(IsolatedAsyncioTestCase):
    async def test_vat_unavailable_preserves_iban_and_iban_only_stays_local(self):
        with patch.object(vat_iban,"vat_evidence",new=AsyncMock(return_value={"status":"unavailable"})) as provider:
            one=await vat_iban.check({"iban":"GB82WEST12345698765432"})
            provider.assert_not_awaited()
            self.assertEqual(one["iban"]["status"],"valid_format")
            both=await vat_iban.check({"iban":"GB82WEST12345698765432","vat":"DE000000000"})
            self.assertEqual(both["vat"]["status"],"unavailable")
            self.assertEqual(both["iban"]["status"],"valid_format")
