"""Independent VIES evidence and offline Swift IBAN format validation."""
import json
from pathlib import Path
import re

import httpx

from .public_utility import utc_now

DESCRIPTION = "Check one EU VAT registration through VIES, one IBAN format and checksum, or both."
SCHEMA = {"type":"object","minProperties":1,"additionalProperties":False,
          "properties":{"vat":{"type":"string","minLength":1,"maxLength":40},
                        "iban":{"type":"string","minLength":1,"maxLength":64}}}
VIES = "https://ec.europa.eu/taxation_customs/vies/rest-api/check-vat-number"
SWIFT = "https://www.swift.com/standards/data-standards/iban-international-bank-account-number"
REGISTRY_RELEASE = 103
VAT_COUNTRIES = frozenset("AT BE BG CY CZ DE DK EE EL ES FI FR HR HU IE IT LT LU LV MT NL PL PT RO SE SI SK XI".split())
FORMATS = json.loads(Path(__file__).with_name("iban_formats.json").read_text())
CLASSES = {"n":"[0-9]","a":"[A-Z]","c":"[A-Z0-9]"}
IBAN_FORMATS = {country:re.compile(country+"".join(CLASSES[kind]+"{"+count+"}"
                for count,kind in re.findall(r"([0-9]+)!([nac])",format_)))
                for country,format_ in FORMATS.items()}


def _normalize(raw):
    return raw.replace(" ","").upper() if raw.isascii() else ""


def iban_evidence(raw):
    base={"source":"Swift IBAN Registry","source_url":SWIFT,"registry_release":REGISTRY_RELEASE}
    iban=_normalize(raw)
    if not re.fullmatch(r"[A-Z]{2}[0-9]{2}[A-Z0-9]{1,30}",iban):
        return {**base,"status":"invalid_format","reason":"invalid_characters_or_length"}
    country=iban[:2]
    base["country"]=country
    rule=IBAN_FORMATS.get(country)
    if not rule:
        return {**base,"status":"unsupported_country"}
    if not rule.fullmatch(iban):
        return {**base,"status":"invalid_format","reason":"national_structure"}
    remainder=0
    for char in iban[4:]+iban[:4]:
        remainder=(remainder*(10 if char.isdigit() else 100)+int(char,36))%97
    return {**base,"status":"valid_format" if remainder==1 and 2<=int(iban[2:4])<=98 else "invalid_checksum"}


def vat_result(payload,country,number):
    if (not isinstance(payload,dict) or payload.get("error") or payload.get("errorWrappers")
            or payload.get("countryCode")!=country or payload.get("vatNumber")!=number
            or type(payload.get("valid")) is not bool
            or not isinstance(payload.get("requestDate"),str) or not payload["requestDate"]):
        raise ValueError("Unexpected VIES answer")
    return {"status":"valid" if payload["valid"] else "invalid","source_request_date":payload["requestDate"]}


async def vat_evidence(raw):
    base={"source":"European Commission VIES","source_url":VIES}
    vat=_normalize(raw)
    if not re.fullmatch(r"[A-Z]{2}[A-Z0-9]{2,14}",vat) or vat[:2] not in VAT_COUNTRIES:
        return {**base,"status":"invalid_input"}
    country,number=vat[:2],vat[2:]
    base["country"]=country
    try:
        async with httpx.AsyncClient(follow_redirects=False,timeout=8) as client:
            async with client.stream("POST",VIES,json={"countryCode":country,"vatNumber":number},
                                     headers={"Accept":"application/json"}) as response:
                response.raise_for_status()
                raw_response=bytearray()
                async for chunk in response.aiter_bytes(chunk_size=16384):
                    if len(raw_response)+len(chunk)>65536:
                        raise ValueError
                    raw_response.extend(chunk)
        return {**base,**vat_result(json.loads(raw_response),country,number)}
    except (httpx.HTTPError,ValueError,TypeError,KeyError,RecursionError):
        return {**base,"status":"unavailable"}


async def check(body):
    if not body or set(body)-{"vat","iban"}:
        raise ValueError("Send one VAT number, one IBAN, or both.")
    for key,limit in (("vat",40),("iban",64)):
        if key in body and (not isinstance(body[key],str) or not 1<=len(body[key])<=limit):
            raise ValueError("Supply the VAT number and IBAN as text within their length limits.")
    return {"observed_utc":utc_now(),
            "vat":await vat_evidence(body["vat"]) if "vat" in body else None,
            "iban":iban_evidence(body["iban"]) if "iban" in body else None}
