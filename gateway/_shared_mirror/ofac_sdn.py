"""Name evidence from the official OFAC SDN list, with no identity decision."""
from datetime import datetime
import hashlib
from io import BytesIO
import re
import unicodedata
from urllib.parse import urlsplit
from xml.etree import ElementTree

import httpx

from .public_utility import utc_now

DESCRIPTION = "Find bounded name and alias candidates in the dated official OFAC SDN list for human review."
SCHEMA = {"type":"object","required":["name"],"additionalProperties":False,
          "properties":{"name":{"type":"string","minLength":1,"maxLength":140}}}
SOURCE = "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML"
PUBLISHED_HOST = "wc2h-sls-prod-public-published.s3.us-gov-west-1.amazonaws.com"
PUBLISHED_PATH = re.compile(r"/Published/[a-f0-9-]{36}/[0-9]{4}-[0-9]{2}-[0-9]{2}/[a-f0-9-]{36}/SDN\.XML",re.IGNORECASE)
MAX_BYTES = 48*1024*1024
MAX_MATCHES = 10


class SourceUnavailable(Exception):
    pass


def normalized(raw):
    decomposed=unicodedata.normalize("NFKD",raw.casefold())
    return " ".join("".join(char if char.isalnum() else " " for char in decomposed
                            if not unicodedata.combining(char)).split())


def request_name(body):
    value=body.get("name")
    if set(body)!={"name"} or not isinstance(value,str) or not 1<=len(value)<=140 or not normalized(value):
        raise ValueError("Send one name of up to 140 characters.")
    return normalized(value)


def _publisher_redirect(value):
    parsed=urlsplit(value or "")
    if (parsed.scheme!="https" or parsed.hostname!=PUBLISHED_HOST or parsed.port not in {None,443}
            or parsed.username is not None or not PUBLISHED_PATH.fullmatch(parsed.path) or parsed.fragment):
        raise ValueError("Unexpected publication redirect")
    return value


def _download():
    with httpx.Client(timeout=12,follow_redirects=False) as client:
        with client.stream("GET",SOURCE,headers={"Accept-Encoding":"identity"}) as response:
            if response.status_code!=302:
                return _bytes(response)
            location=_publisher_redirect(response.headers.get("location"))
        with client.stream("GET",location,headers={"Accept-Encoding":"identity"}) as response:
            return _bytes(response)


def _bytes(response):
    response.raise_for_status()
    size=0
    data=bytearray()
    for chunk in response.iter_bytes(chunk_size=65536):
        size+=len(chunk)
        if size>MAX_BYTES:
            raise ValueError("SDN file exceeds size limit")
        data.extend(chunk)
    return data


def _full_name(entry):
    return " ".join(value for field in ("firstName","lastName") if (value:=entry.findtext(field,"").strip()))


def _entry(element):
    uid=element.findtext("uid","")
    name=_full_name(element)
    if not uid.isdecimal() or not name:
        raise ValueError("Unexpected SDN record")
    aliases=tuple((alias,(entry.findtext("category") or "unknown").strip(),
                         (entry.findtext("type") or "unknown").strip())
                  for entry in element.findall("akaList/aka") if (alias:=_full_name(entry)))
    return {"uid":uid,"name":name,"entity_type":element.findtext("sdnType") or None,
            "programs":sorted({program.text for program in element.findall("programList/program") if program.text}),
            "countries":sorted({country.text for country in element.findall("addressList/address/country") if country.text}),
            "aliases":aliases}


def parse(raw):
    if not raw or len(raw)>MAX_BYTES or b"\x00" in raw or b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
        raise ValueError("Invalid SDN XML")
    root=None
    publication=None
    expected=None
    rows={}
    for event,node in ElementTree.iterparse(BytesIO(raw),events=("start","end")):
        if event=="start":
            node.tag=node.tag.rsplit("}",1)[-1]
            if root is None:
                root=node
                if root.tag!="sdnList":
                    raise ValueError("Unexpected SDN list")
        elif node.tag=="publshInformation":
            publication=datetime.strptime(node.findtext("Publish_Date",""),"%m/%d/%Y").date().isoformat()
            expected=int(node.findtext("Record_Count",""))
            root.remove(node)
        elif node.tag=="sdnEntry":
            row=_entry(node)
            if row["uid"] in rows or len(rows)>=50000:
                raise ValueError("Invalid SDN count or identity")
            rows[row["uid"]]=row
            root.remove(node)
    if not publication or not rows or len(rows)!=expected:
        raise ValueError("Incomplete SDN publication")
    tokens={}
    for uid,row in rows.items():
        names=[("primary_name",row["name"],"",""),
               *(("alias",name,category,kind) for name,category,kind in row["aliases"])]
        for field,name,category,kind in names:
            cleaned=normalized(name)
            if cleaned:
                tokens.setdefault(tuple(sorted(cleaned.split())),[]).append((uid,field,name,cleaned,category,kind))
    return {"publication_date":publication,"downloaded_utc":utc_now(),"sha256":hashlib.sha256(raw).hexdigest(),
            "rows":rows,"tokens":tokens}


def snapshot():
    try:
        return parse(_download())
    except (httpx.HTTPError,ValueError,TypeError,KeyError,ElementTree.ParseError):
        raise SourceUnavailable from None


def lookup(name,publication):
    hits={}
    for uid,field,display,cleaned,category,kind in publication["tokens"].get(tuple(sorted(name.split())),()):
        hits.setdefault(uid,set()).add((field,display,"normalized_exact" if cleaned==name else "same_tokens",category,kind))
    ordered=sorted(hits, key=lambda uid:(not any(match[2]=="normalized_exact" for match in hits[uid]),int(uid)))
    matches=[]
    for uid in ordered[:MAX_MATCHES]:
        row={key:value for key,value in publication["rows"][uid].items() if key!="aliases"}
        fields=[{"field":field,"name":display,"basis":basis,
                 **({"alias_category":category,"alias_type":kind} if field=="alias" else {})}
                for field,display,basis,category,kind in sorted(hits[uid])[:10]]
        matches.append({**row,"matched_fields":fields,
                        "human_review_required":True})
    return {"status":"name_candidates" if matches else "no_name_match",
            "source":"OFAC SDN","source_url":SOURCE,"publication_date":publication["publication_date"],
            "source_downloaded_utc":publication["downloaded_utc"],"source_sha256":publication["sha256"],
            "matches":matches,"match_count":len(hits),"truncated":len(hits)>MAX_MATCHES}
