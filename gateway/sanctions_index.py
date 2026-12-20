"""Local multi-list sovereign sanctions index (US OFAC SDN, UK FCDO, UN Security Council).

All three feeds are official government/intergovernmental XML publications with
no authentication barrier and commercial reuse permitted. Refreshed daily via
systemd timer into an atomic local SQLite database for sub-5ms screening.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import unicodedata
from xml.etree import ElementTree

import httpx

BASE_DIR = Path(__file__).resolve().parents[1]
DEFAULT_DB = Path(os.environ.get("RL_SANCTIONS_DB", str(BASE_DIR / "data" / "sanctions_index.db")))
STALE_HOURS = 72.0
MAX_BYTES = 55 * 1024 * 1024
MAX_MATCHES = 10

SOURCES = {
    "US_OFAC_SDN": {
        "label": "US Treasury OFAC SDN",
        "url": "https://www.treasury.gov/ofac/downloads/sdn.xml",
    },
    "UK_FCDO": {
        "label": "UK FCDO Sanctions List",
        "url": "https://sanctionslist.fcdo.gov.uk/docs/UK-Sanctions-List.xml",
    },
    "UN_SC": {
        "label": "UN Security Council Consolidated List",
        "url": "https://scsanctions.un.org/resources/xml/en/consolidated.xml",
    },
}

DISCLAIMER = (
    "Automated sanctions name screening requires human review before acting. "
    "A name match alone does not establish entity identity."
)


def normalize_name(raw: str) -> str:
    if not isinstance(raw, str):
        return ""
    decomposed = unicodedata.normalize("NFKD", raw.casefold())
    cleaned = "".join(ch if ch.isalnum() else " " for ch in decomposed if not unicodedata.combining(ch))
    return " ".join(cleaned.split())


def token_key(norm: str) -> str:
    tokens = sorted(set(norm.split()))
    return " ".join(tokens)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _safe_xml_check(raw: bytes) -> None:
    if not raw or len(raw) > MAX_BYTES or b"\x00" in raw or b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
        raise ValueError("Rejected unsafe or oversized XML payload")


def parse_ofac_sdn(raw: bytes) -> tuple[str, list[dict]]:
    _safe_xml_check(raw)
    root = None
    pub_date = ""
    rows: list[dict] = []
    for event, node in ElementTree.iterparse(BytesIO(raw), events=("start", "end")):
        if event == "start":
            node.tag = node.tag.rsplit("}", 1)[-1]
            if root is None:
                root = node
                if root.tag != "sdnList":
                    raise ValueError("Unexpected OFAC root")
        elif node.tag == "publshInformation":
            raw_d = (node.findtext("Publish_Date", "") or "").strip()
            try:
                pub_date = datetime.strptime(raw_d, "%m/%d/%Y").date().isoformat()
            except ValueError:
                pub_date = raw_d
            node.clear()
        elif node.tag == "sdnEntry":
            uid = (node.findtext("uid", "") or "").strip()
            primary = " ".join(
                v for f in ("firstName", "lastName") if (v := (node.findtext(f, "") or "").strip())
            )
            if uid and primary:
                aliases = []
                for aka in node.findall("akaList/aka"):
                    an = " ".join(
                        v for f in ("firstName", "lastName") if (v := (aka.findtext(f, "") or "").strip())
                    )
                    if an:
                        aliases.append(an)
                programs = sorted({p.text.strip() for p in node.findall("programList/program") if p.text and p.text.strip()})
                rows.append({
                    "uid": uid,
                    "primary_name": primary,
                    "entity_type": (node.findtext("sdnType", "") or "").strip() or "unknown",
                    "programs": programs,
                    "aliases": aliases,
                })
            node.clear()
    return pub_date or _utc_now()[:10], rows


def parse_un_consolidated(raw: bytes) -> tuple[str, list[dict]]:
    _safe_xml_check(raw)
    root = None
    pub_date = ""
    rows: list[dict] = []
    for event, node in ElementTree.iterparse(BytesIO(raw), events=("start", "end")):
        if event == "start":
            node.tag = node.tag.rsplit("}", 1)[-1]
            if root is None:
                root = node
                if root.tag != "CONSOLIDATED_LIST":
                    raise ValueError("Unexpected UN root")
                pub_date = (node.attrib.get("dateGenerated") or "")[:10]
        elif node.tag in ("INDIVIDUAL", "ENTITY"):
            uid = (node.findtext("DATAID", "") or node.findtext("REFERENCE_NUMBER", "") or "").strip()
            parts = [
                (node.findtext(f, "") or "").strip()
                for f in ("FIRST_NAME", "SECOND_NAME", "THIRD_NAME", "FOURTH_NAME")
            ]
            primary = " ".join(p for p in parts if p)
            if uid and primary:
                alias_tag = "INDIVIDUAL_ALIAS" if node.tag == "INDIVIDUAL" else "ENTITY_ALIAS"
                aliases = []
                for al in node.findall(alias_tag):
                    an = (al.findtext("ALIAS_NAME", "") or "").strip()
                    if an:
                        aliases.append(an)
                prog = (node.findtext("UN_LIST_TYPE", "") or "").strip()
                rows.append({
                    "uid": uid,
                    "primary_name": primary,
                    "entity_type": "Individual" if node.tag == "INDIVIDUAL" else "Entity",
                    "programs": [prog] if prog else [],
                    "aliases": aliases,
                })
            node.clear()
    return pub_date or _utc_now()[:10], rows


def parse_uk_fcdo(raw: bytes) -> tuple[str, list[dict]]:
    _safe_xml_check(raw)
    root = None
    pub_date = ""
    rows: list[dict] = []
    for event, node in ElementTree.iterparse(BytesIO(raw), events=("start", "end")):
        if event == "start":
            node.tag = node.tag.rsplit("}", 1)[-1]
            if root is None:
                root = node
                if root.tag != "Designations":
                    raise ValueError("Unexpected UK FCDO root")
        elif node.tag == "DateGenerated":
            raw_d = (node.text or "").strip()
            try:
                pub_date = datetime.strptime(raw_d, "%d/%m/%Y").date().isoformat()
            except ValueError:
                pub_date = raw_d
            node.clear()
        elif node.tag == "Designation":
            uid = (node.findtext("UniqueID", "") or "").strip()
            etype = (node.findtext("IndividualEntityShip", "") or "").strip() or "unknown"
            regime = (node.findtext("RegimeName", "") or "").strip()
            primary = ""
            aliases = []
            for nm in node.findall("Names/Name"):
                parts = [
                    (nm.findtext(f"Name{i}", "") or "").strip()
                    for i in (1, 2, 3, 4, 5, 6)
                ]
                full = " ".join(p for p in parts if p)
                if not full:
                    continue
                ntype = (nm.findtext("NameType", "") or "").strip().lower()
                if not primary and "primary" in ntype:
                    primary = full
                else:
                    aliases.append(full)
            if not primary and aliases:
                primary = aliases.pop(0)
            if uid and primary:
                rows.append({
                    "uid": uid,
                    "primary_name": primary,
                    "entity_type": etype,
                    "programs": [regime] if regime else [],
                    "aliases": aliases,
                })
            node.clear()
    return pub_date or _utc_now()[:10], rows


_PARSERS = {
    "US_OFAC_SDN": parse_ofac_sdn,
    "UK_FCDO": parse_uk_fcdo,
    "UN_SC": parse_un_consolidated,
}


def build_index_from_parsed(parsed: dict[str, tuple[str, list[dict], str]], db_path: Path = DEFAULT_DB) -> dict:
    """Write a complete sanctions SQLite index atomically."""
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = db_path.with_suffix(".db.tmp")
    if tmp.exists():
        tmp.unlink()
    now_utc = _utc_now()
    conn = sqlite3.connect(str(tmp))
    try:
        conn.executescript("""
        PRAGMA journal_mode=DELETE;
        CREATE TABLE lists (
            list_id TEXT PRIMARY KEY,
            label TEXT NOT NULL,
            source_url TEXT NOT NULL,
            published_date TEXT NOT NULL,
            fetched_utc TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            record_count INTEGER NOT NULL
        );
        CREATE TABLE entities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            list_id TEXT NOT NULL,
            uid TEXT NOT NULL,
            primary_name TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            programs_json TEXT NOT NULL
        );
        CREATE TABLE names (
            norm_name TEXT NOT NULL,
            token_key TEXT NOT NULL,
            raw_name TEXT NOT NULL,
            is_primary INTEGER NOT NULL,
            entity_id INTEGER NOT NULL
        );
        CREATE INDEX idx_names_norm ON names(norm_name);
        CREATE INDEX idx_names_tok ON names(token_key);
        """)
        summary = {}
        for list_id, (pub_date, rows, digest) in parsed.items():
            meta = SOURCES.get(list_id, {"label": list_id, "url": ""})
            conn.execute(
                "INSERT INTO lists VALUES (?,?,?,?,?,?,?)",
                (list_id, meta["label"], meta["url"], pub_date, now_utc, digest, len(rows)),
            )
            name_batch = []
            for row in rows:
                cur = conn.execute(
                    "INSERT INTO entities(list_id, uid, primary_name, entity_type, programs_json) VALUES (?,?,?,?,?)",
                    (list_id, row["uid"], row["primary_name"], row["entity_type"], json.dumps(row["programs"])),
                )
                eid = cur.lastrowid
                seen_norms = set()
                all_names = [(row["primary_name"], 1)] + [(a, 0) for a in row.get("aliases", ())]
                for raw_n, is_p in all_names:
                    norm = normalize_name(raw_n)
                    if not norm or norm in seen_norms:
                        continue
                    seen_norms.add(norm)
                    name_batch.append((norm, token_key(norm), raw_n, is_p, eid))
            conn.executemany("INSERT INTO names VALUES (?,?,?,?,?)", name_batch)
            summary[list_id] = {"published_date": pub_date, "records": len(rows), "indexed_names": len(name_batch)}
        conn.commit()
    finally:
        conn.close()
    os.replace(tmp, db_path)
    return summary


def refresh_all(db_path: Path = DEFAULT_DB) -> dict:
    parsed = {}
    with httpx.Client(follow_redirects=True, timeout=45, headers={"User-Agent": "RegistryLens/2.0"}) as client:
        for list_id, meta in SOURCES.items():
            resp = client.get(meta["url"])
            resp.raise_for_status()
            raw = resp.content
            digest = hashlib.sha256(raw).hexdigest()
            pub_date, rows = _PARSERS[list_id](raw)
            parsed[list_id] = (pub_date, rows, digest)
    return build_index_from_parsed(parsed, db_path=db_path)


def _list_status(conn: sqlite3.Connection, now_dt: datetime) -> tuple[list[dict], list[str]]:
    lists_info = []
    stale = []
    rows = conn.execute("SELECT list_id, label, source_url, published_date, fetched_utc, sha256, record_count FROM lists").fetchall()
    by_id = {r[0]: r for r in rows}
    for list_id, meta in SOURCES.items():
        r = by_id.get(list_id)
        if not r:
            stale.append(list_id)
            lists_info.append({"list_id": list_id, "label": meta["label"], "status": "missing", "stale": True})
            continue
        try:
            fetched_dt = datetime.fromisoformat(r[4])
            age_h = round((now_dt - fetched_dt).total_seconds() / 3600.0, 2)
        except ValueError:
            age_h = 999.0
        is_stale = age_h > STALE_HOURS
        if is_stale:
            stale.append(list_id)
        lists_info.append({
            "list_id": r[0],
            "label": r[1],
            "published_date": r[3],
            "fetched_utc": r[4],
            "age_hours": age_h,
            "record_count": r[6],
            "sha256_prefix": r[5][:16],
            "stale": is_stale,
        })
    return lists_info, stale


def screen_name(raw_name: str, db_path: Path = DEFAULT_DB, now_dt: datetime | None = None) -> dict:
    norm = normalize_name(raw_name)
    if not norm or len(norm) < 2:
        raise ValueError("Supply a name with at least 2 alphanumeric characters.")
    now_dt = now_dt or datetime.now(timezone.utc)
    db_path = Path(db_path)
    if not db_path.is_file():
        return {
            "status": "stale_or_unavailable",
            "query_normalized": norm,
            "matches": [],
            "lists_checked": [],
            "stale_lists": list(SOURCES.keys()),
            "disclaimer": DISCLAIMER,
        }
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
    try:
        lists_info, stale_lists = _list_status(conn, now_dt)
        tkey = token_key(norm)
        exact_rows = conn.execute(
            """
            SELECT e.list_id, e.uid, e.primary_name, e.entity_type, e.programs_json, n.raw_name, n.is_primary
            FROM names n JOIN entities e ON n.entity_id = e.id
            WHERE n.norm_name = ?
            LIMIT ?
            """,
            (norm, MAX_MATCHES),
        ).fetchall()
        tok_rows = conn.execute(
            """
            SELECT e.list_id, e.uid, e.primary_name, e.entity_type, e.programs_json, n.raw_name, n.is_primary
            FROM names n JOIN entities e ON n.entity_id = e.id
            WHERE n.token_key = ? AND n.norm_name != ?
            LIMIT ?
            """,
            (tkey, norm, MAX_MATCHES),
        ).fetchall()
    finally:
        conn.close()

    matches = []
    seen = set()
    for basis, rows in (("exact", exact_rows), ("reordered_tokens", tok_rows)):
        for r in rows:
            key = (r[0], r[1])
            if key in seen or len(matches) >= MAX_MATCHES:
                continue
            seen.add(key)
            matches.append({
                "list_id": r[0],
                "uid": r[1],
                "primary_name": r[2],
                "matched_name": r[5],
                "matched_field": "primary_name" if r[6] else "alias",
                "match_basis": basis,
                "entity_type": r[3],
                "programs": json.loads(r[4]),
                "human_review_required": True,
            })

    if any(m["match_basis"] == "exact" for m in matches):
        status = "exact_match"
    elif matches:
        status = "possible_match"
    elif stale_lists:
        status = "stale_or_unavailable"
    else:
        status = "no_match"

    return {
        "status": status,
        "query_normalized": norm,
        "match_count": len(matches),
        "matches": matches,
        "lists_checked": lists_info,
        "stale_lists": stale_lists,
        "disclaimer": DISCLAIMER,
    }


if __name__ == "__main__":
    if "--refresh" in sys.argv:
        res = refresh_all()
        print(json.dumps(res, indent=2))
    elif len(sys.argv) > 1:
        print(json.dumps(screen_name(" ".join(sys.argv[1:])), indent=2))
    else:
        print("Usage: sanctions_index.py --refresh | <name>")
