"""Compare four public observations in two supplied website trust receipts."""
from datetime import datetime, timezone
from ssl import cert_time_to_seconds

from . import trust_checks
from .public_utility import domain_name, utc_now


DESCRIPTION = "Compare two RegistryLens website trust receipts for the same domain and report evidence changes and gaps."
MAX_BODY_BYTES = 24 * 1024
CHECKS = (
    ("registration", "Registration record", "RDAP", {"registered", "not_found"}),
    ("archive", "Public archive history", trust_checks.ARCHIVE_SOURCE, {"observed", "no_sample"}),
    ("dns", "Public DNS", trust_checks.DNS_SOURCE, {"observed", "no_public_address"}),
    ("certificate", "HTTPS certificate", trust_checks.TLS_SOURCE, {"verified", "certificate_unverified"}),
)
_TIMESTAMP = {"type":"string","minLength":1,"maxLength":40}
_RECEIPT = {
    "type":"object","required":["domain","observed_at","findings"],
    "properties":{
        "domain":{"type":"string","minLength":1,"maxLength":254},
        "observed_at":_TIMESTAMP,
        "receipt_version":{"type":"integer","const":trust_checks.RECEIPT_VERSION},
        "findings":{"type":"array","maxItems":4,"items":{"type":"object",
                    "required":["label","status","source","observed_at","evidence"],
                    "properties":{"label":{"enum":[item[1] for item in CHECKS]},
                                  "status":{"type":"string","maxLength":32},
                                  "source":{"type":"string","maxLength":100},
                                  "observed_at":_TIMESTAMP,"evidence":{"type":"object"}}}},
    },
}
SCHEMA = {"type":"object","required":["baseline","current"],"additionalProperties":False,
          "properties":{"baseline":_RECEIPT,"current":_RECEIPT}}


def _timestamp(value):
    if not isinstance(value,str) or not 1<=len(value)<=40:
        raise ValueError
    parsed = datetime.fromisoformat(value[:-1]+"+00:00" if value.endswith("Z") else value)
    if parsed.tzinfo is None:
        raise ValueError
    return parsed.astimezone(timezone.utc)


def _optional_date(value):
    try:
        return _timestamp(value).isoformat()
    except (ValueError,OverflowError):
        return None


def _certificate_date(value):
    if not isinstance(value,str) or not 1<=len(value)<=40:
        return None
    try:
        return datetime.fromtimestamp(cert_time_to_seconds(value),timezone.utc).isoformat()
    except (ValueError,OverflowError,OSError):
        return None


def _text(value):
    if not isinstance(value,str) or len(value)>256:
        return None
    if not value.isprintable():
        return None
    return value.strip() or None


def _read_receipt(raw,side):
    try:
        if not isinstance(raw,dict) or not isinstance(raw.get("domain"),str):
            raise ValueError
        version=raw.get("receipt_version",1)
        if type(version) is not int or version!=trust_checks.RECEIPT_VERSION:
            raise ValueError
        domain=domain_name(raw["domain"])
        stamp=_timestamp(raw["observed_at"])
        rows=raw["findings"]
        if not isinstance(rows,list) or len(rows)>len(CHECKS):
            raise ValueError
        labels={item[1] for item in CHECKS}
        findings={}
        for row in rows:
            if not isinstance(row,dict) or not isinstance(row.get("label"),str):
                raise ValueError
            label=row["label"]
            if label not in labels or label in findings:
                raise ValueError
            if (not isinstance(row.get("status"),str) or not 1<=len(row["status"])<=32
                    or not isinstance(row.get("source"),str) or not 1<=len(row["source"])<=100
                    or not isinstance(row.get("evidence"),dict)):
                raise ValueError
            findings[label]=(row,_timestamp(row["observed_at"]))
        return domain,stamp,findings
    except (KeyError,ValueError,OverflowError):
        raise ValueError(f"Send a supported RegistryLens trust receipt as {side}.") from None


def _archive_values(row):
    fields=row["evidence"]
    limit,count=fields.get("sample_limit"),fields.get("sample_count")
    if type(limit) is not int or not 1<=limit<=10000 or type(count) is not int or not 0<=count<=limit:
        return None
    if fields.get("sample_limit_reached") is not False or count>=limit:
        return None
    if row["status"]=="no_sample":
        return {"sample_count":0} if count==0 else None
    first,last=fields.get("sample_first_year"),fields.get("sample_last_year")
    if count==0 or type(first) is not int or type(last) is not int or not 1996<=first<=last<=9999:
        return None
    return {"sample_count":count,"sample_first_year":first,"sample_last_year":last}


def _dns_values(row):
    fields=row["evidence"]
    count=fields.get("public_address_count")
    families=fields.get("families")
    if not isinstance(families,list) or families not in (["A","AAAA"],["AAAA","A"]):
        return None
    if type(count) is not int or not 0<=count<=65535 or (row["status"]=="observed")!=(count>0):
        return None
    return {"public_address_count":count}


def _optional_fields(check,row):
    fields=row["evidence"]
    if check=="registration" and row["status"]=="registered":
        return {"created_utc":_optional_date(fields.get("created_utc")),
                "expires_utc":_optional_date(fields.get("expires_utc")),
                "registrar":_text(fields.get("registrar"))}
    if check=="certificate" and row["status"]=="verified":
        return {"expires_utc":_certificate_date(fields.get("expires")),
                "issuer":_text(fields.get("issuer")),"protocol":_text(fields.get("protocol"))}
    return {}


def _change(field,before,after):
    return {"field":field,"before":before,"after":after}


def _compare_check(check,label,source,determinate,baseline,current,old_report_at,new_report_at):
    before=baseline.get(label)
    after=current.get(label)
    result={"check":check,"label":label,"source":source,"status":"unknown","changes":[],"unknown_fields":[],
            "baseline_observed_at":before[1].isoformat() if before else None,
            "current_observed_at":after[1].isoformat() if after else None}
    if before is None or after is None:
        return {**result,"reason":"finding_missing"}
    old,old_at=before
    new,new_at=after
    if old["source"]!=source or new["source"]!=source:
        return {**result,"reason":"source_mismatch"}
    if old_at>old_report_at or new_at>new_report_at:
        return {**result,"reason":"finding_after_receipt"}
    if new_at<old_at:
        return {**result,"reason":"current_finding_older"}
    if old["status"] not in determinate or new["status"] not in determinate:
        known=determinate|({"unknown","partial"} if check=="dns" else {"unknown"})
        return {**result,"reason":"source_evidence_incomplete",
                "baseline_source_status":old["status"] if old["status"] in known else "unrecognized",
                "current_source_status":new["status"] if new["status"] in known else "unrecognized"}
    changes=[]
    unknown=[]
    if old["status"]!=new["status"]:
        changes.append(_change("observation_status",old["status"],new["status"]))
    if check in {"archive","dns"}:
        project=_archive_values if check=="archive" else _dns_values
        old_values,new_values=project(old),project(new)
        if old_values is None or new_values is None:
            return {**result,"reason":"archive_sample_incomplete" if check=="archive" else "dns_evidence_incomplete"}
        if check=="archive" and old["evidence"]["sample_limit"]!=new["evidence"]["sample_limit"]:
            return {**result,"reason":"archive_sample_scope_changed"}
    else:
        old_values,new_values=_optional_fields(check,old),_optional_fields(check,new)
    for field in old_values.keys() & new_values.keys():
        left,right=old_values[field],new_values[field]
        if left is None or right is None:
            unknown.append(field)
        elif left!=right:
            changes.append(_change(field,left,right))
    if changes and old_at==new_at:
        return {**result,"reason":"conflicting_equal_observation_time"}
    return {**result,"status":"partial" if unknown else ("changed" if changes else "unchanged"),
            "changes":sorted(changes,key=lambda change:change["field"]),"unknown_fields":sorted(unknown)}


def compare(body):
    if set(body)!={"baseline","current"}:
        raise ValueError("Send one baseline and one current website trust receipt.")
    domain,old_at,before=_read_receipt(body["baseline"],"baseline")
    current_domain,new_at,after=_read_receipt(body["current"],"current")
    if domain!=current_domain:
        raise ValueError("Choose two trust receipts for the same normalized domain.")
    if new_at<old_at:
        raise ValueError("The current receipt must be at least as recent as the baseline.")
    findings=[_compare_check(*check,before,after,old_at,new_at) for check in CHECKS]
    incomplete=sum(item["status"] in {"partial","unknown"} for item in findings)
    return {"domain":domain,"observed_at":utc_now(),"comparison_basis":"caller_supplied_trust_receipts",
            "baseline_observed_at":old_at.isoformat(),"current_observed_at":new_at.isoformat(),
            "status":"unknown" if all(item["status"]=="unknown" for item in findings) else
                     ("partial" if incomplete else "complete"),
            "coverage":{"checks":len(findings),"fully_comparable":len(findings)-incomplete,
                        "with_changes":sum(bool(item["changes"]) for item in findings)},
            "findings":findings}
