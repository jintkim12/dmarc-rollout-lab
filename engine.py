"""Replay synthetic DMARC aggregate observations against two domain-alignment policies."""
import argparse
from collections import defaultdict
from datetime import datetime, timezone
from hashlib import sha256
from ipaddress import ip_address
from itertools import combinations
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent
NS = "urn:ietf:params:xml:ns:dmarc-2.0"
SCENARIOS = [
    ("baseline", "Before repair", "Payroll authenticates with its vendor's domain. The visible From domain has no aligned signature."),
    ("repaired", "After repair", "Payroll adds a passing signature using its exact From domain. Other sending streams and counts stay fixed."),
    ("regression", "Signing regression", "On day two the payroll signature under selector pay-b fails. The vendor's own signature still passes."),
]


def exactly(node, tag):
    matches = node.findall(tag)
    if len(matches) != 1:
        raise ValueError(f"expected one {tag}")
    return matches[0]


def value(node, tag):
    result = (exactly(node, tag).text or "").strip()
    if not result:
        raise ValueError(f"empty {tag}")
    return result


def domain(text):
    result = text.lower().removesuffix(".")
    if len(result) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                for label in result.split(".")):
        raise ValueError(f"unsupported DNS domain {text!r}")
    return result


def utc_day(seconds):
    if not 0 <= seconds <= 253402300799:
        raise ValueError("timestamp outside supported date range")
    return datetime.fromtimestamp(seconds, timezone.utc).date().isoformat()


def org_domain(name, registry):
    matches = [item for item in registry if name == item or name.endswith("." + item)]
    if not matches:
        raise ValueError(f"organizational boundary absent for {name}")
    return max(matches, key=len)


def read_record(node, registry, policy_domain):
    row = exactly(node, "row")
    evaluated = exactly(row, "policy_evaluated")
    identities = exactly(node, "identifiers")
    header = domain(value(identities, "header_from"))
    if header != policy_domain and not header.endswith("." + policy_domain):
        raise ValueError("author outside the reported policy domain")
    org_domain(header, registry)
    envelope = domain(value(identities, "envelope_from"))
    count = int(value(row, "count"))
    if count <= 0:
        raise ValueError("nonpositive aggregate count")
    result = {
        "ip": str(ip_address(value(row, "source_ip"))), "header_from": header,
        "envelope_from": envelope, "count": count, "spf": [], "dkim": [],
        "reported_spf": value(evaluated, "spf"), "reported_dkim": value(evaluated, "dkim"),
        "receiver_disposition": value(evaluated, "disposition"),
    }
    if any(result[key] not in ("pass", "fail") for key in ("reported_spf", "reported_dkim")):
        raise ValueError("invalid receiver alignment verdict")
    if result["receiver_disposition"] not in ("none", "quarantine", "reject", "pass"):
        raise ValueError("invalid receiver disposition")
    auth = exactly(node, "auth_results")
    for method in ("dkim", "spf"):
        for test in auth.findall(method):
            name = domain(value(test, "domain"))
            org_domain(name, registry)
            outcome = value(test, "result")
            allowed = {"pass", "fail", "none", "temperror", "permerror", "neutral", "policy"}
            if method == "spf":
                allowed.add("softfail")
            if outcome not in allowed:
                raise ValueError(f"unknown {method} result")
            check = {"domain": name, "result": outcome}
            if method == "dkim":
                check["selector"] = value(test, "selector")
            else:
                check["scope"] = test.findtext("scope", "mfrom")
                if name != envelope or check["scope"] != "mfrom":
                    raise ValueError("SPF identity does not match a supported MAIL FROM identity")
            result[method].append(check)
    if len(result["spf"]) > 1:
        raise ValueError("ambiguous SPF identity")
    return result


def parse_report(path, inventory):
    if path.stat().st_size > 2_000_000:
        raise ValueError("XML exceeds 2 MB fixture limit")
    body = path.read_bytes().decode("utf-8-sig")
    if "<!" in body:
        raise ValueError("XML declarations other than an XML prolog are outside this profile")
    root = ET.fromstring(body)
    if root.tag != "{" + NS + "}feedback":
        raise ValueError("unknown feedback namespace")
    # Strip only core element namespaces; extension elements cannot masquerade as core fields.
    for element in root.iter():
        element.tag = element.tag.removeprefix("{" + NS + "}") if element.tag.startswith("{") else "__unqualified__"
    meta = exactly(root, "report_metadata")
    period = exactly(meta, "date_range")
    begin, end = int(value(period, "begin")), int(value(period, "end"))
    if end < begin or utc_day(begin) != utc_day(end):
        raise ValueError("requires one UTC date per reporting interval")
    published = exactly(root, "policy_published")
    policy = domain(value(published, "domain"))
    if policy != inventory["author_policy"]:
        raise ValueError("policy outside this exercise")
    if (value(published, "p") != "none" or published.findtext("sp", "none") != "none"
            or any(published.findtext(mode, "r") != "r" for mode in ("adkim", "aspf"))):
        raise ValueError("exercise requires a relaxed monitoring policy in receiver reports")
    records = [read_record(node, inventory["org_domains"], policy) for node in root.findall("record")]
    if not records:
        raise ValueError("no record elements")
    fingerprint = sha256(ET.canonicalize(body, strip_text=True, rewrite_prefixes=True).encode()).hexdigest()
    return {
        "file": path.name, "reporter": value(meta, "org_name"), "report_id": value(meta, "report_id"),
        "policy": policy, "begin": begin, "end": end, "day": utc_day(begin),
        "fingerprint": fingerprint, "records": records,
    }


def ingest(paths, inventory):
    issues, reports = [], []
    files = sorted(paths)
    for path in files:
        try:
            reports.append(parse_report(path, inventory))
        except (ValueError, ET.ParseError) as error:
            issues.append({"file": path.name, "status": "quarantined", "reason": str(error)})
    groups = defaultdict(list)
    for report in reports:
        key = (report["reporter"].casefold(), report["policy"], report["report_id"])
        groups[key].append(report)
    excluded = {}
    for key, items in groups.items():
        if len({item["fingerprint"] for item in items}) > 1:
            excluded[key] = "Report ID reused for different content"
    # Check all disputed versions as well; an overlap has ambiguous coverage on both sides.
    for left, right in combinations(groups, 2):
        if left[:2] == right[:2] and any(a["begin"] <= b["end"] and b["begin"] <= a["end"]
                for a in groups[left] for b in groups[right]):
            for key in (left, right):
                excluded.setdefault(key, "Reporting intervals overlap for this receiver and policy")
    accepted = []
    for key, items in sorted(groups.items()):
        if key in excluded:
            issues.extend({"file": item["file"], "status": "quarantined", "reason": excluded[key]} for item in items)
        else:
            first, *copies = sorted(items, key=lambda item: item["file"])
            accepted.append(first)
            issues.extend({"file": copy["file"], "status": "duplicate", "reason": "Normalized XML matches " + first["file"]} for copy in copies)
    duplicates = sum(issue["status"] == "duplicate" for issue in issues)
    summary = {"files": len(files),
               "accepted": len(accepted), "duplicates": duplicates, "quarantined": len(issues) - duplicates,
               "issues": sorted(issues, key=lambda issue: issue["file"])}
    return sorted(accepted, key=lambda r: (r["begin"], r["reporter"])), summary


def source_index(inventory):
    result = {}
    for entry in inventory["approved"]:
        key = (str(ip_address(entry["ip"])), domain(entry["header_from"]), domain(entry["envelope_from"]))
        if key in result:
            raise ValueError("ambiguous owner-approved stream key")
        result[key] = entry
    return result


def evaluate(reports, inventory, mode):
    if mode not in ("strict", "relaxed"):
        raise ValueError("unsupported alignment policy")
    streams = source_index(inventory)
    rows = []
    for report in reports:
        for raw in report["records"]:
            entry = streams.get((raw["ip"], raw["header_from"], raw["envelope_from"]))
            row = {**raw, **{k: report[k] for k in ("day", "report_id", "reporter", "file")},
                   "source_id": entry["id"] if entry else "unattributed",
                   "source_label": entry["label"] if entry else "Unattributed",
                   "classification": "Approved" if entry else "Unattributed",
                   "approval": entry["approval"] if entry else None}
            for method in ("spf", "dkim"):
                row[method] = []
                for check in raw[method]:
                    matches = check["domain"] == raw["header_from"] if mode == "strict" else (
                        org_domain(check["domain"], inventory["org_domains"]) == org_domain(raw["header_from"], inventory["org_domains"]))
                    row[method].append({**check, "aligned": matches and check["result"] == "pass", "domain_matches": matches})
            row["aligned"] = any(c["aligned"] for m in ("dkim", "spf") for c in row[m])
            rows.append(row)
    def stats(subset):
        volume = sum(r["count"] for r in subset)
        aligned = sum(r["count"] for r in subset if r["aligned"])
        approved = [r for r in subset if r["classification"] == "Approved"]
        at_risk = sum(r["count"] for r in approved if not r["aligned"])
        approved_volume = sum(r["count"] for r in approved)
        return {"volume": volume, "aligned": aligned, "failed": volume - aligned, "approved_at_risk": at_risk,
                "approved_volume": approved_volume, "unattributed_volume": volume - approved_volume,
                "unattributed_failed": volume - aligned - at_risk}
    sources = []
    for source_id in dict.fromkeys(r["source_id"] for r in rows):
        subset = [r for r in rows if r["source_id"] == source_id]
        sources.append({"id": source_id, "label": subset[0]["source_label"], "classification": subset[0]["classification"],
                        **stats(subset), **{m + "_aligned": sum(r["count"] for r in subset if any(c["aligned"] for c in r[m]))
                                           for m in ("spf", "dkim")}})
    days = [{"day": d, **stats([r for r in rows if r["day"] == d])} for d in sorted({r["day"] for r in rows})]
    return {"id": mode, "label": mode.capitalize() + " alignment", "summary": stats(rows),
            "sources": sources, "days": days, "rows": rows}


def build(fixtures):
    inventory = json.loads((fixtures / "inventory.json").read_text(encoding="utf-8"))
    expected = json.loads((fixtures / "acceptance.json").read_text(encoding="utf-8"))
    scenarios = []
    for name, label, description in SCENARIOS:
        paths = list((fixtures / name).glob("*.xml")) + list((fixtures / "intake-exceptions").glob("*.xml"))
        reports, intake = ingest(paths, inventory)
        scenarios.append({"id": name, "label": label, "description": description, "ingestion": intake,
                          "policies": [evaluate(reports, inventory, m) for m in ("relaxed", "strict")]})
    return {"title": "Email Authentication Rollout Lab", "scenarios": scenarios, "expectations": expected,
            "notes": ["Counts are receiver aggregate observations. Message-level deduplication and delivery outcomes are unavailable.",
                      "Approved streams match a separately recorded source IP, author domain and envelope domain.",
                      "Relaxed alignment uses explicit organizational boundaries for the reserved exercise domains."]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixtures", type=Path, default=ROOT / "fixtures")
    parser.add_argument("--output", type=Path, default=ROOT / "report.json")
    parser.add_argument("--check", action="store_true", help="compare freshly computed output to the published report")
    args = parser.parse_args()
    report = build(args.fixtures)
    encoded = (json.dumps(report, indent=2, ensure_ascii=False) + "\n").encode()
    if args.check:
        if not args.output.exists() or args.output.read_bytes() != encoded:
            parser.exit(1, "Published report differs from fresh XML replay.\n")
    else:
        args.output.write_bytes(encoded)
    for scenario in report["scenarios"]:
        print(scenario["label"], [(policy["id"], policy["summary"]["approved_at_risk"]) for policy in scenario["policies"]])
