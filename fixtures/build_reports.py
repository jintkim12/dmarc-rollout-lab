"""Materialize synthetic receiver evidence. This generator does not import the evaluator."""
from datetime import date, datetime, timezone
from pathlib import Path
import shutil
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
NAMESPACE = "urn:ietf:params:xml:ns:dmarc-2.0"
DAY = 86400
STREAMS = [
    # Source, author domain, envelope domain, SPF verdict, counts by day and receiver.
    ("workforce", "192.0.2.10", "northstar.example", "northstar.example", "pass", [520, 410, 380, 290]),
    ("alerts", "198.51.100.25", "alerts.northstar.example", "relay.bulkdesk.example", "pass", [62, 48, 56, 34]),
    ("payroll", "203.0.113.40", "payroll.northstar.example", "bounce.paypost.example", "pass", [32, 24, 28, 16]),
    ("unknown-fail", "192.0.2.77", "northstar.example", "return.unknown.example", "fail", [10, 12, 13, 15]),
    ("unknown-pass", "203.0.113.40", "payroll.northstar.example", "postroom.example", "pass", [1, 2, 3, 4]),
]


def add(parent, tag, value):
    ET.SubElement(parent, tag).text = str(value)


def signatures(stream, scenario, day):
    if stream == "workforce":
        return [("bulkdesk.example", "pass", "provider")]
    if stream == "alerts":
        return [("bulkdesk.example", "pass", "provider"), ("northstar.example", "pass", "alerts-a")]
    if stream == "payroll":
        results = [("paypost.example", "pass", "vendor-a")]
        if scenario != "baseline":
            failed = scenario == "regression" and day == 1
            results.append(("payroll.northstar.example", "fail" if failed else "pass", "pay-b" if failed else "pay-a"))
        return results
    if stream == "unknown-pass":
        return [("payroll.northstar.example", "pass", "legacy")]
    return [("unknown.example", "fail", "unknown")]


def create(path, org, report_id, begin, end, scenario, slot=0, sample_limit=5):
    root = ET.Element("feedback", xmlns=NAMESPACE)
    add(root, "version", "1.0")
    meta = ET.SubElement(root, "report_metadata")
    add(meta, "org_name", org)
    add(meta, "email", "feedback@" + org.lower() + ".example")
    add(meta, "report_id", report_id)
    period = ET.SubElement(meta, "date_range")
    add(period, "begin", begin)
    add(period, "end", end)
    policy = ET.SubElement(root, "policy_published")
    for tag, value in [("domain", "northstar.example"), ("adkim", "r"), ("aspf", "r"), ("p", "none"), ("sp", "none"), ("testing", "n")]:
        add(policy, tag, value)
    for stream, ip, header, envelope, spf_result, counts in STREAMS[:sample_limit]:
        record = ET.SubElement(root, "record")
        row = ET.SubElement(record, "row")
        add(row, "source_ip", ip)
        add(row, "count", counts[slot])
        evaluated = ET.SubElement(row, "policy_evaluated")
        dkim_ok = stream in ("alerts", "unknown-pass") or (stream == "payroll" and scenario != "baseline" and not (scenario == "regression" and slot >= 2))
        add(evaluated, "disposition", "pass" if dkim_ok or stream == "workforce" else "none")
        add(evaluated, "dkim", "pass" if dkim_ok else "fail")
        add(evaluated, "spf", "pass" if stream == "workforce" else "fail")
        identifiers = ET.SubElement(record, "identifiers")
        add(identifiers, "envelope_from", envelope)
        add(identifiers, "header_from", header)
        auth = ET.SubElement(record, "auth_results")
        for domain, result, selector in signatures(stream, scenario, slot // 2):
            dkim = ET.SubElement(auth, "dkim")
            for tag, value in [("domain", domain), ("selector", selector), ("result", result)]:
                add(dkim, tag, value)
        spf = ET.SubElement(auth, "spf")
        for tag, value in [("domain", envelope), ("scope", "mfrom"), ("result", spf_result)]:
            add(spf, tag, value)
    ET.indent(root, space="  ")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(ET.tostring(root, encoding="utf-8", xml_declaration=True) + b"\n")


def generate():
    start = int(datetime(2026, 11, 18, tzinfo=timezone.utc).timestamp())
    for scenario in ("baseline", "repaired", "regression"):
        folder = HERE / scenario
        for slot in range(4):
            begin = start + DAY * (slot // 2)
            org = ("Meridian", "Beacon")[slot % 2]
            day = date.fromordinal(date(2026, 11, 18).toordinal() + slot // 2)
            create(folder / f"{day}-{org.lower()}.xml", org, f"{org[:2]}-{day}", begin, begin + DAY - 1, scenario, slot)
        shutil.copyfile(folder / "2026-11-18-beacon.xml", folder / "redelivery-beacon.xml")
    exceptions = HERE / "intake-exceptions"
    # Independent disputed feeds are excluded without disturbing either primary receiver.
    create(exceptions / "conflict-A.xml", "Delta", "D-42", start, start + DAY - 1, "baseline", sample_limit=1)
    create(exceptions / "conflict-B.xml", "Delta", "D-42", start, start + DAY - 1, "baseline", sample_limit=2)
    create(exceptions / "overlap-A.xml", "Zenith", "Z-81", start, start + 7199, "baseline", sample_limit=1)
    create(exceptions / "overlap-B.xml", "Zenith", "Z-82", start + 3600, start + 10799, "baseline", sample_limit=1)


if __name__ == "__main__":
    generate()
