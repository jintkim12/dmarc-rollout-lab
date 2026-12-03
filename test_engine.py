import json
from pathlib import Path
import tempfile
import unittest

from engine import ROOT, build, domain, evaluate, ingest, org_domain, parse_report, source_index


FIXTURES = ROOT / "fixtures"
INVENTORY = json.loads((FIXTURES / "inventory.json").read_text())
BASE_FILE = FIXTURES / "baseline" / "2026-11-18-beacon.xml"


class CorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = build(FIXTURES)
        cls.views = {(s["id"], p["id"]): p for s in cls.report["scenarios"] for p in s["policies"]}

    def test_independent_acceptance_matrix(self):
        for expected in self.report["expectations"]:
            result = self.views[expected["scenario"], expected["policy"]]
            for key in ("volume", "approved_volume", "approved_at_risk", "unattributed_failed"):
                with self.subTest(expected=expected, key=key):
                    self.assertEqual(result["summary"][key], expected[key])

    def test_relaxed_reconciles_to_each_receiver_mechanism(self):
        for scenario in self.report["scenarios"]:
            for row in self.views[scenario["id"], "relaxed"]["rows"]:
                for method in ("dkim", "spf"):
                    self.assertEqual(any(test["aligned"] for test in row[method]), row["reported_" + method] == "pass")

    def test_per_day_and_source_conservation(self):
        for view in self.views.values():
            for key in ("aligned", "failed", "volume", "approved_at_risk"):
                self.assertEqual(view["summary"][key], sum(day[key] for day in view["days"]))
                self.assertEqual(view["summary"][key], sum(source[key] for source in view["sources"]))
            self.assertEqual(len(view["rows"]), 20)
            for row in view["rows"]:
                self.assertEqual(row["aligned"], any(c["aligned"] for c in row["spf"] + row["dkim"]))

    def test_regression_is_localized_to_payroll_day_two(self):
        prior = self.views["repaired", "relaxed"]["rows"]
        current = self.views["regression", "relaxed"]["rows"]
        changed = [new for old, new in zip(prior, current) if old["aligned"] != new["aligned"]]
        self.assertEqual({r["day"] for r in changed}, {"2026-11-19"})
        self.assertEqual({r["source_id"] for r in changed}, {"payroll"})
        self.assertEqual({r["reporter"] for r in changed}, {"Meridian", "Beacon"})
        self.assertEqual(sum(r["count"] for r in changed), 44)

    def test_multiple_dkim_results_need_one_passing_aligned_signature(self):
        row = next(r for r in self.views["repaired", "relaxed"]["rows"] if r["source_id"] == "payroll")
        self.assertEqual([c["aligned"] for c in row["dkim"]], [False, True])
        self.assertTrue(row["aligned"])
        failing = next(r for r in self.views["regression", "relaxed"]["rows"]
                       if r["source_id"] == "payroll" and r["day"] == "2026-11-19")
        self.assertTrue(failing["dkim"][1]["domain_matches"])
        self.assertFalse(failing["aligned"])

    def test_vendor_spf_pass_alone_does_not_align(self):
        row = next(r for r in self.views["baseline", "relaxed"]["rows"] if r["source_id"] == "payroll")
        self.assertEqual(row["spf"][0]["result"], "pass")
        self.assertFalse(row["spf"][0]["aligned"])
        self.assertFalse(row["aligned"])

    def test_exact_spf_pass_can_carry_dmarc(self):
        row = next(r for r in self.views["baseline", "strict"]["rows"] if r["source_id"] == "workforce")
        self.assertTrue(row["spf"][0]["aligned"])
        self.assertTrue(row["aligned"])
        self.assertFalse(any(c["aligned"] for c in row["dkim"]))

    def test_shared_ip_and_aligned_signatures_do_not_imply_approval(self):
        rows = self.views["repaired", "relaxed"]["rows"]
        pending = [r for r in rows if r["source_id"] == "unattributed" and r["aligned"]]
        self.assertEqual(sum(r["count"] for r in pending), 10)
        self.assertEqual({r["ip"] for r in pending}, {r["ip"] for r in rows if r["source_id"] == "payroll"})
        self.assertTrue(all(r["approval"] is None for r in pending))

    def test_schema_correct_snapshot(self):
        self.assertEqual(self.report, json.loads((ROOT / "report.json").read_text(encoding="utf-8")))


class IntakeTests(unittest.TestCase):
    def with_xml(self, transform):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        file = Path(tmp.name) / "test.xml"
        file.write_text(transform(BASE_FILE.read_text()), encoding="utf-8")
        return file

    def test_idempotent_when_deliveries_and_order_repeat(self):
        paths = list((FIXTURES / "baseline").glob("*.xml")) + list((FIXTURES / "intake-exceptions").glob("*.xml"))
        single, stats = ingest(paths, INVENTORY)
        repeats, repeat_stats = ingest(list(reversed(paths * 2)), INVENTORY)
        self.assertEqual(stats["files"], 9)
        self.assertEqual((stats["accepted"], stats["duplicates"], stats["quarantined"]), (4, 1, 4))
        self.assertEqual((repeat_stats["accepted"], repeat_stats["duplicates"], repeat_stats["quarantined"]), (4, 6, 8))
        self.assertEqual(evaluate(single, INVENTORY, "strict"), evaluate(repeats, INVENTORY, "strict"))

    def test_reformatted_xml_and_redelivery_are_equivalent(self):
        copy = self.with_xml(lambda s: s.replace("\n  ", "\n    "))
        reports, stats = ingest([BASE_FILE, copy], INVENTORY)
        self.assertEqual(len(reports), 1)
        self.assertEqual(stats["duplicates"], 1)

    def test_conflict_does_not_elect_an_arbitrary_winner(self):
        changed = self.with_xml(lambda s: s.replace("<count>410</count>", "<count>411</count>"))
        reports, stats = ingest([changed, BASE_FILE], INVENTORY)
        self.assertEqual(reports, [])
        self.assertEqual(stats["quarantined"], 2)

    def test_overlap_is_symmetric_and_inclusive(self):
        paths = list((FIXTURES / "intake-exceptions").glob("overlap*"))
        reports, stats = ingest(paths, INVENTORY)
        self.assertEqual(reports, [])
        self.assertTrue(all("overlap" in issue["reason"] for issue in stats["issues"]))
        self.assertEqual(stats["quarantined"], 2)

    def test_adjacent_periods_and_independent_receivers_can_coexist(self):
        paths = list((FIXTURES / "baseline").glob("2026*"))
        reports, stats = ingest(paths, INVENTORY)
        self.assertEqual(len(reports), 4)
        self.assertEqual(stats["quarantined"], 0)

    def test_scopes_and_namespaces_cannot_shift_which_identity_passed(self):
        for old, new in [("<scope>mfrom", "<scope>helo"),
                         ('urn:ietf:params:xml:ns:dmarc-2.0', 'urn:other'),
                         ("<header_from>northstar.example", "<header_from>outside.example")]:
            with self.subTest(new=new):
                file = self.with_xml(lambda s: s.replace(old, new))
                reports, stats = ingest([file], INVENTORY)
                self.assertFalse(reports)
                self.assertEqual(stats["quarantined"], 1)

    def test_undeclared_org_boundary_cannot_silently_fail_alignment(self):
        file = self.with_xml(lambda s: s.replace("paypost.example", "other.example"))
        with self.assertRaisesRegex(ValueError, "boundary absent"):
            parse_report(file, INVENTORY)

    def test_lookup_uses_label_boundaries_and_explicit_nested_orgs(self):
        self.assertEqual(domain("API.Northstar.Example."), "api.northstar.example")
        with self.assertRaises(ValueError):
            org_domain("fakenorthstar.example", INVENTORY["org_domains"])
        self.assertEqual(org_domain("team.eu.northstar.example", ["northstar.example", "eu.northstar.example"]),
                         "eu.northstar.example")

    def test_invalid_count_and_empty_xml_are_excluded(self):
        for transform in (lambda s: s.replace("<count>410</count>", "<count>-2</count>"), lambda _: ""):
            file = self.with_xml(transform)
            self.assertEqual(ingest([file], INVENTORY)[1]["quarantined"], 1)

    def test_ambiguous_approvals_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            source_index({**INVENTORY, "approved": INVENTORY["approved"] * 2})


if __name__ == "__main__":
    unittest.main()
