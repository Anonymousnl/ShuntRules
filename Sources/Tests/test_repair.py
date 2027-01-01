import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import yaml

from Sources.Core.config import load_auto_excludes
from Sources.Core.model import normalize_rule
from Sources.Core.repair import main as repair_main
from Sources.Core.repair import repair_duplicates


def rule_key(text: str):
    kind, _, rest = text.partition(",")
    value, _, option = rest.partition(",")
    parsed = normalize_rule(kind, value, (option,) if option else ())
    assert parsed is not None, text
    return parsed.key


def write_dist(root: Path, categories: dict[str, list[str]]) -> None:
    (root / "Loon").mkdir(parents=True)
    rows = []
    for name, lines in categories.items():
        (root / "Loon" / f"{name}.lsr").write_text(
            "".join(f"{line}\n" for line in lines), encoding="utf-8"
        )
        rows.append({"name": name, "policy": "PROXY", "Loon": len(lines), "Mihomo": len(lines)})
    total = sum(len(lines) for lines in categories.values())
    manifest = {
        "categories": rows,
        "extras": [],
        "order": list(categories),
        "totals": {"Loon": total, "Mihomo": total},
        "grand_totals": {"Loon": total, "Mihomo": total},
        "source_count": 0,
        "sources": [],
    }
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")


def write_report(path: Path, issues: list[dict]) -> None:
    path.write_text(json.dumps(issues), encoding="utf-8")


def load_overlay(path: Path) -> dict[str, list[str]]:
    return {
        name: [rule.render("Loon") for rule in rules]
        for name, rules in load_auto_excludes(path).items()
    }


class RepairTests(unittest.TestCase):
    def test_previous_owner_keeps_rule_and_newcomer_is_excluded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "previous"
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            rule = "DOMAIN-SUFFIX,grok.com"
            write_dist(previous, {"A": [rule, "DOMAIN,a.example"], "B": ["DOMAIN,b.example"]})
            write_dist(
                current,
                {"A": [rule, "DOMAIN,a.example"], "B": [rule, "DOMAIN,b.example"]},
            )
            write_report(
                report,
                [
                    {
                        "check": "duplicate",
                        "category": "A/B",
                        "message": "1 exact rule(s) in two policies",
                        "samples": [rule],
                    }
                ],
            )

            added, removed, unresolved = repair_duplicates(report, current, previous, overlay)

            self.assertEqual(unresolved, [])
            self.assertEqual(added, {"B": [rule]})
            self.assertEqual(removed, {})
            self.assertEqual(load_overlay(overlay), {"B": [rule]})
            text = overlay.read_text(encoding="utf-8")
            self.assertEqual(repair_duplicates(report, current, previous, overlay), ({}, {}, []))
            self.assertEqual(overlay.read_text(encoding="utf-8"), text)

    def test_repair_accepts_utf8_bom_report_and_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "previous"
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            rule = "DOMAIN-SUFFIX,grok.com"
            write_dist(previous, {"A": [rule, "DOMAIN,a.example"], "B": ["DOMAIN,b.example"]})
            write_dist(
                current,
                {"A": [rule, "DOMAIN,a.example"], "B": [rule, "DOMAIN,b.example"]},
            )
            write_report(
                report,
                [
                    {
                        "check": "duplicate",
                        "category": "A/B",
                        "message": "1 exact rule(s) in two policies",
                        "samples": [rule],
                    }
                ],
            )
            report.write_bytes(b"\xef\xbb\xbf" + report.read_bytes())
            manifest = current / "manifest.json"
            manifest.write_bytes(b"\xef\xbb\xbf" + manifest.read_bytes())

            added, removed, unresolved = repair_duplicates(report, current, previous, overlay)

            self.assertEqual(unresolved, [])
            self.assertEqual(added, {"B": [rule]})
            self.assertEqual(removed, {})

    def test_all_duplicates_are_fixed_even_when_report_samples_are_truncated(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "previous"
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            rules = [f"DOMAIN,d{i}.example" for i in range(12)]
            write_dist(previous, {"A": rules, "B": ["DOMAIN,b.example"]})
            write_dist(current, {"A": rules, "B": rules + ["DOMAIN,b.example"]})
            write_report(
                report,
                [
                    {
                        "check": "duplicate",
                        "category": "A/B",
                        "message": "12 exact rule(s) in two policies",
                        "samples": rules[:10],
                    }
                ],
            )

            added, removed, unresolved = repair_duplicates(report, current, previous, overlay)

            self.assertEqual(unresolved, [])
            self.assertEqual(removed, {})
            self.assertEqual(len(added["B"]), 12)
            self.assertEqual(set(added["B"]), set(rules))

    def test_three_category_newcomers_are_excluded_from_single_previous_owner(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "previous"
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            rule = "DOMAIN-SUFFIX,grok.com"
            write_dist(previous, {"A": [rule, "DOMAIN,a.example"], "B": ["DOMAIN,b.example"], "C": ["DOMAIN,c.example"]})
            write_dist(
                current,
                {"A": [rule, "DOMAIN,a.example"], "B": [rule, "DOMAIN,b.example"], "C": [rule, "DOMAIN,c.example"]},
            )
            write_report(
                report,
                [
                    {"check": "duplicate", "category": "A/B", "message": "duplicate", "samples": []},
                    {"check": "duplicate", "category": "A/C", "message": "duplicate", "samples": []},
                    {"check": "duplicate", "category": "B/C", "message": "duplicate", "samples": []},
                ],
            )

            added, removed, unresolved = repair_duplicates(report, current, previous, overlay)

            self.assertEqual(unresolved, [])
            self.assertEqual(removed, {})
            self.assertEqual(added, {"B": [rule], "C": [rule]})
            self.assertEqual(load_overlay(overlay), {"B": [rule], "C": [rule]})

    def test_category_outside_reported_pairs_is_not_touched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "previous"
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            rule = "DOMAIN-SUFFIX,grok.com"
            write_dist(previous, {"A": [rule, "DOMAIN,a.example"], "B": ["DOMAIN,b.example"], "C": ["DOMAIN,c.example"]})
            write_dist(
                current,
                {"A": [rule, "DOMAIN,a.example"], "B": [rule, "DOMAIN,b.example"], "C": [rule, "DOMAIN,c.example"]},
            )
            write_report(report, [{"check": "duplicate", "category": "A/B", "message": "duplicate", "samples": []}])

            added, removed, unresolved = repair_duplicates(report, current, previous, overlay)

            self.assertEqual(unresolved, [])
            self.assertEqual(removed, {})
            self.assertEqual(added, {"B": [rule]})
            loaded = load_overlay(overlay)
            self.assertEqual(loaded, {"B": [rule]})
            self.assertNotIn("C", loaded)

    def test_external_previous_owner_keeps_rule_and_excludes_component(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "previous"
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            rule = "DOMAIN-SUFFIX,grok.com"
            write_dist(previous, {"A": ["DOMAIN,a.example"], "B": ["DOMAIN,b.example"], "C": [rule]})
            write_dist(
                current,
                {"A": [rule, "DOMAIN,a.example"], "B": [rule, "DOMAIN,b.example"], "C": [rule]},
            )
            write_report(report, [{"check": "duplicate", "category": "A/B", "message": "duplicate", "samples": []}])

            added, removed, unresolved = repair_duplicates(report, current, previous, overlay)

            self.assertEqual(unresolved, [])
            self.assertEqual(removed, {})
            self.assertEqual(added, {"A": [rule], "B": [rule]})
            self.assertEqual(load_overlay(overlay), {"A": [rule], "B": [rule]})

    def test_multiple_external_previous_owners_keep_rule_and_exclude_component(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "previous"
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            rule = "DOMAIN-SUFFIX,grok.com"
            write_dist(
                previous,
                {"A": ["DOMAIN,a.example"], "B": ["DOMAIN,b.example"], "C": [rule], "D": [rule]},
            )
            write_dist(
                current,
                {
                    "A": [rule, "DOMAIN,a.example"],
                    "B": [rule, "DOMAIN,b.example"],
                    "C": [rule],
                    "D": [rule],
                },
            )
            write_report(report, [{"check": "duplicate", "category": "A/B", "message": "duplicate", "samples": []}])

            added, removed, unresolved = repair_duplicates(report, current, previous, overlay)

            self.assertEqual(unresolved, [])
            self.assertEqual(removed, {})
            self.assertEqual(added, {"A": [rule], "B": [rule]})
            self.assertEqual(load_overlay(overlay), {"A": [rule], "B": [rule]})

    def test_external_previous_owner_no_longer_holding_is_unresolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "previous"
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            rule = "DOMAIN-SUFFIX,grok.com"
            write_dist(previous, {"A": ["DOMAIN,a.example"], "B": ["DOMAIN,b.example"], "C": [rule]})
            write_dist(
                current,
                {"A": [rule, "DOMAIN,a.example"], "B": [rule, "DOMAIN,b.example"], "C": ["DOMAIN,c.example"]},
            )
            write_report(report, [{"check": "duplicate", "category": "A/B", "message": "duplicate", "samples": []}])

            added, removed, unresolved = repair_duplicates(report, current, previous, overlay)

            self.assertEqual((added, removed), ({}, {}))
            self.assertEqual(len(unresolved), 1)
            self.assertIn("new in both categories", unresolved[0])
            self.assertFalse(overlay.exists())

    def test_internal_owner_ignores_external_allowed_overlap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "previous"
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            rule = "DOMAIN-SUFFIX,grok.com"
            write_dist(previous, {"A": [rule], "B": ["DOMAIN,b.example"], "C": [rule]})
            write_dist(
                current,
                {"A": [rule], "B": [rule, "DOMAIN,b.example"], "C": [rule]},
            )
            write_report(report, [{"check": "duplicate", "category": "A/B", "message": "duplicate", "samples": []}])

            added, removed, unresolved = repair_duplicates(report, current, previous, overlay)

            self.assertEqual(unresolved, [])
            self.assertEqual(removed, {})
            self.assertEqual(added, {"B": [rule]})
            self.assertEqual(load_overlay(overlay), {"B": [rule]})

    def test_mixed_owner_directions_in_one_pair_are_reconciled(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "previous"
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            rule_a = "DOMAIN,owned-by-a.example"
            rule_b = "DOMAIN,owned-by-b.example"
            write_dist(previous, {"A": [rule_a], "B": [rule_b]})
            write_dist(current, {"A": [rule_a, rule_b], "B": [rule_a, rule_b]})
            write_report(report, [{"check": "duplicate", "category": "A/B", "message": "duplicate", "samples": []}])

            added, removed, unresolved = repair_duplicates(report, current, previous, overlay)

            self.assertEqual(unresolved, [])
            self.assertEqual(removed, {})
            self.assertEqual(added, {"A": [rule_b], "B": [rule_a]})
            self.assertEqual(load_overlay(overlay), {"A": [rule_b], "B": [rule_a]})

    def test_locally_curated_loser_is_unresolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "previous"
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            rule = "DOMAIN-SUFFIX,grok.com"
            sentinel = "# keep\nversion: 1\nexclude: {}\n"
            overlay.write_text(sentinel, encoding="utf-8")
            write_dist(previous, {"A": [rule], "B": ["DOMAIN,b.example"]})
            write_dist(current, {"A": [rule], "B": [rule, "DOMAIN,b.example"]})
            write_report(report, [{"check": "duplicate", "category": "A/B", "message": "duplicate", "samples": []}])

            added, removed, unresolved = repair_duplicates(
                report, current, previous, overlay, local_rules={"B": {rule_key(rule)}}
            )

            self.assertEqual((added, removed), ({}, {}))
            self.assertEqual(len(unresolved), 1)
            self.assertIn("locally curated", unresolved[0])
            self.assertIn(rule, unresolved[0])
            self.assertIn("B", unresolved[0])
            self.assertEqual(overlay.read_text(encoding="utf-8"), sentinel)

    def test_locally_curated_owner_still_excludes_upstream_loser(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "previous"
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            rule = "DOMAIN-SUFFIX,grok.com"
            write_dist(previous, {"A": [rule], "B": ["DOMAIN,b.example"]})
            write_dist(current, {"A": [rule], "B": [rule, "DOMAIN,b.example"]})
            write_report(report, [{"check": "duplicate", "category": "A/B", "message": "duplicate", "samples": []}])

            added, removed, unresolved = repair_duplicates(
                report, current, previous, overlay, local_rules={"A": {rule_key(rule)}}
            )

            self.assertEqual(unresolved, [])
            self.assertEqual(removed, {})
            self.assertEqual(added, {"B": [rule]})
            self.assertEqual(load_overlay(overlay), {"B": [rule]})

    def test_same_category_pair_in_report_is_unresolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "previous"
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            rule = "DOMAIN-SUFFIX,grok.com"
            write_dist(previous, {"A": [rule]})
            write_dist(current, {"A": [rule]})
            write_report(report, [{"check": "duplicate", "category": "A/A", "message": "duplicate", "samples": []}])

            added, removed, unresolved = repair_duplicates(report, current, previous, overlay)

            self.assertEqual((added, removed), ({}, {}))
            self.assertEqual(len(unresolved), 1)
            self.assertIn("invalid duplicate category pair", unresolved[0])
            self.assertFalse(overlay.exists())

    def test_overlay_reconciliation_adds_new_removes_stale_and_canonicalizes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "previous"
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            rules = ["DOMAIN,z.example", "DOMAIN,a.example"]
            write_dist(previous, {"A": rules + ["DOMAIN,a-own.example"], "B": ["DOMAIN,b.example"]})
            write_dist(
                current,
                {"A": rules + ["DOMAIN,a-own.example"], "B": ["DOMAIN,b.example"] + rules},
            )
            overlay.write_text(
                "version: 1\n"
                "exclude:\n"
                "  C:\n"
                "  - DOMAIN,old.example\n"
                "  - DOMAIN,old.example\n"
                "  B:\n"
                "  - DOMAIN,a.example\n"
                "  - DOMAIN,stale.example\n",
                encoding="utf-8",
            )
            write_report(report, [{"check": "duplicate", "category": "A/B", "message": "duplicate", "samples": []}])

            added, removed, unresolved = repair_duplicates(report, current, previous, overlay)

            self.assertEqual(unresolved, [])
            self.assertEqual(added, {"B": ["DOMAIN,z.example"]})
            self.assertEqual(
                removed,
                {"B": ["DOMAIN,stale.example"], "C": ["DOMAIN,old.example"]},
            )
            payload = yaml.safe_load(overlay.read_text(encoding="utf-8"))
            self.assertEqual(list(payload["exclude"]), ["B"])
            self.assertEqual(payload["exclude"]["B"], ["DOMAIN,a.example", "DOMAIN,z.example"])
            leftovers = [item.name for item in root.iterdir() if item.name.startswith(".auto-exclude.")]
            self.assertEqual(leftovers, [])

    def test_existing_entry_already_satisfied_is_not_rewritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "previous"
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            rule = "DOMAIN-SUFFIX,grok.com"
            write_dist(previous, {"A": [rule], "B": ["DOMAIN,b.example"]})
            write_dist(current, {"A": [rule], "B": [rule, "DOMAIN,b.example"]})
            sentinel = (
                "# keep\nversion: 1\nexclude:\n  B:\n  - DOMAIN-SUFFIX,grok.com\n"
            )
            overlay.write_text(sentinel, encoding="utf-8")
            write_report(report, [{"check": "duplicate", "category": "A/B", "message": "duplicate", "samples": []}])

            added, removed, unresolved = repair_duplicates(report, current, previous, overlay)

            self.assertEqual((added, removed, unresolved), ({}, {}, []))
            self.assertEqual(overlay.read_text(encoding="utf-8"), sentinel)

    def test_stale_entry_is_pruned_when_conflict_disappears(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "previous"
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            rule = "DOMAIN-SUFFIX,grok.com"
            write_dist(previous, {"A": [rule], "B": ["DOMAIN,b.example"]})
            write_dist(current, {"A": ["DOMAIN,a.example"], "B": [rule, "DOMAIN,b.example"]})
            overlay.write_text(
                "version: 1\nexclude:\n  B:\n"
                f"  - {rule}\n  - {rule}\n",
                encoding="utf-8",
            )
            write_report(report, [])

            added, removed, unresolved = repair_duplicates(report, current, previous, overlay)

            self.assertEqual(unresolved, [])
            self.assertEqual(added, {})
            self.assertEqual(removed, {"B": [rule]})
            payload = yaml.safe_load(overlay.read_text(encoding="utf-8"))
            self.assertEqual(payload["exclude"], {})
            self.assertEqual(load_overlay(overlay), {})
            leftovers = [item.name for item in root.iterdir() if item.name.startswith(".auto-exclude.")]
            self.assertEqual(leftovers, [])

    def test_mixed_fatal_issue_leaves_overlay_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "previous"
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            sentinel = (
                "# keep\nversion: 1\nexclude:\n  B:\n  - DOMAIN,stale.example\n"
            )
            overlay.write_text(sentinel, encoding="utf-8")
            rule = "DOMAIN-SUFFIX,grok.com"
            write_dist(previous, {"A": [rule, "DOMAIN,a.example"], "B": ["DOMAIN,b.example"]})
            write_dist(current, {"A": [rule, "DOMAIN,a.example"], "B": [rule, "DOMAIN,b.example"]})
            write_report(
                report,
                [
                    {"check": "duplicate", "category": "A/B", "message": "duplicate", "samples": []},
                    {"check": "banned", "category": "A", "message": "bad", "samples": []},
                ],
            )

            added, removed, unresolved = repair_duplicates(report, current, previous, overlay)

            self.assertEqual((added, removed), ({}, {}))
            self.assertEqual(len(unresolved), 1)
            self.assertIn("[banned]", unresolved[0])
            self.assertEqual(overlay.read_text(encoding="utf-8"), sentinel)

    def test_multiple_previous_owners_is_unresolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "previous"
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            rule = "DOMAIN-SUFFIX,grok.com"
            write_dist(previous, {"A": [rule], "B": [rule], "C": ["DOMAIN,c.example"]})
            write_dist(current, {"A": [rule], "B": [rule], "C": [rule, "DOMAIN,c.example"]})
            write_report(
                report,
                [
                    {"check": "duplicate", "category": "A/B", "message": "duplicate", "samples": []},
                    {"check": "duplicate", "category": "A/C", "message": "duplicate", "samples": []},
                    {"check": "duplicate", "category": "B/C", "message": "duplicate", "samples": []},
                ],
            )

            added, removed, unresolved = repair_duplicates(report, current, previous, overlay)

            self.assertEqual((added, removed), ({}, {}))
            self.assertEqual(len(unresolved), 1)
            self.assertIn("present in multiple categories before: A, B", unresolved[0])
            self.assertFalse(overlay.exists())

    def test_new_in_both_categories_is_unresolved_and_overlay_is_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "previous"
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            sentinel = "# keep\nversion: 1\nexclude: {}\n"
            overlay.write_text(sentinel, encoding="utf-8")
            write_dist(previous, {"A": ["DOMAIN,a.example"], "B": ["DOMAIN,b.example"]})
            write_dist(
                current,
                {
                    "A": ["DOMAIN,a.example", "DOMAIN-SUFFIX,new.example"],
                    "B": ["DOMAIN,b.example", "DOMAIN-SUFFIX,new.example"],
                },
            )
            write_report(report, [{"check": "duplicate", "category": "A/B", "message": "duplicate", "samples": []}])

            added, removed, unresolved = repair_duplicates(report, current, previous, overlay)

            self.assertEqual((added, removed), ({}, {}))
            self.assertEqual(len(unresolved), 1)
            self.assertIn("new in both categories", unresolved[0])
            self.assertEqual(overlay.read_text(encoding="utf-8"), sentinel)

    def test_missing_previous_dist_is_unresolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            current = root / "current"
            report = root / "report.json"
            write_dist(current, {"A": ["DOMAIN-SUFFIX,grok.com"], "B": ["DOMAIN-SUFFIX,grok.com"]})
            write_report(report, [{"check": "duplicate", "category": "A/B", "message": "duplicate", "samples": []}])

            added, removed, unresolved = repair_duplicates(report, current, None, root / "auto-exclude.yaml")

            self.assertEqual((added, removed), ({}, {}))
            self.assertEqual(len(unresolved), 1)
            self.assertIn("previous Dist not provided", unresolved[0])
            self.assertFalse((root / "auto-exclude.yaml").exists())

    def test_banned_rule_is_excluded_from_its_category(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            rule = "DOMAIN-SUFFIX,hulu.jp"
            write_dist(current, {"StreamUS": [rule, "DOMAIN,us.example"]})
            write_report(report, [{"check": "banned", "category": "StreamUS", "message": "banned", "samples": [rule]}])

            added, removed, unresolved = repair_duplicates(report, current, None, overlay)

            self.assertEqual(unresolved, [])
            self.assertEqual(removed, {})
            self.assertEqual(added, {"StreamUS": [rule]})
            self.assertEqual(load_overlay(overlay), {"StreamUS": [rule]})

    def test_region_tld_rule_is_excluded_from_its_category(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            rule = "DOMAIN,example.jp"
            write_dist(current, {"StreamUS": [rule, "DOMAIN,us.example"]})
            write_report(
                report,
                [{"check": "region-tld", "category": "StreamUS", "message": "region", "samples": [rule]}],
            )

            added, removed, unresolved = repair_duplicates(report, current, None, overlay)

            self.assertEqual(unresolved, [])
            self.assertEqual(removed, {})
            self.assertEqual(added, {"StreamUS": [rule]})
            self.assertEqual(load_overlay(overlay), {"StreamUS": [rule]})

    def test_global_drop_rules_are_excluded_per_category(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            rule_kr = "DOMAIN,7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe"
            rule_global = "DOMAIN-SUFFIX,prisoner-state-secret-journal-premier"
            write_dist(
                current,
                {
                    "StreamKR": [rule_kr, "DOMAIN,kr.example"],
                    "Global": [rule_global, "DOMAIN,global.example"],
                },
            )
            write_report(report, [{"check": "global-drop", "category": "all", "message": "drop", "samples": []}])

            added, removed, unresolved = repair_duplicates(report, current, None, overlay)

            self.assertEqual(unresolved, [])
            self.assertEqual(removed, {})
            self.assertEqual(added, {"Global": [rule_global], "StreamKR": [rule_kr]})
            self.assertEqual(
                load_overlay(overlay),
                {"Global": [rule_global], "StreamKR": [rule_kr]},
            )

    def test_rule_hit_checks_deduplicate_same_rule(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            rule = "DOMAIN-SUFFIX,hulu.jp"
            write_dist(current, {"StreamUS": [rule, "DOMAIN,us.example"]})
            write_report(
                report,
                [
                    {"check": "banned", "category": "StreamUS", "message": "banned", "samples": [rule]},
                    {"check": "region-tld", "category": "StreamUS", "message": "region", "samples": [rule]},
                ],
            )

            added, removed, unresolved = repair_duplicates(report, current, None, overlay)

            self.assertEqual(unresolved, [])
            self.assertEqual(removed, {})
            self.assertEqual(added, {"StreamUS": [rule]})
            self.assertEqual(load_overlay(overlay), {"StreamUS": [rule]})

    def test_stale_rule_hit_report_is_unresolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            sentinel = "# keep\nversion: 1\nexclude: {}\n"
            overlay.write_text(sentinel, encoding="utf-8")
            write_dist(current, {"StreamUS": ["DOMAIN,us.example"]})
            write_report(report, [{"check": "banned", "category": "StreamUS", "message": "banned", "samples": []}])

            added, removed, unresolved = repair_duplicates(report, current, None, overlay)

            self.assertEqual((added, removed), ({}, {}))
            self.assertEqual(len(unresolved), 1)
            self.assertIn("[banned] StreamUS", unresolved[0])
            self.assertIn("fresh Dist has none", unresolved[0])
            self.assertEqual(overlay.read_text(encoding="utf-8"), sentinel)

    def test_locally_curated_banned_rule_is_unresolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            sentinel = "# keep\nversion: 1\nexclude: {}\n"
            overlay.write_text(sentinel, encoding="utf-8")
            rule = "DOMAIN-SUFFIX,hulu.jp"
            write_dist(current, {"StreamUS": [rule, "DOMAIN,us.example"]})
            write_report(report, [{"check": "banned", "category": "StreamUS", "message": "banned", "samples": [rule]}])

            added, removed, unresolved = repair_duplicates(
                report,
                current,
                None,
                overlay,
                local_rules={"StreamUS": {rule_key(rule)}},
            )

            self.assertEqual((added, removed), ({}, {}))
            self.assertEqual(len(unresolved), 1)
            self.assertIn("locally curated", unresolved[0])
            self.assertIn("StreamUS", unresolved[0])
            self.assertEqual(overlay.read_text(encoding="utf-8"), sentinel)

    def test_invalid_rule_is_excluded_from_its_category(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            bad = "DOMAIN,http://bad.example"
            bad_opt = "DOMAIN,x.example,no-resolve"
            write_dist(current, {"AI": [bad, bad_opt, "DOMAIN,ok.example"]})
            write_report(
                report,
                [{"check": "invalid", "category": "AI", "message": "2 invalid rule(s)", "samples": []}],
            )

            added, removed, unresolved = repair_duplicates(report, current, None, overlay)

            self.assertEqual(unresolved, [])
            self.assertEqual(removed, {})
            self.assertEqual(added, {"AI": [bad, bad_opt]})
            self.assertEqual(load_overlay(overlay), {"AI": [bad, bad_opt]})

    def test_invalid_regex_rule_is_unresolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            sentinel = "# keep\nversion: 1\nexclude: {}\n"
            overlay.write_text(sentinel, encoding="utf-8")
            bad = "URL-REGEX,*bad"
            write_dist(current, {"AI": [bad, "DOMAIN,ok.example"]})
            write_report(
                report,
                [{"check": "invalid", "category": "AI", "message": "1 invalid rule(s)", "samples": [bad]}],
            )

            added, removed, unresolved = repair_duplicates(report, current, None, overlay)

            self.assertEqual((added, removed), ({}, {}))
            self.assertEqual(len(unresolved), 1)
            self.assertIn("not a valid exclude rule", unresolved[0])
            self.assertEqual(overlay.read_text(encoding="utf-8"), sentinel)

    def test_locally_curated_invalid_rule_is_unresolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            sentinel = "# keep\nversion: 1\nexclude: {}\n"
            overlay.write_text(sentinel, encoding="utf-8")
            bad = "DOMAIN,http://bad.example"
            write_dist(current, {"AI": [bad, "DOMAIN,ok.example"]})
            write_report(
                report,
                [{"check": "invalid", "category": "AI", "message": "1 invalid rule(s)", "samples": [bad]}],
            )

            added, removed, unresolved = repair_duplicates(
                report,
                current,
                None,
                overlay,
                local_rules={"AI": {rule_key(bad)}},
            )

            self.assertEqual((added, removed), ({}, {}))
            self.assertEqual(len(unresolved), 1)
            self.assertIn("locally curated", unresolved[0])
            self.assertIn("AI", unresolved[0])
            self.assertEqual(overlay.read_text(encoding="utf-8"), sentinel)

    def test_stale_invalid_report_is_unresolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            sentinel = "# keep\nversion: 1\nexclude: {}\n"
            overlay.write_text(sentinel, encoding="utf-8")
            write_dist(current, {"AI": ["DOMAIN,ok.example"]})
            write_report(
                report,
                [{"check": "invalid", "category": "AI", "message": "1 invalid rule(s)", "samples": []}],
            )

            added, removed, unresolved = repair_duplicates(report, current, None, overlay)

            self.assertEqual((added, removed), ({}, {}))
            self.assertEqual(len(unresolved), 1)
            self.assertIn("[invalid] AI", unresolved[0])
            self.assertIn("fresh Dist has none", unresolved[0])
            self.assertEqual(overlay.read_text(encoding="utf-8"), sentinel)

    def test_unparsed_invalid_report_blocks_overlay_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            sentinel = "# keep\nversion: 1\nexclude: {}\n"
            overlay.write_text(sentinel, encoding="utf-8")
            bad = "DOMAIN,http://bad.example"
            write_dist(current, {"AI": [bad, "DOMAIN,ok.example"]})
            write_report(
                report,
                [
                    {"check": "invalid", "category": "AI", "message": "1 invalid rule(s)", "samples": [bad]},
                    {"check": "invalid", "category": "AI", "message": "1 unparsed line(s)", "samples": []},
                ],
            )

            added, removed, unresolved = repair_duplicates(report, current, None, overlay)

            self.assertEqual((added, removed), ({}, {}))
            self.assertEqual(len(unresolved), 1)
            self.assertIn("[invalid] AI", unresolved[0])
            self.assertIn("unparsed line(s)", unresolved[0])
            self.assertEqual(overlay.read_text(encoding="utf-8"), sentinel)

    def test_mixed_duplicate_and_invalid_report_is_reconciled(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "previous"
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            duplicate = "DOMAIN-SUFFIX,grok.com"
            bad = "DOMAIN,http://bad.example"
            write_dist(previous, {"A": [duplicate], "B": ["DOMAIN,b.example"], "AI": ["DOMAIN,ok.example"]})
            write_dist(
                current,
                {
                    "A": [duplicate],
                    "B": [duplicate, "DOMAIN,b.example"],
                    "AI": [bad, "DOMAIN,ok.example"],
                },
            )
            write_report(
                report,
                [
                    {"check": "duplicate", "category": "A/B", "message": "duplicate", "samples": []},
                    {"check": "invalid", "category": "AI", "message": "1 invalid rule(s)", "samples": [bad]},
                ],
            )

            added, removed, unresolved = repair_duplicates(report, current, previous, overlay)

            self.assertEqual(unresolved, [])
            self.assertEqual(removed, {})
            self.assertEqual(added, {"B": [duplicate], "AI": [bad]})
            self.assertEqual(load_overlay(overlay), {"B": [duplicate], "AI": [bad]})

    def test_invalid_duplicate_rule_is_excluded_from_every_category(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "previous"
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            bad = "DOMAIN,http://bad.example"
            write_dist(previous, {"A": [bad, "DOMAIN,a.example"], "B": ["DOMAIN,b.example"]})
            write_dist(
                current,
                {"A": [bad, "DOMAIN,a.example"], "B": [bad, "DOMAIN,b.example"]},
            )
            write_report(
                report,
                [
                    {"check": "duplicate", "category": "A/B", "message": "duplicate", "samples": []},
                    {"check": "invalid", "category": "A", "message": "1 invalid rule(s)", "samples": [bad]},
                    {"check": "invalid", "category": "B", "message": "1 invalid rule(s)", "samples": [bad]},
                ],
            )

            added, removed, unresolved = repair_duplicates(report, current, previous, overlay)

            self.assertEqual(unresolved, [])
            self.assertEqual(removed, {})
            self.assertEqual(added, {"A": [bad], "B": [bad]})
            self.assertEqual(load_overlay(overlay), {"A": [bad], "B": [bad]})

    def test_mixed_duplicate_and_banned_report_is_reconciled(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "previous"
            current = root / "current"
            overlay = root / "auto-exclude.yaml"
            report = root / "report.json"
            duplicate = "DOMAIN-SUFFIX,grok.com"
            banned = "DOMAIN-SUFFIX,hulu.jp"
            write_dist(previous, {"A": [duplicate], "B": ["DOMAIN,b.example"], "StreamUS": ["DOMAIN,us.example"]})
            write_dist(
                current,
                {
                    "A": [duplicate],
                    "B": [duplicate, "DOMAIN,b.example"],
                    "StreamUS": [banned],
                },
            )
            write_report(
                report,
                [
                    {"check": "duplicate", "category": "A/B", "message": "duplicate", "samples": []},
                    {"check": "banned", "category": "StreamUS", "message": "banned", "samples": [banned]},
                ],
            )

            added, removed, unresolved = repair_duplicates(report, current, previous, overlay)

            self.assertEqual(unresolved, [])
            self.assertEqual(removed, {})
            self.assertEqual(added, {"B": [duplicate], "StreamUS": [banned]})
            self.assertEqual(load_overlay(overlay), {"B": [duplicate], "StreamUS": [banned]})

    def test_non_duplicate_fatal_and_clean_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dist = root / "dist"
            report = root / "report.json"
            write_dist(dist, {"A": ["DOMAIN,a.example"]})
            write_report(report, [{"check": "shadowing", "category": "A", "message": "info", "samples": []}])
            self.assertEqual(
                repair_duplicates(report, root / "missing", None, root / "auto-exclude.yaml"),
                ({}, {}, []),
            )

            write_report(report, [{"check": "banned", "category": "A", "message": "bad", "samples": []}])
            added, removed, unresolved = repair_duplicates(report, dist, None, root / "auto-exclude.yaml")
            self.assertEqual((added, removed), ({}, {}))
            self.assertIn("[banned]", unresolved[0])
            self.assertFalse((root / "auto-exclude.yaml").exists())

            write_report(
                report,
                [{"check": "duplicate", "category": "A", "message": "2 duplicate line(s) in one file", "samples": []}],
            )
            added, removed, unresolved = repair_duplicates(report, dist, None, root / "auto-exclude.yaml")
            self.assertEqual((added, removed), ({}, {}))
            self.assertEqual(len(unresolved), 1)
            self.assertIn("2 duplicate line(s) in one file", unresolved[0])
            self.assertFalse((root / "auto-exclude.yaml").exists())

    def test_main_reports_failure_without_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config_dir = root / "Sources" / "Config"
            config_dir.mkdir(parents=True)
            dist = root / "dist"
            write_dist(dist, {"A": ["DOMAIN,a.example"]})
            report = root / "report.json"
            write_report(report, [{"check": "banned", "category": "A", "message": "bad", "samples": []}])
            code = repair_main(
                [
                    "--report",
                    str(report),
                    "--dist",
                    str(dist),
                    "--config",
                    str(config_dir / "sources.yaml"),
                ]
            )
            self.assertEqual(code, 1)
            self.assertFalse((config_dir / "auto-exclude.yaml").exists())

    def test_main_reports_malformed_overlay_without_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config_dir = root / "Sources" / "Config"
            config_dir.mkdir(parents=True)
            overlay = config_dir / "auto-exclude.yaml"
            sentinel = "version: 1\nexclude: [\n"
            overlay.write_text(sentinel, encoding="utf-8")
            report = root / "report.json"
            write_report(report, [])
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                code = repair_main(
                    [
                        "--report",
                        str(report),
                        "--dist",
                        str(root / "dist"),
                        "--config",
                        str(config_dir / "sources.yaml"),
                    ]
                )
            self.assertEqual(code, 1)
            self.assertIn("cannot read auto-exclude overlay", stderr.getvalue())
            self.assertEqual(overlay.read_text(encoding="utf-8"), sentinel)

    def test_main_reports_overlay_write_oserror(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config_dir = root / "Sources" / "Config"
            config_dir.mkdir(parents=True)
            config = config_dir / "sources.yaml"
            config.write_text(
                "version: 2\n"
                "categories:\n"
                "- name: A\n"
                "  rules:\n"
                "  - DOMAIN,ok.example\n"
                "order:\n"
                "- A\n",
                encoding="utf-8",
            )
            dist = root / "dist"
            write_dist(dist, {"A": ["DOMAIN,http://bad.example"]})
            report = root / "report.json"
            write_report(
                report,
                [{"check": "invalid", "category": "A", "message": "1 invalid rule(s)", "samples": []}],
            )
            stderr = io.StringIO()
            with mock.patch(
                "Sources.Core.repair._write_overlay",
                side_effect=OSError("disk full"),
            ), redirect_stderr(stderr):
                code = repair_main(
                    [
                        "--report",
                        str(report),
                        "--dist",
                        str(dist),
                        "--config",
                        str(config),
                    ]
                )
            self.assertEqual(code, 1)
            self.assertIn("disk full", stderr.getvalue())

    def test_malformed_dist_manifest_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dist = root / "dist"
            report = root / "report.json"
            (dist / "Loon").mkdir(parents=True)
            write_report(report, [{"check": "banned", "category": "A", "message": "bad", "samples": []}])

            (dist / "manifest.json").write_text("[]", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "manifest must be a JSON object"):
                repair_duplicates(report, dist, None, root / "auto-exclude.yaml")

            (dist / "manifest.json").write_text(
                json.dumps({"categories": [{"name": "A"}], "extras": []}),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "cannot load raw rules"):
                repair_duplicates(report, dist, None, root / "auto-exclude.yaml")
            self.assertFalse((root / "auto-exclude.yaml").exists())

    def test_main_config_detects_locally_curated_loser(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config_dir = root / "Sources" / "Config"
            config_dir.mkdir(parents=True)
            config = config_dir / "sources.yaml"
            config.write_text(
                "version: 2\n"
                "categories:\n"
                "- name: A\n"
                "  rules:\n"
                "  - DOMAIN,a.example\n"
                "- name: B\n"
                "  rules:\n"
                "  - DOMAIN-SUFFIX,grok.com\n"
                "order:\n"
                "- A\n"
                "- B\n",
                encoding="utf-8",
            )
            overlay = config_dir / "auto-exclude.yaml"
            sentinel = "# keep\nversion: 1\nexclude: {}\n"
            overlay.write_text(sentinel, encoding="utf-8")
            previous = root / "previous"
            current = root / "current"
            report = root / "report.json"
            rule = "DOMAIN-SUFFIX,grok.com"
            write_dist(previous, {"A": [rule], "B": ["DOMAIN,b.example"]})
            write_dist(current, {"A": [rule], "B": [rule, "DOMAIN,b.example"]})
            write_report(report, [{"check": "duplicate", "category": "A/B", "message": "duplicate", "samples": []}])
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                code = repair_main(
                    [
                        "--report",
                        str(report),
                        "--dist",
                        str(current),
                        "--previous-dist",
                        str(previous),
                        "--config",
                        str(config),
                    ]
                )
            self.assertEqual(code, 1)
            self.assertIn("locally curated", stderr.getvalue())
            self.assertEqual(overlay.read_text(encoding="utf-8"), sentinel)

    def test_main_config_allows_excluding_non_curated_loser(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config_dir = root / "Sources" / "Config"
            config_dir.mkdir(parents=True)
            config = config_dir / "sources.yaml"
            rule = "DOMAIN-SUFFIX,grok.com"
            config.write_text(
                "version: 2\n"
                "categories:\n"
                "- name: A\n"
                "  rules:\n"
                f"  - {rule}\n"
                "- name: B\n"
                "  rules:\n"
                "  - DOMAIN,b.example\n"
                "order:\n"
                "- A\n"
                "- B\n",
                encoding="utf-8",
            )
            previous = root / "previous"
            current = root / "current"
            report = root / "report.json"
            write_dist(previous, {"A": [rule], "B": ["DOMAIN,b.example"]})
            write_dist(current, {"A": [rule], "B": [rule, "DOMAIN,b.example"]})
            write_report(report, [{"check": "duplicate", "category": "A/B", "message": "duplicate", "samples": []}])
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                code = repair_main(
                    [
                        "--report",
                        str(report),
                        "--dist",
                        str(current),
                        "--previous-dist",
                        str(previous),
                        "--config",
                        str(config),
                    ]
                )
            self.assertEqual(code, 0)
            self.assertEqual(load_overlay(config_dir / "auto-exclude.yaml"), {"B": [rule]})
            self.assertIn(f"auto-exclude: B += {rule}", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
