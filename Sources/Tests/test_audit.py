import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from Sources.Core.audit import (
    audit,
    banned_rule_hits,
    check_banned,
    check_duplicates,
    check_duplicates_within,
    check_empty,
    check_exact_shadowing,
    check_global_drop,
    check_headers,
    check_invalid,
    check_manifest,
    check_mihomo,
    check_region_tlds,
    check_shadowing,
    check_unparsed,
    global_drop_rule_hits,
    invalid_rule_hits,
    main as audit_main,
    region_tld_rule_hits,
)
from Sources.Core.model import Rule


class AuditTests(unittest.TestCase):
    def test_banned_detects_region_leak(self):
        issues = check_banned({"StreamUS": [Rule("DOMAIN-SUFFIX", "hulu.jp")]})
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].check, "banned")

    def test_clean_category_has_no_banned_issue(self):
        issues = check_banned({"StreamUS": [Rule("DOMAIN-SUFFIX", "hulu.com")]})
        self.assertEqual(issues, [])

    def test_rule_hit_helpers_return_exact_rules(self):
        banned = Rule("DOMAIN-SUFFIX", "hulu.jp")
        clean = Rule("DOMAIN", "ok.example")
        hits = banned_rule_hits({"StreamUS": [banned, clean]})
        self.assertEqual(set(hits["StreamUS"]), {banned.key})

        region = Rule("DOMAIN-SUFFIX", "example.jp")
        region_hits = region_tld_rule_hits({"StreamUS": [region, Rule("DOMAIN-SUFFIX", "example.com")]})
        self.assertEqual(set(region_hits["StreamUS"]), {region.key})
        self.assertNotIn("StreamJP", region_tld_rule_hits({"StreamJP": [Rule("DOMAIN-SUFFIX", "dmm.hk")]}))

        dropped = Rule("DOMAIN", "7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe")
        drop_hits = global_drop_rule_hits({"StreamKR": [dropped, Rule("DOMAIN", "kr.example")]})
        self.assertEqual(set(drop_hits["StreamKR"]), {dropped.key})
        self.assertEqual(global_drop_rule_hits({"StreamKR": [Rule("DOMAIN", "kr.example")]}), {})

    def test_banned_keyword_is_exact_match_only(self):
        issues = check_banned({"StreamEU": [Rule("DOMAIN-KEYWORD", "skygo")]})
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].check, "banned")
        clean = check_banned({"StreamEU": [Rule("DOMAIN-SUFFIX", "skygo.sky.it")]})
        self.assertEqual(clean, [])
        issues = check_banned({"Game": [Rule("DOMAIN-KEYWORD", "epicgames")]})
        self.assertEqual(len(issues), 1)
        clean = check_banned({"Game": [Rule("DOMAIN-SUFFIX", "epicgamescdn.com")]})
        self.assertEqual(clean, [])

    def test_global_drop_detects_test_domain(self):
        issues = check_global_drop({"StreamKR": [Rule("DOMAIN", "7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe")]})
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].check, "global-drop")
        issues = check_global_drop({"Global": [Rule("DOMAIN-SUFFIX", "prisoner-state-secret-journal-premier")]})
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].check, "global-drop")

    def test_global_drop_suffix_covers_subdomain_but_exact_entries_do_not(self):
        subdomain = Rule("DOMAIN", "sub.prisoner-state-secret-journal-premier")
        hits = global_drop_rule_hits({"Global": [subdomain]})
        self.assertEqual(set(hits["Global"]), {subdomain.key})

        exact_only = Rule("DOMAIN", "sub.7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe")
        self.assertEqual(check_global_drop({"Global": [exact_only]}), [])

    def test_empty_category_is_reported(self):
        issues = check_empty({"AI": [Rule("DOMAIN", "a.com")], "Game": []})
        self.assertEqual([(issue.check, issue.category) for issue in issues], [("empty", "Game")])

    def test_invalid_rule_is_reported(self):
        issues = check_invalid({
            "AI": [
                Rule("DOMAIN", "ok.example"),
                Rule("DOMAIN", "http://bad.example"),
                Rule("DOMAIN", "x.example", ("no-resolve",)),
                Rule("GEOIP", "china"),
                Rule("DEST-PORT", "abc"),
            ]
        })
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].check, "invalid")
        self.assertEqual(len(issues[0].samples), 4)

    def test_valid_rules_pass_invalid_check(self):
        rules = [
            Rule("DOMAIN", "xn--qq-ii1f545e.xn--fiqs8s"),
            Rule("DOMAIN-SUFFIX", "example.com"),
            Rule("DOMAIN-WILDCARD", "*.fsvod?.com"),
            Rule("IP-ASN", "20473", ("no-resolve",)),
            Rule("GEOIP", "CN", ("no-resolve",)),
        ]
        self.assertEqual(check_invalid({"AI": rules}), [])

    def test_invalid_rule_hits_return_exact_rules(self):
        bad = Rule("DOMAIN", "http://bad.example")
        bad_option = Rule("DOMAIN", "x.example", ("no-resolve",))
        clean = Rule("DOMAIN", "ok.example")
        hits = invalid_rule_hits({"AI": [bad, bad_option, clean]})
        self.assertEqual(set(hits["AI"]), {bad.key, bad_option.key})
        self.assertEqual(invalid_rule_hits({"AI": [clean]}), {})

    def test_attached_comment_in_domain_is_reported(self):
        issues = check_invalid({"AI": [Rule("DOMAIN", "a.com#comment")]})
        self.assertEqual(len(issues), 1)
        self.assertIn("not a domain value", issues[0].samples[0])

    def test_unicode_domain_is_reported(self):
        issues = check_invalid({"AI": [Rule("DOMAIN", "qq.中国")]})
        self.assertIn("non-ascii domain", issues[0].samples[0])

    def test_wildcard_in_keyword_is_reported(self):
        issues = check_invalid({"AI": [Rule("DOMAIN-KEYWORD", "hbo*")]})
        self.assertEqual(len(issues), 1)
        self.assertIn("wildcard in keyword", issues[0].samples[0])
        self.assertEqual(check_invalid({"AI": [Rule("DOMAIN-KEYWORD", "hbo")]}), [])

    def test_unknown_kind_is_reported(self):
        issues = check_invalid({"AI": [Rule("FOO-BAR", "example.com")]})
        self.assertEqual([issue.check for issue in issues], ["invalid"])
        self.assertIn("unsupported kind", issues[0].samples[0])

    def test_uncompilable_regex_is_reported(self):
        bad = Rule("URL-REGEX", "*bad")
        valid = Rule("URL-REGEX", r"^https://ads\.example\.com/.*$")
        issues = check_invalid({"AI": [bad, valid]})
        self.assertEqual(len(issues), 1)
        self.assertEqual(len(issues[0].samples), 1)
        self.assertIn("invalid regex", issues[0].samples[0])
        hits = invalid_rule_hits({"AI": [bad, valid]})
        self.assertEqual(set(hits["AI"]), {bad.key})

    def test_mihomo_uncompilable_domain_regex_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            (dist / "Mihomo").mkdir()
            (dist / "Mihomo" / "AI.yaml").write_text(
                "payload:\n  - DOMAIN-REGEX,([\n", encoding="utf-8"
            )
            manifest = {"categories": [{"name": "AI", "Mihomo": 1}], "extras": []}
            issues = check_mihomo(dist, manifest)
            self.assertTrue(
                any("invalid rule line" in issue.message for issue in issues)
            )

    def test_unparsed_line_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            (dist / "Loon").mkdir()
            path = dist / "Loon" / "AI.lsr"
            path.write_text("DOMAIN,a.com\nIP-CIDR,300.1.1.1/24\n", encoding="utf-8")
            manifest = {"categories": [{"name": "AI"}], "extras": []}
            issues = check_unparsed(dist, manifest)
            self.assertEqual([issue.check for issue in issues], ["invalid"])
            self.assertIn("300.1.1.1", issues[0].samples[0])
            path.write_text("DOMAIN,a.com\n", encoding="utf-8")
            self.assertEqual(check_unparsed(dist, manifest), [])

    def test_header_must_match_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            body = (
                "# ShuntRules - AI\n# Policy: AI\n# Rules: 1\n"
                "# Generated: 2026-01-01 00:00:00 (Asia/Shanghai)\n# Sources:\n"
                "#   - repcz:AI\n#   - local:curated (1 rule)\nDOMAIN,a.com\n"
            )
            for platform, suffix in (("Loon", ".lsr"), ("Mihomo", ".yaml")):
                (dist / platform).mkdir()
                (dist / platform / f"AI{suffix}").write_text(body, encoding="utf-8")
            manifest = {
                "categories": [
                    {"name": "AI", "policy": "AI", "local_rules": 1, "Loon": 1, "Mihomo": 1}
                ],
                "extras": [],
            }
            self.assertEqual(check_headers(dist, manifest), [])
            manifest["categories"][0]["policy"] = "PROXY"
            issues = check_headers(dist, manifest)
            self.assertEqual(len(issues), 2)
            self.assertTrue(all(issue.check == "header" for issue in issues))
            manifest["categories"][0]["policy"] = "AI"
            manifest["categories"][0]["local_rules"] = 2
            self.assertEqual(len(check_headers(dist, manifest)), 2)
            manifest["categories"][0]["local_rules"] = 0
            self.assertEqual(len(check_headers(dist, manifest)), 2)

    def test_manifest_counts_must_match_files(self):
        manifest = {
            "categories": [{"name": "AI", "Loon": 2, "Mihomo": 2}],
            "extras": [{"name": "GeoCN", "Loon": 1, "Mihomo": 1}],
            "totals": {"Loon": 2, "Mihomo": 2},
            "grand_totals": {"Loon": 3, "Mihomo": 3},
            "source_count": 1,
            "sources": [{}],
        }
        rules = {"AI": [Rule("DOMAIN", "a.com"), Rule("DOMAIN", "b.com")], "GeoCN": [Rule("GEOIP", "CN")]}
        self.assertEqual(check_manifest(manifest, rules), [])
        manifest["categories"][0]["Loon"] = 3
        issues = check_manifest(manifest, rules)
        self.assertTrue(issues)
        self.assertTrue(all(issue.check == "manifest" for issue in issues))
        self.assertIn("Loon=3", issues[0].message)

    def test_manifest_order_must_not_contain_duplicates(self):
        manifest = {
            "categories": [{"name": "AI", "Loon": 2, "Mihomo": 2}],
            "extras": [{"name": "GeoCN", "Loon": 1, "Mihomo": 1}],
            "totals": {"Loon": 2, "Mihomo": 2},
            "grand_totals": {"Loon": 3, "Mihomo": 3},
            "order": ["AI", "GeoCN", "AI"],
        }
        rules = {
            "AI": [Rule("DOMAIN", "a.com"), Rule("DOMAIN", "b.com")],
            "GeoCN": [Rule("GEOIP", "CN")],
        }

        issues = check_manifest(manifest, rules)

        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].check, "manifest")
        self.assertIn("duplicate", issues[0].message)

    def test_manifest_non_mapping_totals_are_reported_without_crashing(self):
        manifest = {
            "categories": [{"name": "AI", "Loon": 1, "Mihomo": 1}],
            "extras": [],
            "totals": [],
            "grand_totals": ["bad"],
            "source_count": 1,
            "sources": {},
        }

        issues = check_manifest(manifest, {"AI": [Rule("DOMAIN", "a.com")]})

        messages = [issue.message for issue in issues]
        self.assertIn("totals must be a mapping", messages)
        self.assertIn("grand_totals must be a mapping", messages)
        self.assertIn("sources must be a list", messages)

    def test_invalid_local_rules_counter_is_reported_without_crashing_headers(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            for platform, suffix, header, body in (
                ("Loon", ".lsr", "# Policy: PROXY\n# Rules: 1\n", "DOMAIN,a.com\n"),
                ("Mihomo", ".yaml", "# Policy: PROXY\n# Rules: 1\n", "payload:\n  - DOMAIN,a.com\n"),
            ):
                (dist / platform).mkdir()
                (dist / platform / f"AI{suffix}").write_text(
                    header + body, encoding="utf-8"
                )
            manifest = {
                "categories": [
                    {
                        "name": "AI",
                        "policy": "PROXY",
                        "Loon": 1,
                        "Mihomo": 1,
                        "local_rules": "1",
                    }
                ],
                "extras": [],
                "totals": {"Loon": 1, "Mihomo": 1},
                "grand_totals": {"Loon": 1, "Mihomo": 1},
            }
            manifest_issues = check_manifest(manifest, {"AI": [Rule("DOMAIN", "a.com")]})
            self.assertIn(
                "manifest local_rules='1' is invalid",
                [issue.message for issue in manifest_issues],
            )
            self.assertEqual(check_headers(dist, manifest), [])

    def test_manifest_boolean_counters_are_invalid(self):
        manifest = {
            "categories": [{"name": "AI", "Loon": True, "Mihomo": True}],
            "extras": [],
            "totals": {"Loon": True, "Mihomo": True},
            "grand_totals": {"Loon": True, "Mihomo": True},
        }

        issues = check_manifest(manifest, {"AI": [Rule("DOMAIN", "a.com")]})

        messages = [issue.message for issue in issues]
        self.assertIn("manifest Loon=True but file has 1", messages)
        self.assertIn("Loon total True != 0", messages)
        self.assertIn("Mihomo grand total True != 0", messages)

    def test_manifest_duplicate_category_names_are_reported(self):
        manifest = {
            "categories": [
                {"name": "AI", "Loon": 1, "Mihomo": 1},
                {"name": "AI", "Loon": 1, "Mihomo": 1},
            ],
            "extras": [],
            "totals": {"Loon": 2, "Mihomo": 2},
            "grand_totals": {"Loon": 2, "Mihomo": 2},
        }

        issues = check_manifest(manifest, {"AI": [Rule("DOMAIN", "a.com")]})

        self.assertEqual(len(issues), 1)
        self.assertIn("duplicate category name", issues[0].message)

    def test_mihomo_totals_must_match_manifest(self):
        manifest = {
            "categories": [{"name": "AI", "Loon": 2, "Mihomo": 2}],
            "extras": [{"name": "GeoCN", "Loon": 1, "Mihomo": 1}],
            "totals": {"Loon": 2, "Mihomo": 2},
            "grand_totals": {"Loon": 3, "Mihomo": 3},
        }
        rules = {"AI": [Rule("DOMAIN", "a.com"), Rule("DOMAIN", "b.com")], "GeoCN": [Rule("GEOIP", "CN")]}
        self.assertEqual(check_manifest(manifest, rules), [])
        manifest["totals"]["Mihomo"] = 9
        issues = check_manifest(manifest, rules)
        self.assertEqual(len(issues), 1)
        self.assertIn("Mihomo total", issues[0].message)
        manifest["totals"]["Mihomo"] = 2
        manifest["grand_totals"]["Mihomo"] = 9
        issues = check_manifest(manifest, rules)
        self.assertEqual(len(issues), 1)
        self.assertIn("Mihomo grand total", issues[0].message)

    def test_duplicate_keeps_case_sensitive_values_apart(self):
        policies = {"Alpha": "PROXY", "Beta": "DIRECT"}
        self.assertEqual(
            check_duplicates(
                {"Alpha": [Rule("USER-AGENT", "Hulu/1")], "Beta": [Rule("USER-AGENT", "hulu/1")]},
                policies,
            ),
            [],
        )
        issues = check_duplicates(
            {"Alpha": [Rule("USER-AGENT", "Hulu/1")], "Beta": [Rule("USER-AGENT", "Hulu/1")]},
            policies,
        )
        self.assertEqual(len(issues), 1)

    def test_duplicate_keeps_options_apart(self):
        policies = {"Alpha": "PROXY", "Beta": "DIRECT"}
        plain = {"Alpha": [Rule("IP-CIDR", "1.1.1.0/24")]}
        marked = {"Beta": [Rule("IP-CIDR", "1.1.1.0/24", ("no-resolve",))]}
        self.assertEqual(
            check_duplicates({**plain, **marked}, policies),
            [],
        )
        issues = check_duplicates(
            {
                "Alpha": [Rule("IP-CIDR", "1.1.1.0/24", ("no-resolve",))],
                "Beta": [Rule("IP-CIDR", "1.1.1.0/24", ("no-resolve",))],
            },
            policies,
        )
        self.assertEqual(len(issues), 1)

    def test_mihomo_counts_and_kinds(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            (dist / "Mihomo").mkdir()
            # DOMAIN-REGEX exists only on Mihomo, so the Loon file never carries it.
            payload = "payload:\n  - DOMAIN,a.com\n  - DST-PORT,443\n  - DOMAIN-REGEX,^ad\n"
            (dist / "Mihomo" / "AI.yaml").write_text(payload, encoding="utf-8")
            manifest = {"categories": [{"name": "AI", "Mihomo": 3}], "extras": []}
            self.assertEqual(check_mihomo(dist, manifest), [])
            manifest["categories"][0]["Mihomo"] = 4
            self.assertEqual(check_mihomo(dist, manifest)[0].check, "mihomo")

    def test_mihomo_missing_or_bool_manifest_count_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            (dist / "Mihomo").mkdir()
            (dist / "Mihomo" / "AI.yaml").write_text(
                "payload:\n  - DOMAIN,a.com\n", encoding="utf-8"
            )
            manifest = {"categories": [{"name": "AI"}], "extras": []}
            issues = check_mihomo(dist, manifest)
            self.assertEqual(
                [(issue.check, issue.message) for issue in issues],
                [("mihomo", "manifest Mihomo count is missing")],
            )

            manifest["categories"][0]["Mihomo"] = True
            issues = check_mihomo(dist, manifest)
            self.assertEqual(len(issues), 1)
            self.assertIn("manifest Mihomo=True", issues[0].message)

    def test_mihomo_invalid_utf8_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            (dist / "Mihomo").mkdir()
            (dist / "Mihomo" / "AI.yaml").write_bytes(b"\xff\xfeinvalid")
            manifest = {"categories": [{"name": "AI", "Mihomo": 1}], "extras": []}
            issues = check_mihomo(dist, manifest)
            self.assertEqual(len(issues), 1)
            self.assertEqual(issues[0].check, "mihomo")
            self.assertEqual(issues[0].message, "cannot read generated file")

    def test_mihomo_rejects_malformed_and_invalid_payload_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            (dist / "Mihomo").mkdir()
            payload = (
                "payload:\n"
                "  - DOMAIN,a.com\n"
                "  - DOMAIN,UPPER.example\n"
                "  - IP-CIDR,300.1.1.1/24\n"
                "  - DST-PORT,not-a-port\n"
                "  - DOMAIN-REGEX,^ad$\n"
            )
            (dist / "Mihomo" / "AI.yaml").write_text(payload, encoding="utf-8")
            manifest = {"categories": [{"name": "AI", "Mihomo": 5}], "extras": []}

            issues = check_mihomo(dist, manifest)

            messages = [issue.message for issue in issues]
            self.assertTrue(any("malformed rule line" in message for message in messages))
            self.assertTrue(any("invalid rule line" in message for message in messages))
            samples = [sample for issue in issues for sample in issue.samples]
            self.assertTrue(any("UPPER.example" in sample for sample in samples))
            self.assertTrue(any("300.1.1.1/24" in sample for sample in samples))
            self.assertTrue(any("not-a-port" in sample for sample in samples))
            self.assertFalse(any("^ad$" in sample for sample in samples))

    def test_mihomo_non_string_payload_item_is_reported_without_crashing(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            (dist / "Mihomo").mkdir()
            payload = "payload:\n  - DOMAIN,a.com\n  - {bad: 1}\n  - DOMAIN,a.com\n"
            (dist / "Mihomo" / "AI.yaml").write_text(payload, encoding="utf-8")
            manifest = {"categories": [{"name": "AI", "Mihomo": 3}], "extras": []}

            issues = check_mihomo(dist, manifest)

            messages = [issue.message for issue in issues]
            self.assertTrue(any("unsupported rule line" in message for message in messages))
            self.assertTrue(any("duplicate line" in message for message in messages))

    def test_loon_invalid_utf8_is_reported_without_crashing(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            (dist / "Loon").mkdir()
            (dist / "Mihomo").mkdir()
            (dist / "Loon" / "AI.lsr").write_bytes(b"\xff\xfeinvalid")
            manifest = {
                "categories": [{"name": "AI", "policy": "PROXY", "Loon": 1, "Mihomo": 0}],
                "extras": [],
                "order": ["AI"],
                "totals": {"Loon": 1, "Mihomo": 0},
                "grand_totals": {"Loon": 1, "Mihomo": 0},
            }
            (dist / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

            issues = audit(dist)

            invalid = [issue for issue in issues if issue.check == "invalid"]
            self.assertTrue(
                any(issue.message == "cannot read generated file" for issue in invalid)
            )
            header = [issue for issue in issues if issue.check == "header"]
            self.assertTrue(
                any(issue.message == "Loon header cannot be read" for issue in header)
            )

    def test_audit_rejects_malformed_or_non_object_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            manifest_path = dist / "manifest.json"
            manifest_path.write_text("{broken", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "cannot read manifest"):
                audit(dist)
            manifest_path.write_text("[]", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "manifest must be a JSON object"):
                audit(dist)

    def test_cli_reports_missing_manifest_as_json_issue(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = io.StringIO()
            with redirect_stdout(output):
                code = audit_main(["--dist", tmp, "--json"])

            self.assertEqual(code, 1)
            report = json.loads(output.getvalue())
            self.assertEqual(len(report), 1)
            self.assertEqual(report[0]["check"], "invalid")
            self.assertEqual(report[0]["category"], "dist")
            self.assertIn("cannot audit Dist", report[0]["message"])
            self.assertIn("manifest.json", report[0]["message"])
            self.assertEqual(report[0]["samples"], [])

    def test_cli_json_strict_with_only_nonfatal_issue_stays_valid_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            (dist / "Loon").mkdir()
            (dist / "Mihomo").mkdir()
            files = {
                "Loon/Broad.lsr": "# Policy: PROXY\n# Rules: 1\nDOMAIN-SUFFIX,example.com\n",
                "Mihomo/Broad.yaml": (
                    "# Policy: PROXY\n# Rules: 1\n"
                    "payload:\n  - DOMAIN-SUFFIX,example.com\n"
                ),
                "Loon/Narrow.lsr": (
                    "# Policy: DIRECT\n# Rules: 1\n"
                    "DOMAIN-SUFFIX,api.example.com\n"
                ),
                "Mihomo/Narrow.yaml": (
                    "# Policy: DIRECT\n# Rules: 1\n"
                    "payload:\n  - DOMAIN-SUFFIX,api.example.com\n"
                ),
            }
            for rel, content in files.items():
                (dist / rel).write_text(content, encoding="utf-8")
            manifest = {
                "categories": [
                    {
                        "name": "Broad",
                        "policy": "PROXY",
                        "local_rules": 0,
                        "Loon": 1,
                        "Mihomo": 1,
                    },
                    {
                        "name": "Narrow",
                        "policy": "DIRECT",
                        "local_rules": 0,
                        "Loon": 1,
                        "Mihomo": 1,
                    },
                ],
                "extras": [],
                "order": ["Broad", "Narrow"],
                "totals": {"Loon": 2, "Mihomo": 2},
                "grand_totals": {"Loon": 2, "Mihomo": 2},
                "source_count": 0,
                "sources": [],
            }
            (dist / "manifest.json").write_text(
                json.dumps(manifest), encoding="utf-8"
            )

            output = io.StringIO()
            with redirect_stdout(output):
                code = audit_main(["--dist", tmp, "--json", "--strict"])

            self.assertEqual(code, 0)
            report = json.loads(output.getvalue())
            self.assertEqual([item["check"] for item in report], ["shadowing"])

    def test_within_file_duplicate_is_reported(self):
        issue = check_duplicates_within({"AI": [Rule("DOMAIN", "a.com"), Rule("DOMAIN", "a.com")]})
        self.assertEqual([item.check for item in issue], ["duplicate"])
        self.assertEqual(check_duplicates_within({"AI": [Rule("DOMAIN", "a.com")]}), [])

    def test_region_tld_detects_wrong_region(self):
        issues = check_region_tlds({"StreamUS": [Rule("DOMAIN-SUFFIX", "example.jp")]})
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].check, "region-tld")

    def test_region_tld_allows_documented_exception(self):
        issues = check_region_tlds({"StreamJP": [Rule("DOMAIN-SUFFIX", "dmm.hk")]})
        self.assertEqual(issues, [])

    def test_duplicate_detects_cross_policy_overlap(self):
        issues = check_duplicates(
            {
                "Alpha": [Rule("DOMAIN-SUFFIX", "shared.example")],
                "Beta": [Rule("DOMAIN-SUFFIX", "shared.example")],
            },
            {"Alpha": "PROXY", "Beta": "DIRECT"},
        )
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].check, "duplicate")

    def test_duplicate_ignores_fallback_and_allowed_pairs(self):
        issues = check_duplicates(
            {
                "Alpha": [Rule("DOMAIN-SUFFIX", "shared.example")],
                "Global": [Rule("DOMAIN-SUFFIX", "shared.example")],
                "AppleMedia": [Rule("DOMAIN-SUFFIX", "apple.example")],
                "AppleService": [Rule("DOMAIN-SUFFIX", "apple.example")],
            },
            {
                "Alpha": "PROXY",
                "Global": "DIRECT",
                "AppleMedia": "PROXY",
                "AppleService": "DIRECT",
            },
        )
        self.assertEqual(issues, [])

    def test_shadowing_follows_client_order(self):
        rules = {
            "Broad": [Rule("DOMAIN-SUFFIX", "example.com")],
            "Narrow": [Rule("DOMAIN-SUFFIX", "api.example.com")],
        }
        policies = {"Broad": "DIRECT", "Narrow": "PROXY"}
        self.assertEqual(check_shadowing(rules, policies, ["Narrow", "Broad"]), [])
        issues = check_shadowing(rules, policies, ["Broad", "Narrow"])
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].check, "shadowing")

    def test_deep_shadowing_includes_fallback(self):
        rules = {
            "Alpha": [Rule("DOMAIN-SUFFIX", "example.com")],
            "Global": [Rule("DOMAIN-SUFFIX", "example.com")],
        }
        policies = {"Alpha": "PROXY", "Global": "DIRECT"}
        self.assertEqual(check_shadowing(rules, policies, ["Alpha", "Global"]), [])
        issues = check_shadowing(rules, policies, ["Alpha", "Global"], include_fallback=True)
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].check, "shadowing")

    def test_exact_shadowing_detects_narrow_before_broad(self):
        rules = {
            "Download": [Rule("DOMAIN", "api.example.com")],
            "Game": [Rule("DOMAIN-SUFFIX", "example.com")],
        }
        policies = {"Download": "DIRECT", "Game": "香港优选"}
        self.assertEqual(check_exact_shadowing(rules, policies, ["Game", "Download"]), [])
        issues = check_exact_shadowing(rules, policies, ["Download", "Game"])
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].check, "exact-shadowing")

    def test_same_policy_duplicate_is_info_only_when_asked(self):
        rules = {
            "Alpha": [Rule("DOMAIN-SUFFIX", "shared.example")],
            "Beta": [Rule("DOMAIN-SUFFIX", "shared.example")],
        }
        policies = {"Alpha": "PROXY", "Beta": "PROXY"}
        self.assertEqual(check_duplicates(rules, policies), [])
        issues = check_duplicates(rules, policies, include_same_policy=True)
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].check, "duplicate-info")


if __name__ == "__main__":
    unittest.main()
