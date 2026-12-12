import unittest

from Sources.Core.audit import (
    check_banned,
    check_duplicates,
    check_exact_shadowing,
    check_global_drop,
    check_region_tlds,
    check_shadowing,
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
        policies = {"Download": "DIRECT", "Game": "香港时延优选"}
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
