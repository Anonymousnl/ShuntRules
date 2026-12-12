import unittest
from pathlib import Path

import yaml

from Sources.Core.build import (
    _extra_rules,
    _merge_category_rules,
    _render_category,
    dedupe_rules,
    filter_excluded,
)
from Sources.Core.config import Category, Config, Source, _exclude_rule
from Sources.Core.model import Rule, sort_rules


class BuildTests(unittest.TestCase):
    def test_dedupe_is_case_insensitive_for_domains(self):
        rules = [Rule("DOMAIN-SUFFIX", "example.com"), Rule("DOMAIN-SUFFIX", "example.com"), Rule("DOMAIN", "example.com")]
        self.assertEqual(len(dedupe_rules(rules)), 2)

    def test_sort_puts_exact_domain_before_suffix(self):
        rules = [Rule("IP-CIDR", "1.2.3.0/24"), Rule("DOMAIN-SUFFIX", "a.com"), Rule("DOMAIN", "b.com")]
        self.assertEqual([rule.kind for rule in sort_rules(rules)], ["DOMAIN", "DOMAIN-SUFFIX", "IP-CIDR"])

    def test_render_mihomo_is_valid_payload(self):
        category = Category("Test", "PROXY", [Source("inline:test", "inline", "test", "http", "u", "u", "lines", "lines")])
        data = _render_category(category, "Mihomo", [Rule("DOMAIN", "a.com"), Rule("IP-CIDR", "1.2.3.0/24", ("no-resolve",))], "2026-12-12 00:00:00")
        parsed = yaml.safe_load(data.decode())
        self.assertEqual(parsed["payload"], ["DOMAIN,a.com", "IP-CIDR,1.2.3.0/24,no-resolve"])

    def test_geoncn_adds_no_resolve_only_for_mihomo(self):
        category = Category("GeoCN", "DIRECT", [])
        rule = Rule("GEOIP", "CN")
        self.assertEqual(_extra_rules(category, "Loon", [rule]), [rule])
        self.assertEqual(_extra_rules(category, "Mihomo", [rule])[0].options, ("no-resolve",))

    def test_exclude_rule_parses_full_rule_syntax(self):
        rule = _exclude_rule("USER-AGENT,TVer-Release*")
        self.assertEqual((rule.kind, rule.value), ("USER-AGENT", "TVer-Release*"))

    def test_exclude_filters_suffix_keyword_and_wildcard(self):
        rules = [
            Rule("DOMAIN-SUFFIX", "hulu.jp"),
            Rule("DOMAIN", "hulu.jp"),
            Rule("DOMAIN-SUFFIX", "hulu.com"),
            Rule("DOMAIN-SUFFIX", "hbogoasia.hk"),
            Rule("DOMAIN-SUFFIX", "example.com"),
            Rule("USER-AGENT", "TVer-Release/8.0"),
            Rule("USER-AGENT", "Hulu/1.0"),
        ]
        exclude = (
            _exclude_rule("DOMAIN-SUFFIX,hulu.jp"),
            _exclude_rule("DOMAIN-KEYWORD,hbo"),
            _exclude_rule("USER-AGENT,TVer-Release*"),
        )
        filtered = filter_excluded(rules, exclude)
        self.assertEqual(
            [(rule.kind, rule.value) for rule in filtered],
            [
                ("DOMAIN-SUFFIX", "hulu.com"),
                ("DOMAIN-SUFFIX", "example.com"),
                ("USER-AGENT", "Hulu/1.0"),
            ],
        )

    def test_global_drop_filters_every_category(self):
        rules = [
            Rule("DOMAIN", "7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe"),
            Rule("DOMAIN-SUFFIX", "example.com"),
        ]
        drop = (_exclude_rule("DOMAIN,7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe"),)
        self.assertEqual(
            [(rule.kind, rule.value) for rule in filter_excluded(rules, drop)],
            [("DOMAIN-SUFFIX", "example.com")],
        )

    def test_local_rules_survive_category_exclude(self):
        config = Config(
            2, "", 0, 0, 1, 0, Path("."), Path("."), Path("."), {}, [], []
        )
        category = Category(
            "AI",
            "AI专用策略",
            exclude=(_exclude_rule("DOMAIN-SUFFIX,auth0.com"),),
            rules=(Rule("DOMAIN", "anthropic.auth0.com"),),
        )
        source_rules = [
            Rule("DOMAIN", "anthropic.auth0.com"),
            Rule("DOMAIN-SUFFIX", "cdn.auth0.com"),
        ]
        merged = _merge_category_rules(source_rules, category, config)
        self.assertEqual(
            [(rule.kind, rule.value) for rule in merged],
            [("DOMAIN", "anthropic.auth0.com")],
        )


if __name__ == "__main__":
    unittest.main()
