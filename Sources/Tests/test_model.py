import unittest

from Sources.Core.model import Rule, normalize_rule, prune_covered


class RuleKeyTests(unittest.TestCase):
    def test_domain_keys_are_case_insensitive(self):
        self.assertEqual(
            Rule("DOMAIN-SUFFIX", "Example.COM").key,
            Rule("DOMAIN-SUFFIX", "example.com").key,
        )

    def test_regex_and_agent_keys_keep_case(self):
        self.assertNotEqual(
            Rule("DOMAIN-REGEX", "^Foo").key,
            Rule("DOMAIN-REGEX", "^foo").key,
        )
        self.assertNotEqual(
            Rule("URL-REGEX", "Foo").key,
            Rule("URL-REGEX", "foo").key,
        )

    def test_dest_port_uses_client_spelling(self):
        rule = Rule("DEST-PORT", "443")
        self.assertEqual(rule.render("Loon"), "DEST-PORT,443")
        self.assertEqual(rule.render("Mihomo"), "DST-PORT,443")


class NormalizeTests(unittest.TestCase):
    def test_geoip_country_code_is_uppercase(self):
        self.assertEqual(normalize_rule("GEOIP", "cn", ()).value, "CN")

    def test_cidr_is_canonicalized(self):
        self.assertEqual(normalize_rule("IP-CIDR", "1.2.3.4/24", ()).value, "1.2.3.0/24")
        self.assertEqual(
            normalize_rule("IP-CIDR6", "2001:DB8:0::1/32", ()).value,
            "2001:db8::/32",
        )

    def test_invalid_cidr_and_family_are_dropped(self):
        self.assertIsNone(normalize_rule("IP-CIDR", "999.1.1.1/24", ()))
        self.assertIsNone(normalize_rule("IP-CIDR", "2001:db8::/32", ()))
        self.assertIsNone(normalize_rule("IP-CIDR6", "10.0.0.0/8", ()))

    def test_wildcard_in_literal_domain_rule_is_dropped(self):
        self.assertIsNone(normalize_rule("DOMAIN-SUFFIX", "fsvod?.com", ()))
        self.assertIsNone(normalize_rule("DOMAIN-SUFFIX", "img.*.sendibm?.com", ()))
        # A leading ``*.`` is the one wildcard form that is equivalent to a suffix.
        self.assertEqual(normalize_rule("DOMAIN-SUFFIX", "*.a.com", ()).value, "a.com")
        self.assertEqual(normalize_rule("DOMAIN-WILDCARD", "*.a.com", ()).value, "*.a.com")

    def test_comma_in_value_is_dropped(self):
        # ``kind,value[,option]`` is comma separated, so this cannot be written out.
        self.assertIsNone(normalize_rule("DOMAIN-REGEX", r"^a{2,3}\.com$", ()))
        self.assertIsNone(normalize_rule("USER-AGENT", "Mozilla/5.0 (X11, Linux)", ()))

    def test_asn_requires_ascii_digits(self):
        self.assertEqual(normalize_rule("IP-ASN", "as211157", ()).value, "211157")
        self.assertIsNone(normalize_rule("IP-ASN", "１２３", ()))


class IdnTests(unittest.TestCase):
    def test_idn_domain_becomes_punycode(self):
        # Clients match the wire form, so a Unicode rule has to be encoded.
        rule = normalize_rule("DOMAIN-SUFFIX", "qq邮箱.中国", ())
        self.assertEqual(rule.value, "xn--qq-ii1f545e.xn--fiqs8s")
        self.assertEqual(normalize_rule("DOMAIN", "腾讯.中国", ()).value, "xn--r70as2s.xn--fiqs8s")

    def test_idn_keyword_and_process_name_stay_verbatim(self):
        self.assertEqual(normalize_rule("DOMAIN-KEYWORD", "腾讯", ()).value, "腾讯")
        self.assertEqual(normalize_rule("PROCESS-NAME", "小米云服务.exe", ()).value, "小米云服务.exe")

    def test_idn_wildcard_keeps_the_star_label(self):
        self.assertEqual(normalize_rule("DOMAIN-WILDCARD", "*.中国", ()).value, "*.xn--fiqs8s")

    def test_unencodable_idn_is_dropped(self):
        # A 64-character label cannot be encoded, so the rule would be dead.
        self.assertIsNone(normalize_rule("DOMAIN-SUFFIX", f"{'a' * 64}.中国", ()))


class PruneCoveredTests(unittest.TestCase):
    def test_wildcard_suffix_never_covers_a_wildcard_rule(self):
        wildcard = Rule("DOMAIN-WILDCARD", "*.fsvod?.com")
        # Built directly, so the malformed suffix is present: it still must not
        # be treated as a literal that covers the wildcard rule.
        self.assertIn(wildcard, prune_covered([Rule("DOMAIN-SUFFIX", "fsvod?.com"), wildcard]))
        suffix = Rule("DOMAIN-SUFFIX", "a.com")
        # A literal suffix does cover the equivalent wildcard rule.
        self.assertEqual(prune_covered([suffix, Rule("DOMAIN-WILDCARD", "*.a.com")]), [suffix])

    def test_exact_and_child_suffix_are_covered_by_parent(self):
        rules = [
            Rule("DOMAIN", "a.example.com"),
            Rule("DOMAIN-SUFFIX", "example.com"),
            Rule("DOMAIN-SUFFIX", "api.example.com"),
            Rule("DOMAIN-SUFFIX", "other.com"),
        ]
        self.assertEqual(
            [rule.render("Loon") for rule in prune_covered(rules)],
            ["DOMAIN-SUFFIX,example.com", "DOMAIN-SUFFIX,other.com"],
        )

    def test_different_options_are_kept(self):
        rules = [
            Rule("DOMAIN-SUFFIX", "example.com"),
            Rule("DOMAIN-SUFFIX", "example.com", ("force-remote-dns",)),
        ]
        self.assertEqual(len(prune_covered(rules)), 2)

    def test_keyword_covered_by_shorter_keyword(self):
        rules = [
            Rule("DOMAIN-KEYWORD", "google"),
            Rule("DOMAIN-KEYWORD", "googleapis"),
        ]
        self.assertEqual([rule.value for rule in prune_covered(rules)], ["google"])

    def test_domain_covered_by_keyword(self):
        rules = [
            Rule("DOMAIN-KEYWORD", "example"),
            Rule("DOMAIN", "api.example.net"),
            Rule("DOMAIN-SUFFIX", "static.example.net"),
            Rule("DOMAIN", "unrelated.org"),
        ]
        self.assertEqual(
            [rule.render("Loon") for rule in prune_covered(rules)],
            ["DOMAIN-KEYWORD,example", "DOMAIN,unrelated.org"],
        )

    def test_wildcard_covered_by_suffix(self):
        rules = [
            Rule("DOMAIN-SUFFIX", "example.com"),
            Rule("DOMAIN-WILDCARD", "*.example.com"),
            Rule("DOMAIN-WILDCARD", "*example.org"),
        ]
        self.assertEqual(
            [rule.render("Loon") for rule in prune_covered(rules)],
            ["DOMAIN-SUFFIX,example.com", "DOMAIN-WILDCARD,*example.org"],
        )

    def test_literal_covered_by_wildcard(self):
        rules = [
            Rule("DOMAIN-WILDCARD", "*.example.com"),
            Rule("DOMAIN", "api.example.com"),
            Rule("DOMAIN", "deep.api.example.com"),
            Rule("DOMAIN-SUFFIX", "cdn.example.com"),
            Rule("DOMAIN", "example.com"),  # the apex is not matched by *.example.com
        ]
        self.assertEqual(
            [rule.render("Loon") for rule in prune_covered(rules)],
            ["DOMAIN-WILDCARD,*.example.com", "DOMAIN,example.com"],
        )

    def test_wildcard_question_mark_matches_one_character(self):
        rules = [
            Rule("DOMAIN-WILDCARD", "a?.com"),
            Rule("DOMAIN", "ab.com"),
            Rule("DOMAIN", "a.b.com"),  # one char cannot cover both "." and "b"
        ]
        self.assertEqual(
            [rule.render("Loon") for rule in prune_covered(rules)],
            ["DOMAIN-WILDCARD,a?.com", "DOMAIN,a.b.com"],
        )

    def test_wildcard_question_mark_can_match_a_dot(self):
        rules = [
            Rule("DOMAIN-WILDCARD", "a?b.example.com"),
            Rule("DOMAIN", "a.b.example.com"),
        ]
        self.assertEqual(
            [rule.render("Loon") for rule in prune_covered(rules)],
            ["DOMAIN-WILDCARD,a?b.example.com"],
        )

    def test_wildcard_covered_by_keyword_literal_run(self):
        rules = [
            Rule("DOMAIN-KEYWORD", "ads.example"),
            Rule("DOMAIN-WILDCARD", "*.ads.example.com"),
            Rule("DOMAIN-WILDCARD", "a*b.example.com"),
            Rule("DOMAIN-WILDCARD", "*.ads.example.net", ("force-remote-dns",)),
        ]
        self.assertEqual(
            [rule.render("Loon") for rule in prune_covered(rules)],
            [
                "DOMAIN-KEYWORD,ads.example",
                "DOMAIN-WILDCARD,a*b.example.com",
                "DOMAIN-WILDCARD,*.ads.example.net,force-remote-dns",
            ],
        )

    def test_wildcard_question_mark_does_not_cover_suffix_subdomains(self):
        rules = [
            Rule("DOMAIN-WILDCARD", "a?.com"),
            Rule("DOMAIN-SUFFIX", "ab.com"),
            Rule("DOMAIN-WILDCARD", "x*.com"),
            Rule("DOMAIN-SUFFIX", "xy.com"),
        ]
        self.assertEqual(
            [rule.render("Loon") for rule in prune_covered(rules)],
            [
                "DOMAIN-WILDCARD,a?.com",
                "DOMAIN-SUFFIX,ab.com",
                "DOMAIN-WILDCARD,x*.com",
                "DOMAIN-SUFFIX,xy.com",
            ],
        )

    def test_wildcard_with_other_options_does_not_cover(self):
        rules = [
            Rule("DOMAIN-WILDCARD", "*.example.com", ("force-remote-dns",)),
            Rule("DOMAIN", "api.example.com"),
        ]
        self.assertEqual(len(prune_covered(rules)), 2)

    def test_cidr_covered_by_larger_network(self):
        rules = [
            Rule("IP-CIDR", "10.0.0.0/8"),
            Rule("IP-CIDR", "10.1.0.0/16"),
            Rule("IP-CIDR", "192.168.0.0/16", ("no-resolve",)),
            Rule("IP-CIDR", "192.168.1.0/24"),
        ]
        self.assertEqual(
            [rule.value for rule in prune_covered(rules)],
            ["10.0.0.0/8", "192.168.0.0/16", "192.168.1.0/24"],
        )

    def test_plain_ip_rule_covers_no_resolve_copy(self):
        rules = [
            Rule("IP-CIDR", "1.0.0.0/8"),
            Rule("IP-CIDR", "1.0.0.0/8", ("no-resolve",)),  # exact twin
            Rule("IP-CIDR", "1.2.3.0/24", ("no-resolve",)),  # inside the plain network
            Rule("IP-CIDR", "9.9.9.0/24", ("no-resolve",)),  # no plain counterpart
            Rule("IP-ASN", "211157"),
            Rule("IP-ASN", "211157", ("no-resolve",)),
            # Without a plain rule, no-resolve CIDRs still collapse into each other.
            Rule("IP-CIDR6", "2001:db8::/32", ("no-resolve",)),
            Rule("IP-CIDR6", "2001:db8:1::/48", ("no-resolve",)),
        ]
        self.assertEqual(
            [rule.render("Loon") for rule in prune_covered(rules)],
            [
                "IP-CIDR,1.0.0.0/8",
                "IP-CIDR,9.9.9.0/24,no-resolve",
                "IP-ASN,211157",
                "IP-CIDR6,2001:db8::/32,no-resolve",
            ],
        )

    def test_option_case_does_not_split_coverage_groups(self):
        rules = [
            Rule("DOMAIN-SUFFIX", "example.com", ("Force-Remote-DNS",)),
            Rule("DOMAIN", "api.example.com", ("force-remote-dns",)),
            Rule("IP-CIDR", "10.0.0.0/8", ("NO-RESOLVE",)),
            Rule("IP-CIDR", "10.1.0.0/16", ("no-resolve",)),
        ]
        self.assertEqual(
            [rule.render("Loon") for rule in prune_covered(rules)],
            [
                "DOMAIN-SUFFIX,example.com,Force-Remote-DNS",
                "IP-CIDR,10.0.0.0/8,NO-RESOLVE",
            ],
        )


if __name__ == "__main__":
    unittest.main()
