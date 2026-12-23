import unittest

from Sources.Core.parse import (
    looks_like_domainset,
    parse_domainset,
    parse_lines,
    parse_text,
    parse_v2ray,
    parse_yaml_payload,
)


class ParseTests(unittest.TestCase):
    def test_loon_lines_with_spaces_and_policy(self):
        text = """
#!name=test
DOMAIN, example.com
DOMAIN-SUFFIX, .example.org, REJECT
IP-CIDR, 1.2.3.0/24, no-resolve
URL-REGEX, ^https://ads\\.example\\.com/.*, REJECT
"""
        rules = parse_lines(text)
        self.assertEqual([rule.kind for rule in rules], ["DOMAIN", "DOMAIN-SUFFIX", "IP-CIDR", "URL-REGEX"])
        self.assertEqual(rules[1].value, "example.org")
        self.assertEqual(rules[2].options, ("no-resolve",))
        self.assertIn("ads", rules[3].value)

    def test_mihomo_payload(self):
        text = """
payload:
  - DOMAIN-SUFFIX,netflix.com
  - IP-CIDR6,2001:db8::/32,no-resolve
  - DST-PORT,443
"""
        rules = parse_yaml_payload(text)
        self.assertEqual(len(rules), 3)
        self.assertEqual(rules[0].kind, "DOMAIN-SUFFIX")
        self.assertEqual(rules[1].kind, "IP-CIDR6")
        self.assertEqual(rules[2].kind, "DEST-PORT")
        self.assertEqual(rules[2].render("Mihomo"), "DST-PORT,443")

    def test_domainset_leading_dot_is_suffix(self):
        text = """
# comment
.esm.sh
example.com
*.wild.example
"""
        rules = parse_domainset(text)
        self.assertEqual([rule.kind for rule in rules], ["DOMAIN-SUFFIX", "DOMAIN", "DOMAIN-SUFFIX"])
        self.assertEqual([rule.value for rule in rules], ["esm.sh", "example.com", "wild.example"])

    def test_domainset_keyword_and_regexp_prefixes(self):
        text = "keyword:gstatic\nregexp:^ads?[0-9]+\\.example\\.com$\nsuffix:example.net\n"
        rules = parse_domainset(text)
        self.assertEqual(
            [rule.kind for rule in rules],
            ["DOMAIN-KEYWORD", "DOMAIN-REGEX", "DOMAIN-SUFFIX"],
        )
        self.assertEqual(rules[1].value, r"^ads?[0-9]+\.example\.com$")

    def test_domainset_inline_comments_are_ignored(self):
        text = (
            "domain:one.example # comment\n"
            ".two.example // note\n"
            "keyword:three # trailing\n"
            "attached.example#note\n"
        )
        rules = parse_domainset(text)
        self.assertEqual(
            [(rule.kind, rule.value) for rule in rules],
            [
                ("DOMAIN", "one.example"),
                ("DOMAIN-SUFFIX", "two.example"),
                ("DOMAIN-KEYWORD", "three"),
                ("DOMAIN", "attached.example"),
            ],
        )

    def test_prefixed_domainset_detected_in_lines_mode(self):
        text = "domain:one.example\nsuffix:two.example\nkeyword:three\n"
        rules = parse_text(text, "lines")
        self.assertEqual(
            [(rule.kind, rule.value) for rule in rules],
            [
                ("DOMAIN", "one.example"),
                ("DOMAIN-SUFFIX", "two.example"),
                ("DOMAIN-KEYWORD", "three"),
            ],
        )

    def test_v2ray_attributes_and_include(self):
        text = """
include:other
domain:google.com @cn
suffix:googleapis.com @cn
keyword:gstatic
regexp:^ad[0-9]+\\.
full:exact.example
"""
        rules = parse_v2ray(text)
        self.assertEqual(len(rules), 5)
        self.assertEqual(rules[0].value, "google.com")
        self.assertEqual(rules[2].kind, "DOMAIN-KEYWORD")
        self.assertEqual(rules[3].kind, "DOMAIN-REGEX")

    def test_v2ray_attached_comment_is_ignored(self):
        rules = parse_v2ray("domain:attached.example#note\nsuffix:two.example#note\n")
        self.assertEqual(
            [(rule.kind, rule.value) for rule in rules],
            [("DOMAIN", "attached.example"), ("DOMAIN-SUFFIX", "two.example")],
        )

    def test_v2ray_regex_is_preserved(self):
        # v2fly 的 regexp 以 ".+\\." 开头；不能按域名去点，否则会变成非法正则 "+\\."。
        text = r"regexp:.+\.awsdns-cn-[0-9][0-9]\.(biz|com|net|top)$ @cn" + "\n"
        rules = parse_v2ray(text)
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0].kind, "DOMAIN-REGEX")
        self.assertEqual(rules[0].value, r".+\.awsdns-cn-[0-9][0-9]\.(biz|com|net|top)$")

    def test_host_aliases_and_inline_comments(self):
        text = "HOST-SUFFIX,ads.example.com, reject\nIP-ASN,12345 // China Telecom\n"
        rules = parse_lines(text)
        self.assertEqual(rules[0].kind, "DOMAIN-SUFFIX")
        self.assertEqual(rules[1].value, "12345")

    def test_policy_suffix_strips_after_inline_comment(self):
        text = (
            "USER-AGENT,TVer-Release*,REJECT # 日区\n"
            "URL-REGEX,^https?://ads\\.example\\.com/,REJECT // comment\n"
            "DOMAIN,a.com,REJECT # comment\n"
        )
        rules = parse_lines(text)
        self.assertEqual(
            [(rule.kind, rule.value, rule.options) for rule in rules],
            [
                ("USER-AGENT", "TVer-Release*", ()),
                ("URL-REGEX", r"^https?://ads\.example\.com/", ()),
                ("DOMAIN", "a.com", ()),
            ],
        )

    def test_plain_domainset_detected_in_lines_mode(self):
        text = ".one.example\n.two.example\nthree.example\n"
        rules = parse_text(text, "lines")
        self.assertEqual([rule.kind for rule in rules], ["DOMAIN-SUFFIX", "DOMAIN-SUFFIX", "DOMAIN"])

    def test_bare_domainset_detected_in_lines_mode(self):
        text = "one.example\ntwo.example#note\nthree.example\n"
        rules = parse_text(text, "lines")
        self.assertEqual(
            [(rule.kind, rule.value) for rule in rules],
            [
                ("DOMAIN", "one.example"),
                ("DOMAIN", "two.example"),
                ("DOMAIN", "three.example"),
            ],
        )
        # Adblock-style lines are not bare domainsets just because they contain a dot.
        self.assertFalse(
            looks_like_domainset(
                "||one.example^\n||two.example^\n||three.example^\n"
            )
        )

    def test_utf8_bom_is_ignored_in_every_format(self):
        self.assertEqual(
            [rule.render() for rule in parse_lines("\ufeffDOMAIN,a.com\nDOMAIN,b.com\n")],
            ["DOMAIN,a.com", "DOMAIN,b.com"],
        )
        self.assertEqual(
            [rule.render() for rule in parse_yaml_payload("\ufeffpayload:\n  - DOMAIN,a.com\n")],
            ["DOMAIN,a.com"],
        )
        self.assertEqual(
            [rule.kind for rule in parse_domainset("\ufeff.one.example\n.two.example\n")],
            ["DOMAIN-SUFFIX", "DOMAIN-SUFFIX"],
        )
        self.assertEqual(
            [rule.render() for rule in parse_v2ray("\ufeffdomain:one.example\nfull:two.example\n")],
            ["DOMAIN,one.example", "DOMAIN,two.example"],
        )
        detected = parse_text(
            "\ufeff.one.example\n.two.example\n.three.example\n", "lines"
        )
        self.assertEqual([rule.kind for rule in detected], ["DOMAIN-SUFFIX"] * 3)

    def test_unsupported_rules_are_dropped(self):
        text = "MATCH,PROXY\nRULE-SET,foo,PROXY\nAND,((DOMAIN,a.com),(DOMAIN,b.com))\n"
        self.assertEqual(parse_lines(text), [])


if __name__ == "__main__":
    unittest.main()
