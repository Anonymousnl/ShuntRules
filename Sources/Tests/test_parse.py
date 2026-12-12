import unittest

from Sources.Core.parse import parse_domainset, parse_lines, parse_text, parse_v2ray, parse_yaml_payload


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
"""
        rules = parse_yaml_payload(text)
        self.assertEqual(len(rules), 2)
        self.assertEqual(rules[0].kind, "DOMAIN-SUFFIX")
        self.assertEqual(rules[1].kind, "IP-CIDR6")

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

    def test_host_aliases_and_inline_comments(self):
        text = "HOST-SUFFIX,ads.example.com, reject\nIP-ASN,12345 // China Telecom\n"
        rules = parse_lines(text)
        self.assertEqual(rules[0].kind, "DOMAIN-SUFFIX")
        self.assertEqual(rules[1].value, "12345")

    def test_plain_domainset_detected_in_lines_mode(self):
        text = ".one.example\n.two.example\nthree.example\n"
        rules = parse_text(text, "lines")
        self.assertEqual([rule.kind for rule in rules], ["DOMAIN-SUFFIX", "DOMAIN-SUFFIX", "DOMAIN"])

    def test_unsupported_rules_are_dropped(self):
        text = "MATCH,PROXY\nRULE-SET,foo,PROXY\nAND,((DOMAIN,a.com),(DOMAIN,b.com))\n"
        self.assertEqual(parse_lines(text), [])


if __name__ == "__main__":
    unittest.main()
