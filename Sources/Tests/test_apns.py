"""APNs 的归属断言：本地 curated 规则、顺序与双端产物都锁住。"""
import unittest
from pathlib import Path

from Sources.Core.config import load_config

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / "Sources" / "Config" / "sources.yaml"

APNS_RULES = {
    "DOMAIN-SUFFIX,push.apple.com",
    "DOMAIN-SUFFIX,push-apple.com.akadns.net",
    "IP-CIDR,17.249.0.0/16,no-resolve",
    "IP-CIDR,17.252.0.0/16,no-resolve",
    "IP-CIDR,17.57.144.0/22,no-resolve",
    "IP-CIDR,17.188.128.0/18,no-resolve",
    "IP-CIDR,17.188.20.0/23,no-resolve",
}


class APNSConfigTests(unittest.TestCase):
    def setUp(self):
        self.config = load_config(CONFIG, use_auto_exclude=False)
        self.category = next(c for c in self.config.categories if c.name == "APNs")

    def test_local_rules_are_exactly_the_documented_seven(self):
        self.assertEqual({item.render() for item in self.category.rules}, APNS_RULES)

    def test_uses_no_upstream_sources(self):
        # 上游 APNs 列表包含 apple.com / 17.0.0.0/8 等宽规则，不能直接引用。
        self.assertEqual(self.category.sources, [])
        self.assertEqual(self.category.policy, "兜底策略")

    def test_order_protects_apple_intelligence_and_precedes_direct_apple(self):
        order = self.config.order
        index = order.index("APNs")
        self.assertEqual(index, order.index("AppleIntelligence") + 1)
        self.assertEqual(order[index + 1], "AppleMedia")
        self.assertLess(index, order.index("AppleCDN"))
        self.assertLess(index, order.index("AppleService"))


class APNSOutputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.loon_text = (ROOT / "Dist" / "Loon" / "APNs.lsr").read_text(encoding="utf-8")
        cls.loon_lines = [
            line.strip()
            for line in cls.loon_text.splitlines()
            if line.strip() and not line.startswith("#")
        ]
        cls.mihomo_text = (ROOT / "Dist" / "Mihomo" / "APNs.yaml").read_text(encoding="utf-8")
        cls.mihomo_lines = [
            line.strip().removeprefix("- ")
            for line in cls.mihomo_text.splitlines()
            if line.strip() and not line.startswith("#") and not line.startswith("payload:")
        ]
        cls.service_text = (ROOT / "Dist" / "Loon" / "AppleService.lsr").read_text(encoding="utf-8")

    def test_both_outputs_contain_exactly_the_seven_rules(self):
        self.assertEqual(set(self.loon_lines), APNS_RULES)
        self.assertEqual(len(self.loon_lines), len(APNS_RULES))
        self.assertEqual(set(self.mihomo_lines), APNS_RULES)
        self.assertEqual(len(self.mihomo_lines), len(APNS_RULES))

    def test_headers_use_fallback_policy(self):
        self.assertIn("# Policy: 兜底策略", self.loon_text)
        self.assertIn("# Policy: 兜底策略", self.mihomo_text)
        self.assertIn("# Rules: 7", self.loon_text)
        self.assertIn("# Rules: 7", self.mihomo_text)

    def test_edgekey_stays_only_in_apple_service(self):
        # apple.com.edgekey.net 与 AppleService 精确重复，首版不迁入 APNs。
        self.assertNotIn("apple.com.edgekey.net", self.loon_text)
        self.assertIn("DOMAIN-KEYWORD,apple.com.edgekey.net", self.service_text)


if __name__ == "__main__":
    unittest.main()
