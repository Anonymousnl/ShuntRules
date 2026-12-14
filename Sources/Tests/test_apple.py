"""AppleIntelligence 的归属断言：配置与产物两侧都锁住。"""
import unittest
from pathlib import Path
from types import SimpleNamespace

from Sources.Core.build import _merge_category_rules
from Sources.Core.config import Category, load_config
from Sources.Core.model import Rule, normalize_rule

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / "Sources" / "Config" / "sources.yaml"


def rule(text: str) -> Rule:
    kind, _, rest = text.partition(",")
    value, _, option = rest.partition(",")
    parsed = normalize_rule(kind, value, (option,) if option else ())
    assert parsed is not None, text
    return parsed


class AppleIntelligenceConfigTests(unittest.TestCase):
    def setUp(self):
        # 归属断言只针对 sources.yaml；每日自动排除不应改变这里的静态期望。
        self.config = load_config(CONFIG, use_auto_exclude=False)
        self.category = next(c for c in self.config.categories if c.name == "AppleIntelligence")

    def test_local_rules_are_the_documented_five(self):
        # 本地规则只兜 PCC 必需入口：地区准入、令牌、OHTTP 盲化，避免上游改表就断。
        self.assertEqual(
            {item.render() for item in self.category.rules},
            {
                "DOMAIN,gspe1-ssl.ls.apple.com",
                "DOMAIN,mask-api.icloud.com",
                "DOMAIN-SUFFIX,mask.icloud.com",
                "DOMAIN-SUFFIX,mask-h2.icloud.com",
                "DOMAIN-SUFFIX,mask.apple-dns.net",
            },
        )

    def test_excludes_only_hand_back_icloud_services(self):
        # apple-dns.net / gspe1-ssl 不再整体排除：前者会把 mask 子树一起踢回直连，
        # 后者的去重在 build 里已经处理。
        self.assertEqual(
            {item.render() for item in self.category.exclude},
            {
                "DOMAIN-KEYWORD,apple-carry-relay",
                "DOMAIN,gateway.icloud.com",
                "DOMAIN,probe.icloud.com",
                "DOMAIN,metrics.icloud.com",
            },
        )

    def test_local_rules_survive_a_broader_exclude(self):
        category = Category(
            name="Probe",
            policy="AI",
            exclude=(rule("DOMAIN-SUFFIX,example.net"),),
            rules=(rule("DOMAIN-SUFFIX,mask.example.net"),),
        )
        merged = _merge_category_rules(
            [rule("DOMAIN,api.example.net")], category, SimpleNamespace(drop=())
        )
        self.assertEqual([item.render() for item in merged], ["DOMAIN-SUFFIX,mask.example.net"])


class AppleIntelligenceOutputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.loon = (ROOT / "Dist" / "Loon" / "AppleIntelligence.lsr").read_text(encoding="utf-8")
        cls.lines = {
            line.strip()
            for line in cls.loon.splitlines()
            if line.strip() and not line.startswith("#")
        }
        cls.service = (ROOT / "Dist" / "Loon" / "AppleService.lsr").read_text(encoding="utf-8")

    def test_pcc_entry_points_are_present(self):
        for expected in (
            "DOMAIN,gspe1-ssl.ls.apple.com",
            "DOMAIN,mask-api.icloud.com",
            "DOMAIN-SUFFIX,mask.icloud.com",
            "DOMAIN-SUFFIX,mask-h2.icloud.com",
            "DOMAIN-SUFFIX,mask.apple-dns.net",
            "DOMAIN-SUFFIX,issuer.apple.com",
            "DOMAIN-SUFFIX,ropes.apple.com",
            "DOMAIN-SUFFIX,app.apple.com",
            "DOMAIN-SUFFIX,cp4.cloudflare.com",
            "DOMAIN-KEYWORD,apple-relay",
        ):
            self.assertIn(expected, self.lines)

    def test_plain_icloud_services_stay_direct(self):
        # AppleService 用 DOMAIN-KEYWORD,icloud 兜住 gateway / probe / metrics，
        # 所以这里只要求 AppleIntelligence 没有把它们留下。
        self.assertIn("DOMAIN-KEYWORD,icloud", self.service)
        for host in ("gateway.icloud.com", "probe.icloud.com", "metrics.icloud.com"):
            self.assertNotIn(f"DOMAIN,{host}", self.lines)

    def test_apple_service_keeps_no_duplicate_of_pcc(self):
        for marker in ("mask", "gspe1-ssl", "ropes", "issuer.apple.com", "app.apple.com"):
            self.assertNotIn(marker, self.service.lower(), f"AppleService 里出现了 {marker}")

    def test_the_file_has_no_duplicate_line(self):
        body = [line for line in self.loon.splitlines() if line.strip() and not line.startswith("#")]
        self.assertEqual(len(body), len(set(body)))


if __name__ == "__main__":
    unittest.main()
