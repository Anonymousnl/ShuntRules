import hashlib
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from Sources.Core.plugins import LOCAL_OVERRIDES, LOCAL_PLUGINS

REPO_ROOT = Path(__file__).resolve().parents[2]
PLUGINS_DIR = REPO_ROOT / "Plugins"
SCRIPTS_DIR = PLUGINS_DIR / "Scripts"
BASE_URL = "https://raw.githubusercontent.com/Anonymousnl/ShuntRules/main"

NODE_HARNESS = r"""
const fs = require("fs");
const vm = require("vm");
const payload = JSON.parse(fs.readFileSync(0, "utf8"));
const source = fs.readFileSync(payload.script, "utf8");
const results = [];

for (const scenario of payload.scenarios) {
  if (scenario.response && Array.isArray(scenario.response.bodyBytes)) {
    scenario.response.bodyBytes = new Uint8Array(scenario.response.bodyBytes);
  }
  const store = new Map(Object.entries(scenario.store || {}));
  const prefs = new Map(Object.entries(scenario.store || {}));
  const logs = [];
  const calls = [];
  const ctx = {
    console: { log: (...args) => logs.push(args.map((x) => String(x)).join(" ")) },
    $done: (value) => { calls.push(value === undefined ? null : value); },
    $request: scenario.request || { url: "" },
  };
  if (typeof TextDecoder !== "undefined" && !scenario.noTextDecoder) ctx.TextDecoder = TextDecoder;
  if (Object.prototype.hasOwnProperty.call(scenario, "argument")) ctx.$argument = scenario.argument;
  if (Object.prototype.hasOwnProperty.call(scenario, "response")) ctx.$response = scenario.response;
  if (scenario.loon) ctx.$loon = "Loon";
  if (scenario.qx) {
    ctx.$task = {};
    ctx.$prefs = {
      valueForKey: (k) => (prefs.has(k) ? prefs.get(k) : null),
      setValueForKey: (v, k) => { prefs.set(k, String(v)); return true; },
      removeValueForKey: (k) => { prefs.delete(k); return true; },
    };
  } else {
    ctx.$persistentStore = {
      read: (k) => (store.has(k) ? store.get(k) : null),
      write: (v, k) => {
        if (v === null || v === undefined) store.delete(k);
        else store.set(k, String(v));
        return true;
      },
    };
  }

  let error = null;
  try {
    const context = vm.createContext(ctx);
    new vm.Script(source, { filename: payload.script }).runInContext(context, { timeout: 3000 });
  } catch (err) {
    error = String((err && err.stack) || err);
  }
  const finalStore = {};
  const activeStore = scenario.qx ? prefs : store;
  for (const [k, v] of activeStore.entries()) finalStore[k] = v;
  results.push({ calls, logs, store: finalStore, error });
}
process.stdout.write(JSON.stringify(results));
"""


def _lf_bytes(path: Path) -> bytes:
    return path.read_bytes().replace(b"\r\n", b"\n")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _section(text: str, name: str) -> str:
    match = re.search(
        rf"(?ms)^\[{re.escape(name)}\][ \t]*\r?\n(.*?)(?=^\[|\Z)",
        text,
    )
    if match is None:
        raise AssertionError(f"section {name} is missing")
    return match.group(1)


def _argument_names(text: str) -> list[str]:
    names = []
    for raw in _section(text, "Argument").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        names.append(line.split("=", 1)[0].strip())
    return names


def _script_lines(text: str) -> list[str]:
    return [
        line.strip()
        for line in _section(text, "Script").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def _placeholders(line: str) -> list[str]:
    match = re.search(r"argument=\[([^\]]*)\]", line)
    if match is not None:
        return re.findall(r"\{([A-Za-z0-9_]+)\}", match.group(1))
    # Loon 3.5.1(983)+ 新版 Script：script("...", {${a}, ${b}})
    match = re.search(r"script\([^,]+,\s*\{(.*?)\}\)", line)
    return [] if match is None else re.findall(r"\$\{([A-Za-z0-9_]+)\}", match.group(1))


def _header_fields(text: str) -> dict:
    header = {}
    for line in text.splitlines():
        if not line.startswith("#!"):
            break
        key, value = line[2:].split("=", 1)
        header[key] = value
    return header


def _rewrite_rules(text: str) -> list[tuple[str, str]]:
    rules = []
    for raw in _section(text, "Rewrite").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        pattern, action = line.rsplit(None, 1)
        rules.append((pattern, action))
    return rules


def _rule_lines(text: str) -> list[str]:
    lines = []
    for raw in _section(text, "Rule").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        lines.append(line)
    return lines


def _mitm_hosts(text: str) -> set[str]:
    match = re.search(r"(?m)^hostname\s*=\s*(.+)$", text)
    if match is None:
        raise AssertionError("Mitm hostname line is missing")
    return {item.strip() for item in match.group(1).split(",") if item.strip()}


def _local_manifest_row(file: str) -> dict:
    manifest = json.loads((PLUGINS_DIR / "manifest.json").read_text(encoding="utf-8"))
    for row in manifest.get("local", []):
        if row.get("file") == file:
            return row
    raise AssertionError(f"manifest local row is missing: {file}")


def run_script(script_name: str, scenarios: list[dict]) -> list[dict]:
    script = SCRIPTS_DIR / script_name
    payload = json.dumps({"script": str(script), "scenarios": scenarios}, ensure_ascii=False)
    proc = subprocess.run(
        ["node", "-e", NODE_HARNESS],
        input=payload.encode("utf-8"),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"node harness failed for {script_name}: {proc.stderr.decode('utf-8', 'replace')}"
        )
    results = json.loads(proc.stdout.decode("utf-8"))
    if len(results) != len(scenarios):
        raise AssertionError(f"expected {len(scenarios)} results, got {len(results)}")
    for index, result in enumerate(results):
        if result["error"]:
            raise AssertionError(f"scenario {index} failed: {result['error']}")
    return results


def _done(result: dict) -> dict:
    if len(result["calls"]) != 1:
        raise AssertionError(f"expected one $done call, got {result['calls']!r}")
    return result["calls"][0]


def _json_body(done: dict) -> dict:
    return json.loads(done["body"])


def _jd_response(url: str, body: object, *, argument: object = None) -> dict:
    scenario = {
        "request": {"url": url, "headers": {}},
        "response": {"body": body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)},
    }
    if argument is not None:
        scenario["argument"] = argument
    return scenario


class LocalPluginContractTests(unittest.TestCase):
    """Pin locally stored plugin wiring without touching plugin files."""

    def test_jdpure_lpx_declares_and_wires_all_arguments(self):
        text = (PLUGINS_DIR / "JDPure.lpx").read_text(encoding="utf-8")
        declared = _argument_names(text)
        self.assertEqual(
            declared,
            ["top_keep_tejia", "top_keep_new", "keep_wallet", "keep_tools"],
        )
        self.assertEqual(len(declared), len(set(declared)))

        lines = _script_lines(text)
        self.assertTrue(lines)
        script_urls = set()
        used = set()
        for line in lines:
            urls = re.findall(r"script-path=([^,\s]+)", line)
            self.assertEqual(len(urls), 1, line)
            script_urls.add(urls[0])
            names = _placeholders(line)
            if "argument=[" in line:
                self.assertEqual(names, declared, line)
                used.update(names)
        self.assertEqual(used, set(declared))
        self.assertEqual(len(script_urls), 1)
        script_url = next(iter(script_urls))
        self.assertTrue(script_url.startswith(f"{BASE_URL}/Plugins/Scripts/"))
        script_name = script_url.rsplit("/", 1)[-1]
        self.assertEqual(script_name, "JDPure.js")
        script_text = (SCRIPTS_DIR / script_name).read_text(encoding="utf-8")
        first_line = script_text.splitlines()[0]
        version_line = re.fullmatch(r'VERSION = "(v\d+)";', first_line)
        self.assertIsNotNone(version_line)
        self.assertTrue((SCRIPTS_DIR / script_name).is_file())

        header = {}
        for line in text.splitlines():
            if not line.startswith("#!"):
                break
            key, value = line[2:].split("=", 1)
            header[key] = value
        self.assertEqual(header["name"], "京东去广告")
        self.assertTrue(header["desc"])
        self.assertNotIn("Surge 模块", header["desc"])
        icon_prefix = f"{BASE_URL}/"
        self.assertTrue(header["icon"].startswith(icon_prefix))
        self.assertTrue((REPO_ROOT / header["icon"][len(icon_prefix):]).is_file())
        self.assertEqual(script_name, "JDPure.js")

    def test_dragonread_lpx_declares_and_wires_all_arguments(self):
        text = (PLUGINS_DIR / "DragonRead_remove_ads.lpx").read_text(encoding="utf-8")
        declared = _argument_names(text)
        self.assertEqual(
            declared,
            ["empty_ad_sdk", "clean_api", "popup_clean", "drama_clean", "reader_clean", "debug"],
        )
        self.assertEqual(len(declared), len(set(declared)))
        self.assertIn("clean_api = switch,true,", text)

        lines = _script_lines(text)
        self.assertEqual(len(lines), 10)
        for tag in (
            "番茄阅读流广告请求空列表",
            "番茄阅读流广告响应兜底清空",
            "番茄阅读页推广请求空列表",
            "番茄阅读页推广响应兜底清空",
        ):
            self.assertIn(f'tag="{tag}"', text)
        rules = _rule_lines(text)
        for local_rule in (
            "AND,((DOMAIN-SUFFIX,zijieapi.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN-SUFFIX,pangolin-sdk-toutiao.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "DOMAIN-KEYWORD,ads0-normal,REJECT",
            "DOMAIN-SUFFIX,pglstatp-toutiao.com,REJECT",
            "DOMAIN-KEYWORD,ad-sign.byteimg.com,REJECT",
            "DOMAIN,mcs.snssdk.com,REJECT-DICT",
        ):
            self.assertNotIn(local_rule, rules)
        for line in lines:
            urls = [
                legacy or current
                for legacy, current in re.findall(
                    r'script-path=([^,\s]+)|script\("([^"]+)"', line
                )
            ]
            self.assertEqual(
                urls,
                [f"{BASE_URL}/Plugins/Scripts/DragonReadPure.js"],
                line,
            )
            self.assertEqual(_placeholders(line), declared, line)
            if line.startswith(("http-response ", "response if ")):
                self.assertTrue(
                    "requires-body=true" in line or "requires_body=true" in line,
                    line,
                )
            else:
                self.assertTrue(
                    line.startswith(("http-request ", "request if ")), line
                )
                self.assertNotIn("requires-body=true", line)
                self.assertNotIn("requires_body=true", line)
        self.assertTrue((SCRIPTS_DIR / "DragonReadPure.js").is_file())

        hostname_line = re.search(r"(?m)^hostname\s*=\s*(.+)$", text)
        self.assertIsNotNone(hostname_line)
        hosts = {item.strip() for item in hostname_line.group(1).split(",")}
        self.assertEqual(
            hosts,
            {
                "*.pangolin-sdk-toutiao.com",
                "*.pangolin-sdk-toutiao1.com",
                "*.pangolin-sdk-toutiao-b.com",
                "ads0-normal.zijieapi.com",
                "ads1-normal.zijieapi.com",
                "ads2-normal.zijieapi.com",
                "ads4-normal.zijieapi.com",
                "pglstatp-toutiao.com",
                "*.pglstatp-toutiao.com",
                "pglstatp-toutiao-b.com",
                "*.pglstatp-toutiao-b.com",
                "pglstatp-sdk-toutiao.com",
                "*.pglstatp-sdk-toutiao.com",
                "pglstatp-sdk-toutiao-b.com",
                "*.pglstatp-sdk-toutiao-b.com",
                "ad-sign.byteimg.com",
                "ad.zijieapi.com",
                "ib.snssdk.com",
                "api5-normal-sinfonlineb.fqnovel.com",
                "api5-normal-sinfonlinea.fqnovel.com",
                "api5-normal-sinfonlinec.fqnovel.com",
                "api5-normal-sinfnormal.fqnovel.com",
                "api5-normal-lf.fqnovel.com",
                "api5-normal-lq.fqnovel.com",
                "reading.snssdk.com",
            },
        )

    def _assert_local_manifest_row(
        self, plugin_name: str, header: dict, scripts: list[str]
    ) -> None:
        row = _local_manifest_row(f"Plugins/{plugin_name}")
        self.assertEqual(row["name"], header["name"])
        self.assertEqual(row["desc"], header["desc"])
        self.assertEqual(row["icon"], header["icon"])
        self.assertEqual(row["date"], header["date"])
        self.assertEqual(row["source"], "local")
        payload = _lf_bytes(PLUGINS_DIR / plugin_name)
        self.assertEqual(row["sha256"], _sha256(payload))
        self.assertEqual(row["size"], len(payload))
        self.assertEqual(
            [item["file"] for item in row.get("scripts", [])],
            [f"Plugins/Scripts/{name}" for name in scripts],
        )
        for item in row.get("scripts", []):
            script = REPO_ROOT / item["file"]
            self.assertTrue(script.is_file(), item["file"])
            script_payload = _lf_bytes(script)
            self.assertEqual(item["sha256"], _sha256(script_payload), item["file"])
            self.assertEqual(item["size"], len(script_payload), item["file"])
            script_text = script_payload.decode("utf-8")
            version = re.fullmatch(r'VERSION = "(v\d+)";', script_text.splitlines()[0])
            if version is not None:
                self.assertEqual(item["version"], version.group(1), item["file"])
                self.assertEqual(
                    item["body_sha256"],
                    _sha256(script_text.partition("\n")[2].encode("utf-8")),
                    item["file"],
                )

    def _assert_local_header(self, text: str, name: str) -> dict:
        header = _header_fields(text)
        self.assertEqual(header["name"], name)
        self.assertRegex(header["date"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
        icon_prefix = f"{BASE_URL}/"
        self.assertTrue(header["icon"].startswith(icon_prefix), header["icon"])
        self.assertTrue((REPO_ROOT / header["icon"][len(icon_prefix):]).is_file())
        return header

    def test_camscanner_lpx_wires_rewrite_script_and_mitm(self):
        text = (PLUGINS_DIR / "CamScanner_unlock.lpx").read_text(encoding="utf-8")
        header = self._assert_local_header(text, "扫描全能王会员")

        rewrites = _rewrite_rules(text)
        self.assertEqual(len(rewrites), 1)
        pattern, action = rewrites[0]
        self.assertEqual(action, "reject-dict")
        rewrite = re.compile(pattern)
        for url in (
            "https://api.intsig.net/user/cs/operating/app/get_startpic/",
            "https://api.intsig.net/user/cs/operating/app/get_startpic",
            "https://api.intsig.net/user/cs/operating/app/get_startpic/?ip=1",
        ):
            self.assertRegex(url, rewrite)
        self.assertNotRegex(
            "https://api.intsig.net/user/cs/operating/app/get_startpic2/", rewrite
        )

        lines = _script_lines(text)
        self.assertEqual(len(lines), 1)
        line = lines[0]
        self.assertTrue(line.startswith("http-response "), line)
        self.assertEqual(
            re.findall(r"script-path=([^,\s]+)", line),
            [f"{BASE_URL}/Plugins/Scripts/CamScanner.js"],
        )
        self.assertIn("requires-body=true", line)
        self.assertNotIn("argument=", line)
        script_match = re.match(r"^http-response\s+(\S+)\s+script-path=", line)
        self.assertIsNotNone(script_match)
        script_regex = re.compile(script_match.group(1))
        for url in (
            "https://api.intsig.net/user/cs/purchase/cs/query_property?x=1",
            "https://api.intsig.net/purchase/cs/query_property",
            "https://api.intsig.net/user/cs/queryProperty?x=1",
            "https://api.intsig.net/user/cs/queryproperty?x=1",
            "https://api.intsig.net/user/cs/QUERY_PROPERTY?x=1",
            "https://api.intsig.net/user/cs/getPrivilegeItem?x=1",
            "https://api.intsig.net/user/cs/getPrivilegeItem/?x=1",
            "https://api.intsig.net/user/cs/GetPrivilegeItem?x=1",
            "https://api.intsig.net:443/profile",
            "https://api.camscanner.com/v2/profile?x=1",
        ):
            self.assertRegex(url, script_regex)
        for url in (
            "https://api.intsig.net/other?next=/queryProperty",
            "https://api.intsig.net/other?next=/v2/profile",
            "https://evilcamscanner.com/user/profile",
            "https://api.intsig.net/user/cs/query_property/extra",
            "https://api.intsig.net/user/cs/queryProperty_extra?x=1",
            "https://api.intsig.net/apis/upload/image",
            "https://api.camscanner.com/v2/settings?x=1",
        ):
            self.assertNotRegex(url, script_regex)
        self.assertTrue((SCRIPTS_DIR / "CamScanner.js").is_file())
        self.assertTrue({"*.camscanner.com", "*.intsig.net"} <= _mitm_hosts(text))

        self._assert_local_manifest_row(
            "CamScanner_unlock.lpx", header, ["CamScanner.js"]
        )

    def test_local_plugin_scripts_have_no_leading_comments(self):
        scripts = set()
        for name in sorted(LOCAL_PLUGINS | LOCAL_OVERRIDES):
            path = PLUGINS_DIR / name
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            scripts.update(re.findall(r"Plugins/Scripts/([A-Za-z0-9._-]+\.js)", text))
        self.assertGreaterEqual(len(scripts), 3)
        for name in sorted(scripts):
            text = (SCRIPTS_DIR / name).read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertTrue(lines and lines[0].strip(), name)
            self.assertFalse(lines[0].lstrip().startswith(("//", "/*")), name)

    def test_local_plugins_have_no_comments_or_inner_blank_lines(self):
        for name in ("DragonReadPure.js", "CamScanner.js"):
            text = (SCRIPTS_DIR / name).read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertTrue(lines, name)
            for line in lines:
                self.assertTrue(line.strip(), f"{name}: blank line")
                self.assertFalse(
                    line.lstrip().startswith(("//", "/*")),
                    f"{name}: {line}",
                )
        for name in (
            "DragonRead_remove_ads.lpx",
            "CamScanner_unlock.lpx",
            "Watermark_remove_ads.lpx",
        ):
            lines = (PLUGINS_DIR / name).read_text(encoding="utf-8").splitlines()
            for index, line in enumerate(lines):
                if line.startswith("#!"):
                    continue
                if line.lstrip().startswith("#"):
                    self.fail(f"{name}:{index + 1}: {line}")
                if line.strip():
                    continue
                following = next(
                    (item.strip() for item in lines[index + 1 :] if item.strip()),
                    "",
                )
                self.assertTrue(
                    following.startswith("[") and following.endswith("]"),
                    f"{name}:{index + 1}: blank line inside section",
                )

    def test_local_plugin_scripts_declare_versions(self):
        manifest = json.loads((PLUGINS_DIR / "manifest.json").read_text(encoding="utf-8"))
        rows = {}
        for container in [manifest.get("dragonread") or {}, *manifest.get("local", [])]:
            for item in container.get("scripts", []):
                rows[item["file"]] = item
        for name in ("JDPure.js", "DragonReadPure.js", "CamScanner.js"):
            with self.subTest(script=name):
                text = (SCRIPTS_DIR / name).read_text(encoding="utf-8")
                match = re.fullmatch(r'VERSION = "(v\d+)";', text.splitlines()[0])
                self.assertIsNotNone(match)
                if name == "JDPure.js":
                    continue
                row = rows[f"Plugins/Scripts/{name}"]
                self.assertEqual(row["version"], match.group(1))
                body = text.partition("\n")[2]
                self.assertEqual(
                    row["body_sha256"],
                    _sha256(body.encode("utf-8")),
                )

    def test_local_plugin_script_urls_have_no_version_query(self):
        for name in sorted(LOCAL_PLUGINS | LOCAL_OVERRIDES):
            path = PLUGINS_DIR / name
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            urls = re.findall(r'script-path=([^,\s]+)|script\("([^"]+)"', text)
            for legacy, current in urls:
                url = legacy or current
                if "Plugins/Scripts/" in url:
                    with self.subTest(plugin=name, url=url):
                        self.assertNotIn("?", url)

    def test_local_plugins_have_no_legacy_fqpure_reference(self):
        files = set()
        for name in sorted(LOCAL_PLUGINS | LOCAL_OVERRIDES):
            path = PLUGINS_DIR / name
            if not path.is_file():
                continue
            files.add(path)
            text = path.read_text(encoding="utf-8")
            for script in re.findall(r"Plugins/Scripts/([A-Za-z0-9._-]+\.js)", text):
                script_path = SCRIPTS_DIR / script
                if script_path.is_file():
                    files.add(script_path)
        self.assertTrue(files)
        for path in sorted(files):
            with self.subTest(file=path.name):
                self.assertNotIn("fqpure", path.read_text(encoding="utf-8").casefold())

    def test_watermark_lpx_rules_rewrites_and_mitm(self):
        text = (PLUGINS_DIR / "Watermark_remove_ads.lpx").read_text(encoding="utf-8")
        header = self._assert_local_header(text, "今日水印相机去广告")
        self.assertNotIn("[Script]", text)

        lines = _rule_lines(text)
        expected_rules = {
            "DOMAIN,ad.xhey.top,REJECT",
            "DOMAIN-SUFFIX,pglstatp-toutiao.com,REJECT",
            "DOMAIN-SUFFIX,pglstatp-toutiao-b.com,REJECT",
            "DOMAIN-SUFFIX,pglstatp-sdk-toutiao.com,REJECT",
            "DOMAIN-SUFFIX,pglstatp-sdk-toutiao-b.com,REJECT",
            "DOMAIN-SUFFIX,pangolin-sdk-toutiao.com,REJECT",
            "DOMAIN-SUFFIX,pangolin-sdk-toutiao1.com,REJECT",
            "DOMAIN-SUFFIX,pangolin-sdk-toutiao-b.com,REJECT",
            "DOMAIN-KEYWORD,ad-sign.byteimg.com,REJECT",
            "DOMAIN-KEYWORD,-ad.douyinvod.com,REJECT",
            "AND,((DOMAIN,ad.xhey.top),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN-SUFFIX,pglstatp-toutiao.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN-SUFFIX,pglstatp-toutiao-b.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN-SUFFIX,pglstatp-sdk-toutiao.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN-SUFFIX,pglstatp-sdk-toutiao-b.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN-SUFFIX,pangolin-sdk-toutiao.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN-SUFFIX,pangolin-sdk-toutiao1.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN-SUFFIX,pangolin-sdk-toutiao-b.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN-SUFFIX,pangle.cn),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN,api.sogaha.cn),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN-KEYWORD,ad-sign.byteimg.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN-KEYWORD,-ad.douyinvod.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
        }
        self.assertEqual(len(lines), len(expected_rules))
        self.assertEqual(set(lines), expected_rules)
        quic_rules = [line for line in lines if line.startswith("AND,")]
        self.assertEqual(len(quic_rules), 12)
        self.assertEqual(lines, quic_rules + [line for line in lines if not line.startswith("AND,")])
        self.assertEqual(header["loon_version"], "3.5.1(998)")

        rewrites = _rewrite_rules(text)
        self.assertEqual(
            [action for _, action in rewrites],
            ["reject-dict", "reject-200", "reject-200"],
        )
        sogaha, pangolin, pangle = (re.compile(pattern) for pattern, _ in rewrites)
        for url in (
            "https://api.sogaha.cn/ssp/ad/",
            "https://api.sogaha.cn/ssp/ad",
            "https://api.sogaha.cn/ssp/ad?ip=1",
        ):
            self.assertRegex(url, sogaha)
        self.assertNotRegex("https://api.sogaha.cn/ssp/ad2/", sogaha)

        pangolin_hosts = [
            f"{prefix}.pangolin-sdk-toutiao{suffix}.com"
            for prefix in ("api-access", "gromore", "sdk")
            for suffix in ("", "1", "-b")
        ]
        for host in pangolin_hosts:
            self.assertRegex(f"https://{host}/api/ad/get_ads?x=1", pangolin)
            self.assertRegex(f"https://{host}/api/ad", pangolin)
            self.assertNotRegex(f"https://{host}/api/ad2", pangolin)
        self.assertNotRegex(
            "https://api-access.pangolin-sdk-toutiao.com/other", pangolin
        )

        for url in (
            "https://p3.pangle.cn/ad/x",
            "https://p3.pangle.cn/ad",
            "https://p3.pangle.cn/ad?x=1",
            "https://p3.pangle.cn/api/ad/x",
            "https://p3.pangle.cn/material/x",
            "https://p3.pangle.cn/splash/x",
        ):
            self.assertRegex(url, pangle)
        for url in (
            "https://p3.pangle.cn/other",
            "https://p3.pangle.cn/adventure",
            "https://p3.pangle.cn/materialX",
            "https://p3.pangle.cn/splash_extra",
            "https://p3xpangleYcn/ad/x",
            "https://p3.pangleXcn/ad/x",
        ):
            self.assertNotRegex(url, pangle)

        hosts = _mitm_hosts(text)
        self.assertTrue({"*.pangle.cn", "api.sogaha.cn"} <= hosts)
        for host in pangolin_hosts:
            self.assertIn(host, hosts)

        self._assert_local_manifest_row("Watermark_remove_ads.lpx", header, [])

    def test_manifest_metadata_matches_jdpure_and_dragonread_files(self):
        manifest = json.loads((PLUGINS_DIR / "manifest.json").read_text(encoding="utf-8"))
        jdpure = manifest["jdpure"]
        plugin = REPO_ROOT / jdpure["plugin"]
        self.assertEqual(jdpure["plugin"], "Plugins/JDPure.lpx")
        self.assertEqual(jdpure["sha256"], _sha256(_lf_bytes(plugin)))
        self.assertEqual(jdpure["size"], len(_lf_bytes(plugin)))
        self.assertTrue(jdpure["scripts"])
        lpx_text = plugin.read_text(encoding="utf-8")
        date_match = re.search(r"(?m)^#!date=(.+)$", lpx_text)
        self.assertIsNotNone(date_match)
        self.assertEqual(jdpure["date"], date_match.group(1).strip())
        referenced = re.findall(r"Plugins/Scripts/(JDPure\.js)", lpx_text)
        self.assertTrue(referenced)
        self.assertEqual(
            [row["file"] for row in jdpure["scripts"]],
            [f"Plugins/Scripts/{name}" for name in sorted(set(referenced))],
        )
        for row in jdpure["scripts"]:
            script_path = REPO_ROOT / row["file"]
            self.assertTrue(script_path.is_file(), row["file"])
            payload = _lf_bytes(script_path)
            self.assertEqual(row["sha256"], _sha256(payload), row["file"])
            self.assertEqual(row["size"], len(payload), row["file"])
            self.assertRegex(row["source"], r"/JDPure\.v\d+\.js$")

        dragonread = manifest["dragonread"]
        self.assertEqual(dragonread["name"], "DragonRead")
        self.assertEqual(dragonread["plugin"], "Plugins/DragonRead_remove_ads.lpx")
        self.assertEqual(
            dragonread["plugin_source"],
            "https://kelee.one/Tool/Loon/Lpx/DragonRead_remove_ads.lpx",
        )
        plugin = REPO_ROOT / dragonread["plugin"]
        payload = _lf_bytes(plugin)
        self.assertEqual(dragonread["sha256"], _sha256(payload))
        self.assertEqual(dragonread["size"], len(payload))
        date_match = re.search(r"(?m)^#!date=(.+)$", payload.decode("utf-8"))
        self.assertIsNotNone(date_match)
        self.assertEqual(dragonread["date"], date_match.group(1).strip())
        self.assertEqual(
            [row["file"] for row in dragonread["scripts"]],
            ["Plugins/Scripts/DragonReadPure.js"],
        )
        for row in dragonread["scripts"]:
            script_path = REPO_ROOT / row["file"]
            self.assertTrue(script_path.is_file(), row["file"])
            script_payload = _lf_bytes(script_path)
            self.assertEqual(row["sha256"], _sha256(script_payload), row["file"])
            self.assertEqual(row["size"], len(script_payload), row["file"])
            script_text = script_payload.decode("utf-8")
            version = re.fullmatch(r'VERSION = "(v\d+)";', script_text.splitlines()[0])
            self.assertIsNotNone(version)
            self.assertEqual(row["version"], version.group(1))
            body = script_text.partition("\n")[2]
            self.assertEqual(row["body_sha256"], _sha256(body.encode("utf-8")))

        snapshot = json.loads(
            (PLUGINS_DIR / "hub-manifest.json").read_text(encoding="utf-8")
        )
        row = next(
            item for item in snapshot["plugins"]
            if item["file"] == "Plugins/DragonRead_remove_ads.lpx"
        )
        plugin = PLUGINS_DIR / "DragonRead_remove_ads.lpx"
        self.assertEqual(row["sha256"], _sha256(_lf_bytes(plugin)))
        self.assertEqual(row["size"], len(_lf_bytes(plugin)))
        self.assertEqual(row["date"], dragonread["date"])
        self.assertEqual(
            [item["file"] for item in row["scripts"]],
            ["Plugins/Scripts/DragonReadPure.js"],
        )
        for script in row["scripts"]:
            script_path = REPO_ROOT / script["file"]
            payload = _lf_bytes(script_path)
            self.assertEqual(script["sha256"], _sha256(payload))
            self.assertEqual(script["size"], len(payload))
            text = payload.decode("utf-8")
            version = re.fullmatch(r'VERSION = "(v\d+)";', text.splitlines()[0])
            self.assertIsNotNone(version)
            self.assertEqual(script["version"], version.group(1))
            self.assertEqual(
                script["body_sha256"],
                _sha256(text.partition("\n")[2].encode("utf-8")),
            )


class CamScannerScriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("node"):
            raise unittest.SkipTest("node is not installed")

    @staticmethod
    def _response(url: str, body: object, *, status: object = 200, qx: bool = False) -> dict:
        scenario = {
            "request": {"url": url},
            "response": {
                "status": status,
                "body": body if isinstance(body, str) else json.dumps(body, ensure_ascii=False),
            },
        }
        if qx:
            scenario["qx"] = True
        return scenario

    def test_query_property_merges_vip_and_balances(self):
        url = "https://api.intsig.net/user/cs/purchase/cs/query_property?x=1"
        body = {
            "code": 0,
            "msg": "ok",
            "data": {
                "nickname": "keep",
                "psnl_vip_property": {"svip": 0, "grade": 0, "keep": "yes"},
                "fax_balance": "0",
                "ocr_balance": 0,
                "other": {"x": 1},
            },
        }
        object_scenario = {
            "request": {"url": url},
            "response": {
                "status": 200,
                "body": {"code": 0, "data": {"svip": 0}},
            },
        }
        scenarios = [
            self._response(url, body),
            self._response(
                "https://api.intsig.net/purchase/cs/query_property",
                "\ufeff" + json.dumps({"data": {"psnl_vip_property": {"svip": 0}}}, ensure_ascii=False),
            ),
            object_scenario,
        ]
        results = run_script("CamScanner.js", scenarios)

        done = _done(results[0])
        self.assertEqual(set(done), {"body"})
        out = _json_body(done)
        self.assertEqual(out["code"], 0)
        self.assertEqual(out["msg"], "ok")
        data = out["data"]
        self.assertEqual(data["nickname"], "keep")
        self.assertEqual(data["other"], {"x": 1})
        vip = data["psnl_vip_property"]
        self.assertEqual(vip["keep"], "yes")
        self.assertEqual(vip["svip"], 1)
        self.assertEqual(vip["vip_type"], "svip")
        self.assertEqual(vip["grade"], 2)
        self.assertEqual(vip["group1_paid"], 1)
        self.assertEqual(vip["group2_paid"], 0)
        self.assertTrue(vip["auto_renewal"])
        self.assertEqual(vip["expiry"], 4092599349)
        self.assertEqual(vip["nxt_renew_tm"], "4092599349")
        self.assertEqual(vip["level_info"], {"level": 1, "days": 1, "end_days": 30})
        self.assertEqual(
            vip["vip_level_info"],
            {"score": 0, "level": 0, "next_score": 1, "start_score": 0, "create_time": 0},
        )
        for key, expected in {
            "fax_balance": "99999",
            "used_points": "99999",
            "points": "99999",
            "pdfword_balance": "100010",
            "bookmode_balance": 100010,
            "immt_expy_points": "99999",
            "ocr_balance": 99999,
            "no_login_ocr_balance": 99999,
            "CamScanner_RoadMap": 100000,
        }.items():
            self.assertEqual(data[key], expected, key)

        bom = _json_body(_done(results[1]))["data"]
        self.assertEqual(bom["psnl_vip_property"]["svip"], 1)
        self.assertEqual(bom["points"], "99999")

        parsed = _json_body(_done(results[2]))["data"]
        self.assertEqual(parsed["svip"], 0)
        self.assertEqual(parsed["psnl_vip_property"]["svip"], 1)
        self.assertEqual(parsed["ocr_balance"], 99999)

    def test_path_segment_boundaries_and_response_url_precedence(self):
        scenarios = [
            self._response(
                "https://api.intsig.net/user/cs/queryProperty_extra?x=1",
                {"data": {"ar_property": {"svip": 0, "ar_keep": 1}}},
            ),
            self._response(
                "https://api.intsig.net/user/cs/purchase/cs/query_property_extra?x=1",
                {"data": {"nickname": "keep"}},
            ),
            self._response(
                "https://api.intsig.net/user/cs/getPrivilegeItem_extra?x=1",
                {"data": {"uid": 7}},
            ),
            {
                "request": {"url": "https://api.intsig.net/other"},
                "response": {
                    "url": "https://api.intsig.net/user/cs/queryProperty?x=1",
                    "status": 200,
                    "body": json.dumps(
                        {"data": {"psnl_vip_property": {"svip": 0}}}
                    ),
                },
            },
            self._response(
                "https://api.intsig.net/user/cs/purchase/cs/query_property/extra?x=1",
                {"data": {"psnl_vip_property": {"svip": 0}}},
            ),
            self._response(
                "https://api.intsig.net/user/cs/getPrivilegeItem/extra?x=1",
                {"data": {"uid": 7}},
            ),
        ]
        results = run_script("CamScanner.js", scenarios)
        for result in results[:3] + results[5:]:
            self.assertEqual(_done(result), {})
        changed = _json_body(_done(results[3]))["data"]
        self.assertEqual(changed["psnl_vip_property"]["svip"], 1)
        generic = _json_body(_done(results[4]))["data"]
        self.assertEqual(generic["psnl_vip_property"]["svip"], 1)
        self.assertNotIn("fax_balance", generic)

    def test_query_property_v2_branches_and_query_string_guard(self):
        url = "https://api.intsig.net/user/cs/queryProperty?x=1"
        nested = {
            "data": {
                "ar_property": {
                    "psnl_vip_property": {"svip": 0, "keep": "ar"},
                    "ar_keep": 1,
                },
                "psnl_vip_property": {"svip": 0, "keep": "top"},
                "other": 2,
            }
        }
        top = {
            "data": {
                "psnl_vip_property": {"svip": 0, "keep": "top"},
                "other": 2,
            }
        }
        ar_only = {"data": {"ar_property": {"ar_keep": 1}, "other": 2}}
        ar_without_nested = {
            "data": {
                "ar_property": {"ar_keep": 1},
                "psnl_vip_property": {"svip": 0, "keep": "top"},
                "other": 2,
            }
        }
        empty = {"data": {"other": 2}}
        spoof = {
            "request": {"url": "https://api.intsig.net/other?next=/queryProperty"},
            "response": {
                "status": 200,
                "body": json.dumps(
                    {"data": {"ar_property": {"psnl_vip_property": {"svip": 0}}}}
                ),
            },
        }
        scenarios = [
            self._response(url, nested),
            self._response(url, top),
            self._response(url, ar_only),
            self._response(url, empty),
            self._response(url, ar_without_nested),
            spoof,
        ]
        results = run_script("CamScanner.js", scenarios)

        nested_out = _json_body(_done(results[0]))["data"]
        vip = nested_out["ar_property"]["psnl_vip_property"]
        self.assertEqual(vip["keep"], "ar")
        self.assertEqual(vip["svip"], 1)
        self.assertEqual(nested_out["ar_property"]["ar_keep"], 1)
        self.assertEqual(nested_out["psnl_vip_property"], {"svip": 0, "keep": "top"})
        self.assertEqual(nested_out["other"], 2)

        top_out = _json_body(_done(results[1]))["data"]
        self.assertEqual(top_out["psnl_vip_property"]["keep"], "top")
        self.assertEqual(top_out["psnl_vip_property"]["svip"], 1)
        self.assertEqual(top_out["other"], 2)
        self.assertNotIn("fax_balance", top_out)

        ar_out = _json_body(_done(results[2]))["data"]
        self.assertEqual(ar_out["ar_property"]["ar_keep"], 1)
        self.assertEqual(ar_out["ar_property"]["psnl_vip_property"]["svip"], 1)
        self.assertEqual(ar_out["other"], 2)

        self.assertEqual(_done(results[3]), {})
        ar_without_nested_out = _json_body(_done(results[4]))["data"]
        self.assertEqual(ar_without_nested_out["ar_property"], {"ar_keep": 1})
        self.assertEqual(ar_without_nested_out["psnl_vip_property"]["keep"], "top")
        self.assertEqual(ar_without_nested_out["psnl_vip_property"]["svip"], 1)
        self.assertEqual(ar_without_nested_out["other"], 2)
        self.assertNotIn("fax_balance", ar_without_nested_out)
        self.assertEqual(_done(results[5]), {})

    def test_get_privilege_item_merges_groups_and_preserves_unrelated_data(self):
        url = "https://api.intsig.net/user/cs/getPrivilegeItem?x=1"
        body = {
            "code": 0,
            "data": {
                "uid": 7,
                "other": "keep",
                "data": {
                    "custom": [{"balance": 1, "item": "Keep"}],
                    "document": [
                        {"balance": 0, "item": "Old"},
                        {"balance": 0, "item": "CamScanner_Pic2pdf"},
                    ],
                },
            },
        }
        spoof = {
            "request": {"url": "https://api.intsig.net/user/profile?next=/getPrivilegeItem"},
            "response": {
                "status": 200,
                "body": json.dumps({"data": {"uid": 7, "data": {"custom": []}}}),
            },
        }
        scenarios = [
            self._response(url, body),
            self._response(url, {"data": {"uid": 8}}),
            spoof,
        ]
        results = run_script("CamScanner.js", scenarios)

        out = _json_body(_done(results[0]))
        self.assertEqual(out["code"], 0)
        data = out["data"]
        self.assertEqual(data["uid"], 7)
        self.assertEqual(data["other"], "keep")
        groups = data["data"]
        self.assertEqual(groups["custom"], [{"balance": 1, "item": "Keep"}])
        self.assertEqual(len(groups["document"]), 9)
        self.assertEqual(groups["document"][0], {"balance": -1, "item": "CamScanner_Pic2pdf"})
        self.assertEqual(
            groups["document"][7],
            {"balance": 99999, "item": "CamScanner_Intellect_Erase"},
        )
        self.assertEqual(groups["document"][8], {"balance": 0, "item": "Old"})
        self.assertEqual(
            sum(1 for item in groups["document"] if item["item"] == "CamScanner_Pic2pdf"),
            1,
        )
        self.assertEqual(len(groups["transfer"]), 4)
        self.assertEqual(len(groups["other"]), 6)
        self.assertEqual(len(groups["scaner"]), 7)
        self.assertEqual(groups["pure"], [{"balance": -1, "item": "CamScanner_IP_REMOVEAD"}])
        self.assertIn({"balance": -1, "item": "CamScanner_HDScan"}, groups["scaner"])
        self.assertIn({"balance": 99999, "item": "CamScanner_CloudOCR"}, groups["transfer"])

        fallback = _json_body(_done(results[1]))["data"]
        self.assertEqual(fallback["uid"], 8)
        self.assertEqual(len(fallback["data"]["document"]), 8)

        self.assertEqual(_done(results[2]), {})

    def test_generic_merge_status_and_malformed_body_passthrough(self):
        vip_url = "https://api.camscanner.com/v2/profile?x=1"
        generic_body = {
            "data": {
                "psnl_vip_property": {"svip": 0, "keep": "yes"},
                "other": 1,
            }
        }
        target_url = "https://api.intsig.net/purchase/cs/query_property"
        valid_body = {"data": {"psnl_vip_property": {"svip": 0}}}
        nested_generic = {
            "data": {
                "ar_property": {
                    "psnl_vip_property": {"svip": 0, "keep": "ar"},
                    "ar_keep": 1,
                },
                "other": 1,
            }
        }
        scenarios = [
            self._response(vip_url, generic_body),
            self._response(vip_url, {"data": {"other": 1}}),
            self._response(vip_url, {"data": {"note": "psnl_vip_property"}}),
            self._response(vip_url, '{"data":{"psnl_vip_property":'),
            self._response(target_url, "<html>not json</html>"),
            self._response(target_url, [{"data": {"psnl_vip_property": {"svip": 0}}}]),
            self._response(target_url, {"code": 0}),
            self._response(target_url, ""),
            {"request": {"url": target_url}, "response": {"status": 200}},
            {
                "request": {"url": target_url},
                "response": {"status": 500, "body": json.dumps(valid_body)},
            },
            {
                "request": {"url": target_url},
                "response": {"status": "HTTP/1.1 502 Bad Gateway", "body": json.dumps(valid_body)},
            },
            {
                "request": {"url": target_url},
                "response": {"status": "HTTP/1.1 200 OK", "body": json.dumps(valid_body)},
            },
            {"request": {"url": target_url}},
            self._response(vip_url, nested_generic),
            self._response(vip_url, {"data": {"ar_property": {"ar_keep": 1}}}),
            self._response("https://api.intsig.net/profile?x=1", generic_body),
        ]
        results = run_script("CamScanner.js", scenarios)

        generic = _json_body(_done(results[0]))["data"]
        self.assertEqual(generic["psnl_vip_property"]["keep"], "yes")
        self.assertEqual(generic["psnl_vip_property"]["svip"], 1)
        self.assertEqual(generic["other"], 1)
        self.assertNotIn("fax_balance", generic)

        for index, result in enumerate(results[1:11], start=1):
            with self.subTest(scenario=index):
                self.assertEqual(_done(result), {})

        ok = _json_body(_done(results[11]))["data"]
        self.assertEqual(ok["psnl_vip_property"]["svip"], 1)
        self.assertEqual(_done(results[12]), {})
        nested = _json_body(_done(results[13]))["data"]
        self.assertEqual(nested["ar_property"]["psnl_vip_property"]["keep"], "ar")
        self.assertEqual(nested["ar_property"]["psnl_vip_property"]["svip"], 1)
        self.assertEqual(nested["ar_property"]["ar_keep"], 1)
        self.assertEqual(nested["other"], 1)
        self.assertEqual(_done(results[14]), {})
        root_profile = _json_body(_done(results[15]))["data"]
        self.assertEqual(root_profile["psnl_vip_property"]["svip"], 1)
        self.assertEqual(root_profile["other"], 1)

    def test_qx_body_bytes_are_decoded(self):
        url = "https://api.intsig.net/purchase/cs/query_property"
        payload = b"\xef\xbb\xbf" + json.dumps(
            {"data": {"nickname": "扫描", "psnl_vip_property": {"svip": 0}}},
            ensure_ascii=False,
        ).encode("utf-8")
        scenario = {
            "request": {"url": url},
            "qx": True,
            "response": {"status": "HTTP/1.1 200 OK", "bodyBytes": list(payload)},
        }
        fallback = {
            "request": {"url": url},
            "qx": True,
            "noTextDecoder": True,
            "response": {"status": "HTTP/1.1 200 OK", "bodyBytes": list(payload)},
        }
        empty_body = {
            "request": {"url": url},
            "qx": True,
            "response": {
                "status": "HTTP/1.1 200 OK",
                "body": [],
                "bodyBytes": list(payload),
            },
        }
        results = run_script("CamScanner.js", [scenario, fallback, empty_body])
        for result in results:
            done = _done(result)
            self.assertEqual(set(done), {"body"})
            data = _json_body(done)["data"]
            self.assertEqual(data["nickname"], "扫描")
            self.assertEqual(data["psnl_vip_property"]["svip"], 1)
            self.assertEqual(data["points"], "99999")

    def test_login_and_auth_paths_and_queries_are_passed_through(self):
        body = {"data": {"psnl_vip_property": {"svip": 0}, "nickname": "keep"}}
        urls = [
            "https://api.intsig.net/user/login/profile",
            "https://api.intsig.net/user/passport/query_property",
            "https://api.intsig.net/auth/queryProperty?x=1",
            "https://api.intsig.net/user/sso/getPrivilegeItem",
            "https://api.intsig.net/oauth/token/profile?x=1",
            "https://api.intsig.net/user/loginCheck/profile",
            "https://api.intsig.net/user/passportLogin/query_property",
            "https://api.intsig.net/oauth2/queryProperty?x=1",
            "https://api.intsig.net/user/authenticate/getPrivilegeItem",
            "https://api.intsig.net/user/signout/profile",
            "https://api.intsig.net/user/profile?need_login=1",
            "https://api.intsig.net/user/profile?logout=1",
            "https://api.intsig.net/purchase/cs/query_property?isNeedLogin=true",
            "https://api.intsig.net/user/profile?auth%5Ftoken=abc",
        ]
        scenarios = [self._response(url, body) for url in urls]
        results = run_script("CamScanner.js", scenarios)
        for result in results:
            self.assertEqual(_done(result), {})

    def test_query_property_matches_any_path_suffix_and_normal_queries(self):
        urls = [
            "https://api.intsig.net/vip/query_property?x=1",
            "https://api.camscanner.com/v2/QUERY_PROPERTY",
            "https://api.intsig.net/user/cs/query_property/",
            "https://api.intsig.net/vip/query_property?access_token=abc",
        ]
        scenarios = [
            self._response(url, {"data": {"nickname": "keep"}}) for url in urls
        ]
        results = run_script("CamScanner.js", scenarios)
        for result in results:
            data = _json_body(_done(result))["data"]
            self.assertEqual(data["nickname"], "keep")
            self.assertEqual(data["psnl_vip_property"]["svip"], 1)
            self.assertEqual(data["points"], "99999")


class JDPureScriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("node"):
            raise unittest.SkipTest("node is not installed")

    def test_request_stubs_and_platform_shapes(self):
        scenarios = [
            {
                "request": {"url": "https://api.m.jd.com/client.action?functionId=queryPagePopWindow&x=1"},
            },
            {
                "request": {"url": "https://color.jddj.com/client.action?functionId=search_recommendRanking"},
            },
            {
                "request": {"url": "https://api.m.jd.com/client.action?functionId=unknownThing"},
            },
            {
                "request": {"url": "https://api.m.jd.com/client.action?functionId=obtainBffGrowingInfo"},
                "qx": True,
            },
        ]
        results = run_script("JDPure.js", scenarios)

        first = _done(results[0])
        self.assertEqual(first["response"]["status"], 200)
        self.assertEqual(first["response"]["headers"], {"Content-Type": "application/json"})
        payload = _json_body(first["response"])
        self.assertEqual(payload["isShow"], "0")
        self.assertEqual(payload["result"], {})

        second = _done(results[1])
        self.assertEqual(_json_body(second["response"]), {"code": "0", "result": []})

        self.assertEqual(_done(results[2]), {})

        qx = _done(results[3])
        self.assertEqual(qx["status"], "HTTP/1.1 200 OK")
        self.assertEqual(qx["headers"], {"Content-Type": "application/json"})
        self.assertEqual(
            _json_body(qx),
            {"code": 0, "data": {"floorList": []}, "success": True, "message": "success"},
        )

    def test_settings_page_merges_arguments_and_saved_state(self):
        def settings(payload: dict) -> dict:
            html = _done(payload)["response"]
            self.assertEqual(html["status"], 200)
            self.assertEqual(html["headers"]["Content-Type"], "text/html; charset=utf-8")
            match = re.search(r"var D=(\{.*?\});var V=", html["body"])
            self.assertIsNotNone(match)
            return json.loads(match.group(1))

        scenarios = [
            {
                "request": {"url": "https://pro.m.jd.com/jdpure/settings"},
                "argument": {
                    "keep_tools": 0,
                    "top_keep_new": True,
                    "keep_wallet": "false",
                    "top_keep_tejia": "{{{top_keep_tejia}}}",
                },
                "loon": True,
            },
            {
                "request": {"url": "https://pro.m.jd.com/jdpure/settings"},
                "argument": '{"top_keep_new":"true","keep_wallet":"1","keep_tools":false}',
            },
            {
                "request": {"url": "https://pro.m.jd.com/jdpure/settings"},
                "argument": "bad&&=x&top_keep_tejia=0&keep_tools=false",
            },
            {
                "request": {"url": "https://pro.m.jd.com/jdpure/settings"},
                "store": {"JDPure_settings": '{"top_keep_new":1,"keep_tools":0}'},
            },
        ]
        results = run_script("JDPure.js", scenarios)

        first = settings(results[0])
        self.assertEqual(
            [item["k"] for item in first["items"]],
            [
                "top_keep_tejia",
                "top_keep_new",
                "keep_wallet",
                "keep_tools",
                "ms_keep_ziti",
                "ms_keep_butie",
            ],
        )
        self.assertEqual(
            first["cur"],
            {
                "top_keep_tejia": 1,
                "top_keep_new": 1,
                "keep_wallet": 0,
                "keep_tools": 0,
                "ms_keep_ziti": 0,
                "ms_keep_butie": 0,
            },
        )
        self.assertFalse(first["saved"])
        self.assertFalse(first["qx"])
        self.assertTrue(first["loon"])

        second = settings(results[1])
        self.assertEqual(second["cur"]["top_keep_new"], 1)
        self.assertEqual(second["cur"]["keep_wallet"], 1)
        self.assertEqual(second["cur"]["keep_tools"], 0)

        third = settings(results[2])
        self.assertEqual(third["cur"]["top_keep_tejia"], 0)
        self.assertEqual(third["cur"]["keep_tools"], 0)

        fourth = settings(results[3])
        self.assertTrue(fourth["saved"])
        self.assertEqual(fourth["cur"]["top_keep_new"], 1)
        self.assertEqual(fourth["cur"]["keep_tools"], 0)

    def test_settings_save_reset_and_qx_body_bytes(self):
        scenarios = [
            {
                "request": {
                    "url": "https://pro.m.jd.com/jdpure/save?keep_tools=0&keep_wallet=1&unknown=1",
                    "body": '{"top_keep_tejia":0,"keep_tools":1,"bogus":1}',
                },
            },
            {
                "request": {"url": "https://pro.m.jd.com/jdpure/reset?_t=123"},
                "store": {"JDPure_settings": '{"keep_tools":0}'},
            },
            {
                "request": {"url": "https://pro.m.jd.com/jdpure/save?foo=1", "body": '{"bar":2}'},
                "store": {"JDPure_settings": '{"keep_tools":0}'},
            },
            {
                "request": {
                    "url": "https://pro.m.jd.com/jdpure/save",
                    "bodyBytes": list('{"keep_wallet":1,"top_keep_new":0}'.encode("utf-8")),
                },
                "qx": True,
            },
        ]
        results = run_script("JDPure.js", scenarios)

        saved = _done(results[0])["response"]
        self.assertEqual(saved["status"], 200)
        self.assertEqual(
            _json_body(saved),
            {
                "ok": True,
                "cur": {"top_keep_tejia": 0, "keep_wallet": 1, "keep_tools": 0},
            },
        )
        self.assertEqual(
            json.loads(results[0]["store"]["JDPure_settings"]),
            {"top_keep_tejia": 0, "keep_wallet": 1, "keep_tools": 0},
        )

        reset = _done(results[1])["response"]
        self.assertEqual(reset["status"], 200)
        self.assertEqual(_json_body(reset), {"ok": True})
        self.assertNotIn("JDPure_settings", results[1]["store"])

        rejected = _done(results[2])["response"]
        self.assertEqual(rejected["status"], 400)
        self.assertEqual(_json_body(rejected), {"ok": False})
        self.assertEqual(results[2]["store"]["JDPure_settings"], '{"keep_tools":0}')

        qx_saved = _done(results[3])
        self.assertEqual(qx_saved["status"], "HTTP/1.1 200 OK")
        self.assertEqual(
            _json_body(qx_saved),
            {"ok": True, "cur": {"top_keep_new": 0, "keep_wallet": 1}},
        )
        self.assertEqual(
            json.loads(results[3]["store"]["JDPure_settings"]),
            {"top_keep_new": 0, "keep_wallet": 1},
        )

    @staticmethod
    def _personinfo_body() -> dict:
        return {
            "code": "0",
            "titleBarIconBubble": {"x": 1},
            "floors": [
                {
                    "tag": "tool-mid",
                    "mId": "jdmine_iconToolFloor_v26",
                    "data": {
                        "tnData": {
                            "bigSaleFloor": 1,
                            "cardList": [1],
                            "walletList": [{"x": 1}],
                            "keepInside": 1,
                        },
                        "tnConfig": {"templateId": "iconToolFloor"},
                    },
                },
                {"tag": "tool-behavior", "mId": "behaviorFloor_v26", "data": {}},
                {"tag": "tool-move", "mId": "jdmine_behavior_move", "data": {}},
                {"tag": "tool-ref", "refId": "actionTNFloorTN", "data": {}},
                {"tag": "tool-type", "type": "iconToolFloor", "data": {}},
                {"tag": "tool-tpl", "data": {"tnConfig": {"templateId": "iconToolFloor_v2"}}},
                {"tag": "bigsale", "mId": "bigSaleFloor", "data": {}},
                {"tag": "wallet-simple", "mId": "simpleCardFloor_v26", "data": {}},
                {"tag": "wallet-three", "mId": "jdmine_threeInOneFloor_v26", "data": {}},
                {
                    "tag": "wallet-old",
                    "mId": "walletFloor",
                    "data": {"tnData": {"walletList": [{"x": 1}]}},
                },
                {
                    "tag": "normal",
                    "mId": "normalFloor",
                    "data": {
                        "titleBarIconBubble": {"x": 1},
                        "commonPopup": {"x": 1},
                        "commonTips": [1],
                        "commonWindows": [{"x": 1}],
                        "commentRemindInfo": {"infos": [{"x": 1}]},
                        "topNavigationBar": {
                            "settingInfos": [
                                {"redDot": {"bubbleText": "新"}, "keep": 1},
                                {"keep": 2},
                            ]
                        },
                        "tnData": {
                            "bigSaleFloor": {"x": 1},
                            "cardList": [1],
                            "giftInfo": {"x": 1},
                            "walletList": [{"x": 1}],
                            "equityList": [
                                {"functionId": "couponMiaoSong"},
                                {"functionId": "keepMe"},
                            ],
                            "keepTn": 1,
                        },
                    },
                },
                {
                    "tag": "order",
                    "mId": "orderFloor",
                    "data": {
                        "tnData": {
                            "commentRemindInfo": {"infos": [{"x": 1}]},
                            "walletList": [{"x": 1}],
                        }
                    },
                },
            ],
            "others": {
                "floors": [
                    {"tag": "tool-other", "mId": "iconToolFloor", "data": {}},
                    {"tag": "wallet-other", "mId": "walletFloor", "data": {}},
                ]
            },
        }

    def test_personinfo_keep_tools_wallet_and_v23_cleanup(self):
        url = "https://api.m.jd.com/client.action?functionId=personinfoBusiness"
        base = self._personinfo_body()
        scenarios = [
            _jd_response(url, base),
            _jd_response(url, base, argument={"keep_tools": 0, "keep_wallet": 1}),
            _jd_response(
                url,
                base,
                argument={"keep_tools": 1, "keep_wallet": 0},
            ),
        ]
        scenarios[2]["store"] = {
            "JDPure_settings": '{"keep_tools":0,"keep_wallet":1}'
        }
        results = run_script("JDPure.js", scenarios)

        default = _json_body(_done(results[0]))
        floors = {floor["tag"]: floor for floor in default["floors"]}
        self.assertEqual(
            [floor["tag"] for floor in default["floors"]],
            [
                "tool-mid",
                "tool-behavior",
                "tool-move",
                "tool-ref",
                "tool-type",
                "tool-tpl",
                "normal",
                "order",
            ],
        )
        self.assertEqual(floors["tool-mid"]["data"]["tnData"]["keepInside"], 1)
        self.assertEqual(floors["tool-mid"]["data"]["tnData"]["bigSaleFloor"], 1)
        self.assertEqual(floors["tool-mid"]["data"]["tnData"]["cardList"], [1])
        self.assertEqual(
            floors["tool-mid"]["data"]["tnData"]["walletList"], [{"x": 1}]
        )
        self.assertEqual([floor["tag"] for floor in default["others"]["floors"]], ["tool-other"])
        self.assertNotIn("titleBarIconBubble", default)

        normal = floors["normal"]["data"]
        self.assertNotIn("titleBarIconBubble", normal)
        self.assertNotIn("commonPopup", normal)
        self.assertEqual(normal["commonTips"], [])
        self.assertEqual(normal["commonWindows"], [])
        self.assertEqual(normal["commentRemindInfo"], {"infos": []})
        self.assertNotIn("redDot", normal["topNavigationBar"]["settingInfos"][0])
        self.assertEqual(normal["topNavigationBar"]["settingInfos"][1], {"keep": 2})
        tn = normal["tnData"]
        for key in ("bigSaleFloor", "cardList", "giftInfo", "walletList"):
            self.assertNotIn(key, tn)
        self.assertEqual(tn["equityList"], [{"functionId": "keepMe"}])
        self.assertEqual(tn["keepTn"], 1)
        order_tn = floors["order"]["data"]["tnData"]
        self.assertEqual(order_tn["commentRemindInfo"], {"infos": []})
        self.assertNotIn("walletList", order_tn)

        expanded = _json_body(_done(results[1]))
        self.assertEqual(
            [floor["tag"] for floor in expanded["floors"]],
            ["wallet-simple", "wallet-three", "wallet-old", "normal", "order"],
        )
        self.assertEqual(
            [floor["tag"] for floor in expanded["others"]["floors"]],
            ["wallet-other"],
        )
        expanded_normal = next(f for f in expanded["floors"] if f["tag"] == "normal")
        self.assertEqual(expanded_normal["data"]["tnData"]["walletList"], [{"x": 1}])
        expanded_order = next(f for f in expanded["floors"] if f["tag"] == "order")
        self.assertEqual(expanded_order["data"]["tnData"]["walletList"], [{"x": 1}])
        # Saved settings override plugin arguments.
        self.assertEqual(_done(results[2])["body"], _done(results[1])["body"])

    def test_welcome_home_tabs_preload_and_channel(self):
        url = "https://api.m.jd.com/client.action?functionId=welcomeHome"
        body = {
            "multipleTabs": {
                "content": {
                    "data": [
                        {"tabName": "首页", "tabType": "0", "url": "https://m.jd.com/"},
                        {"tabName": "秒送", "url": "https://m.jd.com/song"},
                        {
                            "tabName": "特价",
                            "url": "https://pro.m.jd.com/mall/active/x?babelChannel=ttt49&mTabId=1",
                        },
                        {
                            "tabName": "新品",
                            "url": "https://pro.m.jd.com/mall/active/y?mTabId=2&foo=1",
                        },
                    ]
                }
            },
            "promotionTabs": [1],
            "calender": {"x": 1},
            "floatLayer": {"x": 1},
            "topBgImgBig": "x",
            "pullDownFloor": {"x": 1},
            "skinConfig": {"x": 1},
            "searchIcon": {"x": 1},
            "webViewFloorList": [{"x": 1}],
            "futureFloorList": [{"type": "fullload"}, {"type": "fullload"}],
            "floorList": [
                {"tag": "search", "type": "search", "mId": "search"},
                {"tag": "hybrid", "type": "hybrid"},
                {"tag": "icon", "type": "dynamicIcon"},
                {"tag": "ad", "type": "feeds", "isAd": 1},
                {"tag": "feed", "type": "feeds", "mId": "feed"},
            ],
        }
        scenarios = [
            _jd_response(url, body),
            _jd_response(url, body, argument={"top_keep_tejia": 0, "top_keep_new": 1}),
        ]
        results = run_script("JDPure.js", scenarios)

        default = _json_body(_done(results[0]))
        tabs = default["multipleTabs"]["content"]["data"]
        self.assertEqual([tab["tabName"] for tab in tabs], ["首页", "秒送", "特价"])
        self.assertEqual(
            tabs[2]["url"],
            "https://pro.m.jd.com/mall/active/x?babelChannel=ttt49",
        )
        self.assertEqual(results[0]["store"].get("JDPure_tejia_channel"), "ttt49")
        for key in (
            "promotionTabs",
            "calender",
            "floatLayer",
            "topBgImgBig",
            "pullDownFloor",
            "skinConfig",
            "searchIcon",
        ):
            self.assertNotIn(key, default)
        self.assertEqual(default["webViewFloorList"], [])
        self.assertEqual(default["futureFloorList"], [])
        self.assertEqual([floor["tag"] for floor in default["floorList"]], ["search", "feed"])

        new_tab = _json_body(_done(results[1]))
        tabs = new_tab["multipleTabs"]["content"]["data"]
        self.assertEqual([tab["tabName"] for tab in tabs], ["首页", "秒送", "新品"])
        self.assertEqual(
            tabs[2]["url"],
            "https://pro.m.jd.com/mall/active/y?foo=1",
        )

    def test_seconds_delivery_switches_and_waimai_wallet(self):
        hours_home = {
            "result": {
                "config": {
                    "searchFloor": {
                        "data": [{"searchWords": ["热搜"], "keep": 1}],
                    },
                    "topTabFloor": {
                        "data": [
                            {"tabName": "常点", "selectFlag": 1},
                            {"tabName": "首页", "selectFlag": 0},
                            {"tabName": "购物"},
                        ]
                    },
                },
                "data": [
                    {"tag": "top", "floorStyle": 37},
                    {
                        "tag": "ops",
                        "tnConfigVO": {"businessCode": "nearby_HourlyGo_Operation_Tags"},
                    },
                    {"tag": "ad", "isAd": 1},
                    {"tag": "keep", "floorStyle": 1},
                ],
            }
        }
        hours_feeds = {
            "result": {
                "homeChannelFloorVOS": [
                    {"tag": "ziti", "floorStyle": 92},
                    {
                        "tag": "butie",
                        "tnConfigVO": {"businessCode": "HourlyGo_HotProductFloor"},
                    },
                    {
                        "tag": "ops",
                        "tnConfigVO": {"businessCode": "nearby_HourlyGo_Operation_Tags"},
                    },
                    {"tag": "normal"},
                ],
                "feedsDataList": [
                    {
                        "feedsTabDataSize": "3",
                        "feedsDataVOList": [
                            {
                                "tag": "banner",
                                "tnConfigVO": {"businessCode": "HourlyGo_CMS_Banner"},
                            },
                            {
                                "tag": "store1",
                                "tnConfigVO": {"businessCode": "store"},
                            },
                            {
                                "tag": "super",
                                "tnConfigVO": {"businessCode": "HourlyGo_Retail_Hot_Products"},
                            },
                            {
                                "tag": "store2",
                                "tnConfigVO": {"businessCode": "store"},
                            },
                        ],
                    }
                ],
            }
        }
        wm_home = {
            "floors": [
                {"tag": "rec", "mId": "recommendfloor"},
                {"tag": "icon", "refId": "newIconfloorTN"},
                {
                    "tag": "wallet",
                    "mId": "newWalletIdFloor",
                    "data": {
                        "tnData": {
                            "newsInfo": 1,
                            "cardList": 1,
                            "cardListStatic": 1,
                            "walletList": [{"x": 1}],
                            "keep": 1,
                        }
                    },
                },
                {
                    "tag": "normal",
                    "data": {
                        "tnData": {
                            "newsInfo": 1,
                            "cardList": 1,
                            "cardListStatic": 1,
                            "walletList": [{"x": 1}],
                            "keep": 1,
                        }
                    },
                },
            ]
        }
        home_url = "https://api.m.jd.com/client.action?functionId=hours_home"
        feeds_url = "https://api.m.jd.com/client.action?functionId=hours_feeds_123"
        wm_url = "https://api.m.jd.com/client.action?functionId=wmHome"
        scenarios = [
            _jd_response(home_url, hours_home),
            _jd_response(home_url, hours_home),
            _jd_response(feeds_url, hours_feeds),
            _jd_response(feeds_url, hours_feeds),
            _jd_response(feeds_url, hours_feeds),
            _jd_response(wm_url, wm_home),
            _jd_response(wm_url, wm_home, argument={"keep_wallet": 1}),
        ]
        # 秒送两个开关只在设置页里，不进插件 [Argument]；通过本地设置存储生效。
        scenarios[1]["store"] = {"JDPure_settings": '{"ms_keep_ziti":1}'}
        scenarios[3]["store"] = {
            "JDPure_settings": '{"ms_keep_ziti":1,"ms_keep_butie":1}'
        }
        scenarios[4]["request"]["headers"] = {"User-Agent": "JDWaimai/1.0"}
        results = run_script("JDPure.js", scenarios)

        home = _json_body(_done(results[0]))["result"]
        self.assertEqual([floor["tag"] for floor in home["data"]], ["keep"])
        self.assertEqual(home["config"]["searchFloor"]["data"], [{"keep": 1}])
        self.assertEqual(
            home["config"]["topTabFloor"]["data"],
            [{"tabName": "首页", "selectFlag": 1}, {"tabName": "购物"}],
        )
        home_keep = _json_body(_done(results[1]))["result"]
        self.assertEqual(
            [floor["tag"] for floor in home_keep["data"]],
            ["top", "ops", "keep"],
        )

        feeds = _json_body(_done(results[2]))["result"]
        self.assertEqual(
            [floor["tag"] for floor in feeds["homeChannelFloorVOS"]],
            ["normal"],
        )
        self.assertEqual(
            [item["tag"] for item in feeds["feedsDataList"][0]["feedsDataVOList"]],
            ["store1", "store2"],
        )
        self.assertEqual(feeds["feedsDataList"][0]["feedsTabDataSize"], "2")
        feeds_keep = _json_body(_done(results[3]))["result"]
        self.assertEqual(
            [floor["tag"] for floor in feeds_keep["homeChannelFloorVOS"]],
            ["ziti", "butie", "ops", "normal"],
        )
        feeds_waimai = _json_body(_done(results[4]))["result"]
        self.assertEqual(
            [floor["tag"] for floor in feeds_waimai["homeChannelFloorVOS"]],
            ["ziti", "butie", "ops", "normal"],
        )
        self.assertEqual(
            [item["tag"] for item in feeds_waimai["feedsDataList"][0]["feedsDataVOList"]],
            ["store1", "store2"],
        )

        wm = _json_body(_done(results[5]))
        self.assertEqual([floor["tag"] for floor in wm["floors"]], ["normal"])
        self.assertEqual(wm["floors"][0]["data"]["tnData"], {"keep": 1})
        wm_keep = _json_body(_done(results[6]))
        self.assertEqual([floor["tag"] for floor in wm_keep["floors"]], ["wallet", "normal"])
        for floor in wm_keep["floors"]:
            self.assertEqual(
                floor["data"]["tnData"],
                {"walletList": [{"x": 1}], "keep": 1},
            )

    def test_basic_config_and_ware_business_patch(self):
        data = {
            "JDHttpToolKit": {
                "httpdns": {"httpdns": "1", "dnsvip": "x"},
                "dnsvipV6": {"dnsvip_v6": "x"},
                "keep": 1,
            },
            "JDFoundationConfig": {
                "NetworkConfig": {"encryptTransmission": "1", "encryptFailedThreshold": 5},
                "PhcEngineConfig": {"phcEngineConfig": "1"},
            },
            "JDReact": {"JDReactDNS": {"switch": "1"}, "keep": True},
            "JDCart": {"requestEncryption": {"isRequestBodyEncrypt": "1"}},
            "JDSearch": {
                "couponEncryptBodySwitcher": {"shouldOpenEncrypt": "1"},
                "searchRequest": {"isEncryptBody": "1"},
            },
            "JDMyJd": {"recommendPreloadSwitchV15110": {"value": "1"}},
            "JDPersonalTN": {
                "TNOtherFloorPerfOptKeys": {"threeInOneFloorCacheOpt": "1", "other": "1"}
            },
            "JDMessage": {
                "socketmonitor": {"isSocketEstablishedAhead": 1, "isSocketReport": 1},
                "pushguide": {
                    "popUpTimes": "1",
                    "requestTimes": "1",
                    "pushDialogStyle4": "1",
                },
            },
            "JDXView": {
                "TejiaTabTip": {"config": {"disable": False}},
                "xviewLaunchReqOptA2": {"close": 0},
            },
            "JDCronet": {"enc_switch": 1, "enc_businessTask": ["a"], "keep": 1},
            "JDUniformRecommend": {"cacheCardCount": {"value": {"101": "5", "102": "5"}}},
        }
        payload = {
            "code": "0",
            "msg": "ok",
            "data": data,
            "traceId": "trace",
            "configs": {"keep": 1},
            "metadata": {"JDReact": {"experiment": "keep"}},
        }
        compact = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        spaced = json.dumps(payload, ensure_ascii=False, indent=2)
        string_tn = json.dumps(
            {
                "code": "0",
                "data": {
                    "JDPersonalTN": {
                        "TNOtherFloorPerfOptKeys": '{"threeInOneFloorCacheOpt":"1","keep":"1"}'
                    }
                },
            },
            separators=(",", ":"),
        )
        scenarios = [
            _jd_response(
                "https://api.m.jd.com/client.action?functionId=basicConfig", compact
            ),
            _jd_response(
                "https://api.m.jd.com/client.action?functionId=basicConfig", spaced
            ),
            _jd_response(
                "https://api.m.jd.com/client.action?functionId=basicConfig", string_tn
            ),
            _jd_response(
                "https://api.m.jd.com/client.action?functionId=wareBusiness",
                '{"code":"0","data":{"tnOverlayDataMap":{"keep":1,"BottomTipBar":{"text":"}\\"end","nested":{"x":1}},"tail":"ok"},"other":"same"}}',
            ),
            _jd_response(
                "https://api.m.jd.com/client.action?functionId=wareBusiness",
                '{"code":"0","data":{"tnOverlayDataMap":{"keep":1}}}',
            ),
        ]
        results = run_script("JDPure.js", scenarios)

        for result in results[:2]:
            out = _json_body(_done(result))
            patched = out["data"]
            self.assertEqual(patched["JDHttpToolKit"]["httpdns"], {"httpdns": "0", "dnsvip": ""})
            self.assertEqual(patched["JDHttpToolKit"]["dnsvipV6"]["dnsvip_v6"], "")
            self.assertEqual(
                patched["JDFoundationConfig"]["NetworkConfig"],
                {"encryptTransmission": "0", "encryptFailedThreshold": 1},
            )
            self.assertEqual(patched["JDFoundationConfig"]["PhcEngineConfig"]["phcEngineConfig"], "0")
            self.assertEqual(patched["JDReact"]["JDReactDNS"]["switch"], "0")
            self.assertEqual(patched["JDReact"]["keep"], True)
            self.assertEqual(patched["JDCart"]["requestEncryption"]["isRequestBodyEncrypt"], "0")
            self.assertEqual(patched["JDSearch"]["couponEncryptBodySwitcher"]["shouldOpenEncrypt"], "0")
            self.assertEqual(patched["JDSearch"]["searchRequest"]["isEncryptBody"], "0")
            self.assertEqual(patched["JDMyJd"]["recommendPreloadSwitchV15110"]["value"], "0")
            self.assertEqual(
                patched["JDPersonalTN"]["TNOtherFloorPerfOptKeys"],
                {"threeInOneFloorCacheOpt": "0", "other": "1"},
            )
            self.assertEqual(
                patched["JDMessage"]["socketmonitor"],
                {"isSocketEstablishedAhead": 0, "isSocketReport": 0},
            )
            self.assertEqual(
                patched["JDMessage"]["pushguide"],
                {"popUpTimes": "0", "requestTimes": "0", "pushDialogStyle4": "0"},
            )
            self.assertEqual(patched["JDXView"]["TejiaTabTip"]["config"]["disable"], True)
            self.assertEqual(patched["JDXView"]["xviewLaunchReqOptA2"]["close"], 1)
            self.assertEqual(patched["JDCronet"], {"keep": 1})
            self.assertEqual(
                patched["JDUniformRecommend"]["cacheCardCount"]["value"],
                {"101": "0", "102": "5"},
            )
            self.assertEqual(out["metadata"], {"JDReact": {"experiment": "keep"}})
            self.assertEqual(out["configs"], {"keep": 1})

        string_out = _json_body(_done(results[2]))["data"]["JDPersonalTN"]["TNOtherFloorPerfOptKeys"]
        self.assertEqual(json.loads(string_out), {"threeInOneFloorCacheOpt": "0", "keep": "1"})

        ware = _json_body(_done(results[3]))
        self.assertEqual(
            ware,
            {
                "code": "0",
                "data": {
                    "tnOverlayDataMap": {"keep": 1, "tail": "ok"},
                    "other": "same",
                },
            },
        )
        self.assertEqual(_done(results[4]), {})

    def test_h5_pages_and_messages_cleanup(self):
        activity = {
            "activityData": {
                "floorList": [
                    {"moduleId": 100, "providerData": {"tabList": []}},
                    {"moduleId": 123},
                    {"moduleId": 456, "template": "floatLayer"},
                ],
                "orderedFloorList": [
                    {"moduleId": 123},
                    {"moduleId": 456, "template": "floatLayer"},
                    {"moduleId": 999},
                ],
                "paginationFlrs": "[[456,789]]",
                "floatLayerList": [{"x": 1}],
                "haveFloatLayer": True,
                "keep": "ok",
            }
        }
        new_body = (
            "<html><head></head><body><script>window.__react_data__ = "
            + json.dumps(activity, separators=(",", ":"))
            + ";\n</script></body></html>"
        )
        new_url = "https://pro.m.jd.com/mall/active/3ejBfFZtaQMQ4RYpBxHekmm9vyrs/index.html"
        shop_url = "https://pro.m.jd.com/mall/active/3qiRpDyYgnnYFbuzuTatBgbKdtFr/index.html"
        message_body = {
            "index": 0,
            "topTabList": [
                {
                    "tabName": "Promotion",
                    "bubblesCount": 3,
                    "oldBubblesCount": 2,
                    "redPoint": True,
                    "oldRedPoint": True,
                    "msgTitle": "促销",
                },
                {"tabName": "Normal", "redPoint": True},
            ],
            "msgEntityList": [{"id": 1}],
            "msgAccountList": [{"id": 2}],
            "activityCard": {"x": 1},
            "harmonyShowTabFeeds": True,
        }
        scenarios = [
            _jd_response(new_url, new_body),
            _jd_response(shop_url, "<html><head></head><body></body></html>"),
            _jd_response(
                "https://api.m.jd.com/client.action?functionId=queryMessagesV1326",
                message_body,
            ),
        ]
        results = run_script("JDPure.js", scenarios)

        new_html = _done(results[0])["body"]
        self.assertIn('<style id="jdpure-h5">', new_html)
        for selector in (".module_123", ".module_456", ".module_789"):
            self.assertIn(selector, new_html)
        self.assertNotIn(".module_100", new_html)
        match = re.search(r"window\.__react_data__ = (\{.*\});\n", new_html)
        self.assertIsNotNone(match)
        patched = json.loads(match.group(1))["activityData"]
        self.assertEqual([floor["moduleId"] for floor in patched["floorList"]], [100, 123])
        self.assertEqual([floor["moduleId"] for floor in patched["orderedFloorList"]], [123, 999])
        self.assertEqual(patched["floatLayerList"], [])
        self.assertFalse(patched["haveFloatLayer"])
        self.assertEqual(patched["keep"], "ok")

        shop_html = _done(results[1])["body"]
        self.assertIn(
            '<style id="jdpure-h5">.quickLinks{display:none!important}</style></head>',
            shop_html,
        )

        messages = _json_body(_done(results[2]))
        promo = messages["topTabList"][0]
        normal = messages["topTabList"][1]
        self.assertEqual(promo["bubblesCount"], 0)
        self.assertEqual(promo["oldBubblesCount"], 0)
        self.assertFalse(promo["redPoint"])
        self.assertFalse(promo["oldRedPoint"])
        self.assertEqual(promo["msgTitle"], "")
        self.assertEqual(messages["msgEntityList"], [])
        self.assertEqual(messages["msgAccountList"], [])
        self.assertIsNone(messages["cursor"])
        self.assertIsNone(messages["activityCard"])
        self.assertFalse(messages["harmonyShowTabFeeds"])
        self.assertEqual(normal, {"tabName": "Normal", "redPoint": True})

    def test_malformed_responses_and_unknown_targets_pass_through(self):
        scenarios = [
            {
                "request": {"url": "https://example.com/not-jd"},
            },
            _jd_response(
                "https://api.m.jd.com/client.action?functionId=personinfoBusiness",
                '{"floors":',
            ),
            _jd_response(
                "https://api.m.jd.com/client.action?functionId=start",
                '{"a":1}',
            ),
            _jd_response(
                "https://api.m.jd.com/client.action?functionId=start",
                "[1,2,3,4,5,6,7,8,9,0]",
            ),
            _jd_response(
                "https://api.m.jd.com/client.action?functionId=unknownThing",
                '{"a":"long enough body"}',
            ),
        ]
        scenarios[1]["argument"] = "not-json&&=x"
        results = run_script("JDPure.js", scenarios)
        for result in results:
            self.assertEqual(_done(result), {})


class DragonReadScriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("node"):
            raise unittest.SkipTest("node is not installed")

    @staticmethod
    def _response(url: str, body: object, argument: object = None, **extra) -> dict:
        scenario = {
            "request": {"url": url},
            "response": {"body": body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)},
        }
        if argument is not None:
            scenario["argument"] = argument
        scenario.update(extra)
        return scenario

    def test_ad_sdk_requests_are_stubbed_locally(self):
        scenarios = [
            {
                "request": {"url": "https://api-access.pangolin-sdk-toutiao.com/api/ad/get_ads?x=1"},
            },
            {
                "request": {"url": "https://gromore.pangolin-sdk-toutiao1.com/api/ad/settings"},
            },
            {
                "request": {"url": "https://api-access.pangolin-sdk-toutiao.com/api/ad/stats"},
                "qx": True,
            },
            {
                "request": {"url": "https://ads0-normal.zijieapi.com/api/ad/get_ads"},
            },
            {
                "request": {"url": "https://ads3-normal.zijieapi.com/api/ad/settings"},
            },
            {
                "request": {"url": "https://ads4-normal-hl.zijieapi.com:8443/api/ad?x=1"},
            },
            {
                "request": {"url": "https://ads1-normal.zijieapi.com/api/other"},
            },
            {
                "request": {"url": "https://ads2-normal.example.com/api/ad/get_ads"},
            },
            {
                "request": {"url": "https://api-access.pangolin-sdk-toutiao.com/api/ad/get_ads"},
                "argument": {"empty_ad_sdk": 0},
            },
            {
                "request": {"url": "https://api-access.pangolin-sdk-toutiao.com/api/other"},
            },
            {
                "request": {"url": "https://example.com/api/ad/get_ads"},
            },
            {
                "request": {"url": "https://api-access.pangolin-sdk-toutiao.com/api/ad/get_ads"},
                "argument": "empty_ad_sdk=false",
            },
            {
                "request": {"url": "https://api-access.pangolin-sdk-toutiao.com/api/ad/get_ads"},
                "argument": {"empty_ad_sdk": "{{{empty_ad_sdk}}}"},
            },
            {
                "request": {"url": "https://api-access.pangolin-sdk-toutiao.com/api/ad/get_ads"},
                "argument": {"debug": 1},
            },
            {
                "request": {"url": "https://api-access.pangolin-sdk-toutiao1.com/api/ad?x=1"},
            },
            {
                "request": {"url": "https://api-access.pangolin-sdk-toutiao.com/api/ad2"},
            },
            {
                "request": {"url": "https://api-access.pangolin-sdk-toutiao.com:443/api/ad/get_ads"},
            },
        ]
        results = run_script("DragonReadPure.js", scenarios)

        stub = {
            "response": {
                "status": 200,
                "headers": {
                    "Content-Type": "application/octet-stream",
                    "Content-Length": "0",
                    "Cache-Control": "no-store",
                },
                "body": "",
            }
        }
        for index in (0, 1, 3, 4, 5, 12, 13, 14, 16):
            self.assertEqual(_done(results[index]), stub, index)
        qx = _done(results[2])
        self.assertEqual(qx["status"], "HTTP/1.1 200 OK")
        self.assertEqual(qx["body"], "")
        self.assertEqual(qx["headers"]["Content-Length"], "0")
        for index in (6, 7, 8, 9, 10, 11, 15):
            self.assertEqual(_done(results[index]), {}, index)
        self.assertRegex(
            results[13]["logs"][0],
            r"^\[DragonReadPure v\d+\] 广告请求本地秒空：",
        )

    def test_ad_sdk_responses_are_cleared_unless_disabled_or_empty(self):
        url = "https://api-access.pangolin-sdk-toutiao.com/api/ad/get_ads"
        scenarios = [
            self._response(url, "<ad/>"),
            self._response(url, "<ad/>", argument={"empty_ad_sdk": 0}),
            self._response(url, "", argument={"empty_ad_sdk": 1}),
            self._response(url, "<ad/>", argument={"debug": 1}),
            {
                "request": {"url": url},
                "response": {"status": 500, "body": "<ad/>"},
            },
            self._response("https://api-access.pangolin-sdk-toutiao.com/api/ad2", "<ad/>"),
            self._response("https://ads3-normal.zijieapi.com/api/ad/get_ads", "<ad/>"),
            self._response("https://ads4-normal-hl.zijieapi.com:8443/api/ad?x=1", "<ad/>"),
            self._response("https://ads3-normal.example.com/api/ad/get_ads", "<ad/>"),
            self._response("https://ads1-normal.zijieapi.com/api/other", "<ad/>"),
        ]
        results = run_script("DragonReadPure.js", scenarios)
        for index in (0, 3, 6, 7):
            self.assertEqual(_done(results[index]), {"body": ""}, index)
        for index in (1, 2, 4, 5, 8, 9):
            self.assertEqual(_done(results[index]), {}, index)
        self.assertRegex(
            results[3]["logs"][0],
            r"^\[DragonReadPure v\d+\] 广告响应清空：",
        )

    def test_ad_domain_requests_and_responses_are_stubbed(self):
        stub = {
            "response": {
                "status": 200,
                "headers": {
                    "Content-Type": "application/octet-stream",
                    "Content-Length": "0",
                    "Cache-Control": "no-store",
                },
                "body": "",
            }
        }
        request_scenarios = [
            {"request": {"url": "https://pglstatp-toutiao.com/"}},
            {"request": {"url": "https://api-access.pglstatp-toutiao.com/api/ad/get_ads"}},
            {"request": {"url": "https://pglstatp-sdk-toutiao-b.com:8443/collect?x=1"}},
            {"request": {"url": "https://sub.pglstatp-sdk-toutiao.com/anything"}},
            {"request": {"url": "https://ad-sign.byteimg.com/sign?x=1"}},
            {
                "request": {"url": "https://ad-sign.byteimg.com/sign"},
                "argument": {"empty_ad_sdk": 0},
            },
            {
                "request": {"url": "https://pglstatp-toutiao.com/x"},
                "argument": "empty_ad_sdk=false",
            },
            {"request": {"url": "https://pglstatp-toutiao.example.com/x"}},
            {"request": {"url": "https://ad-sign.byteimg.com.example.com/sign"}},
            {"request": {"url": "https://pglstatp-toutiao.com.evil.test/x"}},
            {
                "request": {"url": "https://ad-sign.byteimg.com/sign"},
                "argument": {"debug": 1},
            },
        ]
        results = run_script("DragonReadPure.js", request_scenarios)
        for index in range(5):
            self.assertEqual(_done(results[index]), stub, index)
        for index in range(5, 10):
            self.assertEqual(_done(results[index]), {}, index)
        self.assertEqual(_done(results[10]), stub)
        self.assertRegex(
            results[10]["logs"][0],
            r"^\[DragonReadPure v\d+\] 广告请求本地秒空：",
        )

        response_scenarios = [
            self._response("https://api-access.pglstatp-toutiao.com/api/ad/get_ads", "<ad/>"),
            self._response("https://ad-sign.byteimg.com/sign", "<sig/>"),
            self._response(
                "https://pglstatp-sdk-toutiao-b.com/collect",
                "<ad/>",
                argument={"empty_ad_sdk": 0},
            ),
            self._response(
                "https://ad-sign.byteimg.com/sign",
                "",
                argument={"empty_ad_sdk": 1},
            ),
            self._response(
                "https://pglstatp-toutiao.com/collect",
                "<ad/>",
                argument={"debug": 1},
            ),
            {
                "request": {"url": "https://pglstatp-toutiao.com/collect"},
                "response": {"status": 500, "body": "<ad/>"},
            },
            self._response("https://pglstatp-toutiao.example.com/collect", "<ad/>"),
            self._response("https://ad-sign.byteimg.com.example.com/sign", "<sig/>"),
        ]
        results = run_script("DragonReadPure.js", response_scenarios)
        for index in (0, 1, 4):
            self.assertEqual(_done(results[index]), {"body": ""}, index)
        for index in (2, 3, 5, 6, 7):
            self.assertEqual(_done(results[index]), {}, index)
        self.assertRegex(
            results[4]["logs"][0],
            r"^\[DragonReadPure v\d+\] 广告响应清空：",
        )

    def _assert_empty_list_response(self, result):
        done = _done(result)
        response = done.get("response") or {}
        self.assertEqual(response.get("status"), 200)
        self.assertEqual(response.get("headers", {}).get("Content-Type"), "application/json; charset=utf-8")
        payload = json.loads(response.get("body") or "")
        self.assertEqual(payload["code"], 0)
        self.assertEqual(payload["status_code"], 0)
        self.assertEqual(payload["data"]["ad_data"], [])
        self.assertEqual(payload["data"]["ad_items"], [])
        self.assertEqual(payload["data"]["banner_list"], [])
        self.assertEqual(payload["data"]["recommend_list"], [])
        self.assertEqual(payload["ads"], [])
        self.assertEqual(payload["data_list"], [])
        self.assertEqual(payload["message"], "success")
        return payload

    def test_reading_feed_ad_requests_and_responses_return_empty_list(self):
        request_scenarios = [
            {"request": {"url": "https://ad.zijieapi.com/api/ad/v1/banner/"}},
            {"request": {"url": "https://ad.zijieapi.com/api/ad/v1/recall_ads/banner/?x=1"}},
            {"request": {"url": "https://ad.zijieapi.com/api/ad/splash/"}},
            {"request": {"url": "https://ad.zijieapi.com/api/ad/v2/ack/splash"}},
            {"request": {"url": "https://ad.zijieapi.com/api/ad/union/sdk/get_ads"}},
            {"request": {"url": "https://ib.snssdk.com/api/ad/preload"}},
            {
                "request": {"url": "https://ad.zijieapi.com/api/ad/v1/banner/"},
                "argument": {"debug": 1},
            },
            {
                "request": {"url": "https://ad.zijieapi.com/api/ad/v1/banner/"},
                "argument": {"empty_ad_sdk": 0},
            },
            {"request": {"url": "https://ad.zijieapi.com/api/ad/v1/inspire"}},
            {"request": {"url": "https://ad.zijieapi.com/api/ad/v1/inspire_preload"}},
            {"request": {"url": "https://ad.zijieapi.com/api/ad/v1/inspire_send"}},
            {"request": {"url": "https://ad.zijieapi.com/api/incentive/reward"}},
            {"request": {"url": "https://ad.zijieapi.com/api/ad/v1/other"}},
            {"request": {"url": "https://ib.snssdk.com/api/other"}},
            {"request": {"url": "https://ad.zijieapi.com/api/ad"}},
            {"request": {"url": "https://ad.zijieapi.com/api/ad?x=1"}},
            {"request": {"url": "https://ib.snssdk.com/api/ad?x=1"}},
            {"request": {"url": "https://ad.zijieapi.com/api/adfoo"}},
        ]
        results = run_script("DragonReadPure.js", request_scenarios)
        for index in list(range(7)) + [12, 14, 15, 16]:
            self._assert_empty_list_response(results[index])
        self._assert_empty_list_response(results[6])
        self.assertRegex(
            results[6]["logs"][0],
            r"^\[DragonReadPure v\d+\] 阅读流广告请求本地秒空：",
        )
        for index in (7, 8, 9, 10, 11, 13, 17):
            self.assertEqual(_done(results[index]), {}, index)

        response_scenarios = [
            self._response("https://ad.zijieapi.com/api/ad/v1/banner/", {"code": 0, "data": {"ad_data": [{"id": 1}]}}),
            self._response("https://ib.snssdk.com/api/ad/preload", {"code": 0, "data": {"ad_items": [{"id": 2}]}}),
            self._response(
                "https://ad.zijieapi.com/api/ad/v1/banner/",
                {"code": 0, "data": {"ad_data": [{"id": 1}]}},
                argument={"debug": 1},
            ),
            self._response(
                "https://ad.zijieapi.com/api/ad/v1/banner/",
                {"code": 0, "data": {"ad_data": [{"id": 1}]}},
                argument={"empty_ad_sdk": 0},
            ),
            self._response("https://ad.zijieapi.com/api/ad/v1/banner/", ""),
            {
                "request": {"url": "https://ad.zijieapi.com/api/ad/v1/banner/"},
                "response": {"status": 500, "body": '{"code":0}'},
            },
            self._response("https://ad.zijieapi.com/api/ad/v1/inspire", {"code": 0, "data": {"ad_data": [{"id": 3}]}}),
            self._response("https://ad.zijieapi.com/api/ad?x=1", {"code": 0, "data": {"ad_data": [{"id": 4}]}}),
            self._response("https://ib.snssdk.com/api/ad/v1/banner?x=1", {"code": 0, "data": {"banner_list": [{"id": 5}]}}),
        ]
        results = run_script("DragonReadPure.js", response_scenarios)
        for index in (0, 1, 2, 7, 8):
            done = _done(results[index])
            self.assertIn("body", done, index)
            payload = json.loads(done["body"])
            self.assertEqual(payload["code"], 0)
            self.assertEqual(payload["data"]["ad_data"], [])
            self.assertEqual(payload["data"]["banner_list"], [])
            self.assertEqual(payload["ads"], [])
        self.assertRegex(
            results[2]["logs"][0],
            r"^\[DragonReadPure v\d+\] 阅读流广告响应清空：",
        )
        for index in (3, 4, 5, 6):
            self.assertEqual(_done(results[index]), {}, index)

    def test_reading_promo_endpoints_return_empty_list(self):
        request_scenarios = [
            {"request": {"url": "https://reading.snssdk.com/reading/commerceapi/ad/"}},
            {"request": {"url": "https://reading.snssdk.com/reading/commerceapi/ad/mix_game?x=1"}},
            {"request": {"url": "https://reading.snssdk.com/reading/commerceapi/chapter_end/resource"}},
            {"request": {"url": "https://reading.snssdk.com/reading/reader/banner/mget?x=1"}},
            {"request": {"url": "https://reading.snssdk.com/reading/reader/recommend/item/v1"}},
            {"request": {"url": "https://reading.snssdk.com/reading/reader/book/lastpage/recommend"}},
            {
                "request": {"url": "https://reading.snssdk.com/reading/reader/banner/mget"},
                "argument": {"debug": 1},
            },
            {
                "request": {"url": "https://reading.snssdk.com/reading/reader/banner/mget"},
                "argument": {"empty_ad_sdk": 0},
            },
            {"request": {"url": "https://reading.snssdk.com/reading/bookapi/book_chapter/v1/"}},
            {"request": {"url": "https://reading.snssdk.com/reading/reader/bonus/coin"}},
            {"request": {"url": "https://reading.snssdk.com/reading/commerceapi/game_center/list"}},
            {"request": {"url": "https://api5-normal-lf.fqnovel.com/reading/reader/bottom/banner?x=1"}},
            {"request": {"url": "https://api5-normal-lf.fqnovel.com/reading/commerceapi/footer/ad/mix_game"}},
            {"request": {"url": "https://reading.snssdk.com/reading/reader/book/last_page/recommend"}},
            {"request": {"url": "https://reading.snssdk.com/reading/commerceapi/chapter_end/recommend"}},
            {"request": {"url": "https://api5-normal-lf.fqnovel.com/reading/reader/bottom/paragraph"}},
            {"request": {"url": "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"}},
            {"request": {"url": "https://reading.snssdk.com/reading/commerceapi/chapter_end/banner"}},
            {"request": {"url": "https://reading.snssdk.com/reading/reader/chapter_end/recommend"}},
            {"request": {"url": "https://api5-normal-lf.fqnovel.com/reading/reader/chapterEnd/card"}},
            {"request": {"url": "https://api5-normal-lf.fqnovel.com/reading/reader/chapter_end/paragraph"}},
            {"request": {"url": "https://api5-normal-lf.fqnovel.com/reading/reader/bottom_banner?x=1"}},
            {"request": {"url": "https://reading.snssdk.com/reading/reader/page_bottom/banner?x=1"}},
            {"request": {"url": "https://api5-normal-lf.fqnovel.com/reading/commerceapi/footer_ad?x=1"}},
        ]
        results = run_script("DragonReadPure.js", request_scenarios)
        for index in range(6):
            self._assert_empty_list_response(results[index])
        self._assert_empty_list_response(results[6])
        self.assertRegex(
            results[6]["logs"][0],
            r"^\[DragonReadPure v\d+\] 阅读页推广请求本地秒空：",
        )
        for index in range(7, 11):
            self.assertEqual(_done(results[index]), {}, index)
        for index in range(11, 15):
            self._assert_empty_list_response(results[index])
        for index in (15, 16, 20):
            self.assertEqual(_done(results[index]), {}, index)
        for index in (17, 18, 19):
            self._assert_empty_list_response(results[index])
        for index in range(21, 24):
            self._assert_empty_list_response(results[index])

        body = {
            "code": 0,
            "data": {
                "banner_list": [{"ad_id": "1", "title": "底部 banner"}],
                "bottom_banner": {"ad_id": "2", "title": "底部广告"},
                "recommend_list": [{"book_id": "9", "book_name": "推荐书"}],
            },
        }
        response_scenarios = [
            self._response("https://reading.snssdk.com/reading/reader/banner/mget?x=1", body),
            self._response(
                "https://reading.snssdk.com/reading/reader/banner/mget?x=1",
                body,
                argument={"debug": 1},
            ),
            self._response(
                "https://reading.snssdk.com/reading/reader/banner/mget?x=1",
                body,
                argument={"empty_ad_sdk": 0},
            ),
            {
                "request": {"url": "https://reading.snssdk.com/reading/reader/banner/mget"},
                "response": {"status": 500, "body": json.dumps(body)},
            },
            self._response("https://reading.snssdk.com/reading/reader/banner/mget?x=1", ""),
            self._response("https://api5-normal-lf.fqnovel.com/reading/reader/bottom/banner?x=1", body),
            self._response("https://api5-normal-lf.fqnovel.com/reading/commerceapi/footer/ad/mix_game", body),
            self._response("https://reading.snssdk.com/reading/reader/chapter_end/recommend", body),
            self._response("https://api5-normal-lf.fqnovel.com/reading/commerceapi/chapterEnd/banner", body),
            self._response("https://api5-normal-lf.fqnovel.com/reading/reader/bottom_banner?x=1", body),
            self._response("https://reading.snssdk.com/reading/reader/page_bottom/banner?x=1", body),
            self._response("https://api5-normal-lf.fqnovel.com/reading/commerceapi/footer_ad?x=1", body),
        ]
        results = run_script("DragonReadPure.js", response_scenarios)
        for index in (0, 1, 5, 6, 7, 8, 9, 10, 11):
            payload = json.loads(_done(results[index])["body"])
            self.assertEqual(payload["code"], 0)
            self.assertEqual(payload["data"]["banner_list"], [])
            self.assertEqual(payload["data"]["recommend_list"], [])
            self.assertNotIn("bottom_banner", payload["data"])
        self.assertRegex(
            results[1]["logs"][0],
            r"^\[DragonReadPure v\d+\] 阅读页推广响应清空：",
        )
        disabled = _done(results[2])
        self.assertIn("body", disabled)
        self.assertIn("bottom_banner", json.loads(disabled["body"])["data"])
        for index in (3, 4):
            self.assertEqual(_done(results[index]), {}, index)

    def test_auth_hosts_paths_and_queries_skip_ad_and_promo_handlers(self):
        request_urls = [
            "https://ad.zijieapi.com/api/ad/v1/banner?login=1",
            "https://ib.snssdk.com/api/ad/preload?need_login=1",
            "https://ad.zijieapi.com/api/ad/v1/login",
            "https://reading.snssdk.com/reading/reader/banner/mget?isNeedLogin=1",
            "https://api5-normal-lf.fqnovel.com/reading/reader/bottom/banner?foo=1&authToken=x",
            "https://reading.snssdk.com/reading/reader/recommend?login_url=https%3A%2F%2Fexample.com%2Flogin",
        ]
        request_results = run_script(
            "DragonReadPure.js",
            [{"request": {"url": url}} for url in request_urls],
        )
        for index, url in enumerate(request_urls):
            self.assertEqual(_done(request_results[index]), {}, url)

        body = {"code": 0, "data": {"banner_list": [{"ad_id": "1"}]}}
        response_results = run_script(
            "DragonReadPure.js",
            [self._response(url, body) for url in request_urls],
        )
        for index, url in enumerate(request_urls):
            self.assertEqual(_done(response_results[index]), {}, url)

    def test_reading_feed_and_promo_ports_exclusions_and_independent_switch(self):
        request_scenarios = [
            {"request": {"url": "https://ib.snssdk.com/api/ad/inspire"}},
            {"request": {"url": "https://ib.snssdk.com/api/ad/v1/inspire_preload"}},
            {"request": {"url": "https://ib.snssdk.com/api/ad/incentive/reward"}},
            {"request": {"url": "https://ad.zijieapi.com:8443/api/ad/v1/banner/"}},
            {"request": {"url": "https://ib.snssdk.com:8443/api/ad/preload"}},
            {"request": {"url": "https://reading.snssdk.com:8443/reading/reader/banner/mget?x=1"}},
        ]
        results = run_script("DragonReadPure.js", request_scenarios)
        for index in (0, 1, 2):
            self.assertEqual(_done(results[index]), {}, index)
        for index in (3, 4, 5):
            self._assert_empty_list_response(results[index])

        body = {"code": 0, "data": {"banner_list": [{"ad_id": "1"}]}}
        response_scenarios = [
            self._response("https://ib.snssdk.com/api/ad/inspire", body),
            self._response("https://ib.snssdk.com/api/ad/v1/incentive/reward", body),
            self._response(
                "https://reading.snssdk.com/reading/reader/banner/mget?x=1",
                body,
                argument={"clean_api": 0},
            ),
            self._response(
                "https://reading.snssdk.com:8443/reading/reader/banner/mget?x=1",
                body,
                argument={"clean_api": 0},
            ),
            self._response(
                "https://reading.snssdk.com/reading/reader/banner/mget?x=1",
                body,
                argument={"clean_api": 0, "empty_ad_sdk": 0},
            ),
            self._response(
                "https://ib.snssdk.com:8443/api/ad/preload",
                body,
                argument={"clean_api": 0},
            ),
        ]
        results = run_script("DragonReadPure.js", response_scenarios)
        for index in (0, 1):
            self.assertEqual(_done(results[index]), {}, index)
        for index in (2, 3, 5):
            payload = json.loads(_done(results[index])["body"])
            self.assertEqual(payload["code"], 0)
            self.assertEqual(payload["data"]["banner_list"], [])
        self.assertEqual(_done(results[4]), {})

    def test_reading_feed_splash_without_trailing_slash_matches(self):
        body = {"code": 0, "data": {"ad_data": [{"id": 1}]}}
        results = run_script(
            "DragonReadPure.js",
            [
                {"request": {"url": "https://ad.zijieapi.com/api/ad/splash"}},
                {"request": {"url": "https://ad.zijieapi.com/api/ad/splash?x=1"}},
                self._response("https://ad.zijieapi.com/api/ad/splash?x=1", body),
            ],
        )
        for index in (0, 1):
            self._assert_empty_list_response(results[index])
        payload = json.loads(_done(results[2])["body"])
        self.assertEqual(payload["code"], 0)
        self.assertEqual(payload["data"]["ad_data"], [])
        self.assertEqual(payload["data"]["banner_list"], [])

    def test_reader_payload_removes_front_banner_text_link_and_disconnected_ads(self):
        body = {
            "data": {
                "chapter_id": "123",
                "chapter_title": "第一章",
                "chapter_content": "正文内容",
                "page_front_ad": {"ad_id": "f1", "title": "页首广告"},
                "page_middle_ad": {"ad_id": "m1", "title": "页间广告"},
                "page_end_ad": {"ad_id": "e1", "title": "页尾广告"},
                "reader_banner": {"ad_id": "b1", "title": "底部 banner"},
                "reader_text_link_ad": {"ad_id": "t1", "title": "文字链广告"},
                "reader_disconnected_ad": {"ad_id": "d1", "title": "断章广告"},
                "reader_ad_for_sati": {"ad_id": "s1", "title": "阅读器广告"},
                "video_reader_ad": {"ad_id": "v1", "title": "视频广告"},
                "page_front_ad_info": {"ad_id": "f2"},
                "reader_text_link_ad_list": [{"ad_id": "t2"}],
                "reader_disconnected_ad_config": {"ad_id": "d2"},
                "is_page_front_ad": True,
                "is_reader_text_link_ad": True,
                "page_front_ad_id": "f3",
                "reader_text_link_ad_url": "https://example.com/text-link",
                "reader_disconnected_ad_id": "d3",
                "keep": "保留字段",
            }
        }
        results = run_script("DragonReadPure.js", [self._response("https://api5-normal-sinfonlinea.fqnovel.com/reading/bookapi/book_chapter/v1/", body)])
        data = json.loads(_done(results[0])["body"])["data"]
        for key in (
            "page_front_ad", "page_middle_ad", "page_end_ad", "reader_banner",
            "reader_text_link_ad", "reader_disconnected_ad", "reader_ad_for_sati",
            "video_reader_ad", "page_front_ad_info", "reader_text_link_ad_list",
            "reader_disconnected_ad_config", "page_front_ad_id",
            "reader_text_link_ad_url", "reader_disconnected_ad_id",
        ):
            self.assertNotIn(key, data)
        self.assertIs(data["is_page_front_ad"], False)
        self.assertIs(data["is_reader_text_link_ad"], False)
        self.assertEqual(data["chapter_content"], "正文内容")
        self.assertEqual(data["keep"], "保留字段")

        login_body = {
            "data": {
                "chapter_id": "123",
                "chapter_content": "正文内容",
                "page_front_ad": {"ad_id": "f1", "title": "请先登录后继续阅读"},
            }
        }
        results = run_script("DragonReadPure.js", [self._response("https://api5-normal-sinfonlinea.fqnovel.com/reading/bookapi/book_chapter/v1/", login_body)])
        self.assertEqual(_done(results[0]), {})

    def test_clean_api_filters_ads_popups_and_drama(self):
        body = {
            "book_id": "book-1",
            "chapter_id": "ch-1",
            "content": "正文内容保持不变",
            "ads": [{"id": 1}],
            "ad_info": {"id": 2},
            "banner_ad": ["b"],
            "ad_list": [],
            "has_ad": True,
            "ad_enable": 1,
            "popup": {"id": 3},
            "show_popup": True,
            "dialog_list": ["d"],
            "splash_config": '{"x":1}',
            "popup_text": "保留",
            "short_play_list": [{"short_play_id": "sp-1", "title": "短剧卡片"}],
            "drama_info": {"drama_id": "d-1", "name": "短剧信息"},
            "drama_genre": "都市",
            "promotion": ["满减", "热销"],
            "promotions": {"discount": 0.8, "title": "满减活动"},
            "promotion_module": [{"id": "p-1", "title": "普通优惠"}],
            "promotion_card": {"book_id": "book-3", "drama_id": "d-5", "title": "书推卡片"},
            "promotion_obj": {"drama_id": "d-2", "title": "推广短剧"},
            "book_promo": {"book_id": "book-2", "drama_id": "d-3", "title": "书内提及短剧"},
            "whitespace_promo": {"drama_id": "   ", "title": "空白ID推广", "cover": "x"},
            "zero_book_promo": {"book_id": 0, "drama_id": "d-7", "title": "零ID图书"},
            "type_card": {"item_type": "short_play", "title": "类型标记短剧"},
            "items": [
                {"id": "normal-1", "title": "普通书", "chapter_id": "c"},
                {"is_ad": True, "title": "广告条目"},
                {"ad_info": {"x": 1}, "title": "带广告字段"},
                {"type": "ad_card", "title": "广告卡片"},
                {"drama_id": "d-4", "title": "短剧卡片2", "cover": "x"},
                {"book_id": "book-4", "drama_id": "d-6", "title": "书内短剧条目"},
                {"book_name": "普通书2", "cover": "x"},
                {"short_play_id": "   ", "title": "空白ID条目", "cover": "x"},
                {"drama_id": True, "name": "布尔ID条目"},
                {"book_id": 0, "drama_id": "d-8", "title": "零ID图书条目"},
                {"is_ad": "TRUE", "title": "大写广告条目"},
                {"isAd": " 1 ", "title": "空白数字广告条目"},
                {"is_ad": "false", "title": "非广告条目"},
            ],
        }
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get?x=1"
        scenarios = [
            self._response(url, body, argument={"clean_api": 1}),
            self._response(url, body, argument={"clean_api": 1, "debug": 1}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        out = _json_body(_done(results[0]))
        expected = {
            "book_id": "book-1",
            "chapter_id": "ch-1",
            "content": "正文内容保持不变",
            "ad_list": [],
            "has_ad": False,
            "ad_enable": 0,
            "popup_text": "保留",
            "show_popup": False,
            "drama_genre": "都市",
            "promotion": ["满减", "热销"],
            "promotions": {"discount": 0.8, "title": "满减活动"},
            "promotion_module": [{"id": "p-1", "title": "普通优惠"}],
            "promotion_card": {"book_id": "book-3", "drama_id": "d-5", "title": "书推卡片"},
            "book_promo": {"book_id": "book-2", "drama_id": "d-3", "title": "书内提及短剧"},
            "whitespace_promo": {"drama_id": "   ", "title": "空白ID推广", "cover": "x"},
            "zero_book_promo": {"book_id": 0, "drama_id": "d-7", "title": "零ID图书"},
            "items": [
                {"id": "normal-1", "title": "普通书", "chapter_id": "c"},
                {"book_id": "book-4", "drama_id": "d-6", "title": "书内短剧条目"},
                {"book_name": "普通书2", "cover": "x"},
                {"short_play_id": "   ", "title": "空白ID条目", "cover": "x"},
                {"drama_id": True, "name": "布尔ID条目"},
                {"book_id": 0, "drama_id": "d-8", "title": "零ID图书条目"},
                {"is_ad": "false", "title": "非广告条目"},
            ],
        }
        self.assertEqual(out, expected)
        self.assertTrue(
            any("清理广告 / 弹窗 / 短剧字段" in line for line in results[1]["logs"])
        )

    def test_ad_switch_is_cleaned_and_ad_type_is_not_a_cleanup_hint(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        scenarios = [
            self._response(
                url,
                {"ad_switch": {"enabled": True}, "ad_type": "native", "keep": 1},
                argument={"clean_api": 1, "debug": 1},
            ),
            self._response(
                url,
                {"ad_type": "native", "keep": 1},
                argument={"clean_api": 1, "debug": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)
        self.assertEqual(
            _json_body(_done(results[0])),
            {"ad_type": "native", "keep": 1},
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(results[1]["logs"], [])

    def test_clean_api_toggles_are_independent(self):
        url = "https://reading.snssdk.com/reading/bookapi/get"
        body = {
            "book_id": "b",
            "ad_info": {"x": 1},
            "has_ad": 1,
            "popup": {"x": 1},
            "show_popup": True,
            "short_play_list": [{"short_play_id": "s", "title": "t"}],
            "drama_info": {"drama_id": "d", "name": "n"},
        }
        scenarios = [
            self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0}),
            self._response(url, body, argument={"clean_api": 1, "popup_clean": 1, "drama_clean": 0}),
            self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 1}),
            self._response(
                url,
                body,
                argument='{"clean_api":"1","popup_clean":"0","drama_clean":"1"}',
            ),
            self._response(
                url,
                body,
                argument="clean_api=1&popup_clean=1&drama_clean=0",
            ),
            self._response(url, body),
            self._response(url, body, argument={"clean_api": 0}),
            self._response(url, body, argument={"clean_api": "{{{clean_api}}}"}),
            self._response(url, body, argument={"净化阅读接口（进阶）": "false"}),
            self._response(
                url,
                body,
                argument={
                    "净化阅读接口（进阶）": "TRUE",
                    "弹窗净化": "FALSE",
                    "短剧推荐净化": "FALSE",
                },
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        parsed = [_json_body(_done(result)) for result in results[:5]]
        for out, clean_popup, clean_drama in (
            (parsed[0], False, False),
            (parsed[1], True, False),
            (parsed[2], False, True),
            (parsed[3], False, True),
            (parsed[4], True, False),
        ):
            self.assertNotIn("ad_info", out)
            self.assertEqual(out["has_ad"], 0)
            if clean_popup:
                self.assertNotIn("popup", out)
                self.assertFalse(out["show_popup"])
            else:
                self.assertEqual(out["popup"], {"x": 1})
                self.assertTrue(out["show_popup"])
            if clean_drama:
                self.assertNotIn("short_play_list", out)
                self.assertNotIn("drama_info", out)
            else:
                self.assertIn("short_play_list", out)
                self.assertIn("drama_info", out)
        default_out = _json_body(_done(results[5]))
        self.assertNotIn("ad_info", default_out)
        self.assertNotIn("popup", default_out)
        self.assertNotIn("short_play_list", default_out)
        self.assertEqual(_done(results[6]), {})
        placeholder_out = _json_body(_done(results[7]))
        self.assertNotIn("ad_info", placeholder_out)
        self.assertEqual(_done(results[8]), {})
        tag_out = _json_body(_done(results[9]))
        self.assertNotIn("ad_info", tag_out)
        self.assertEqual(tag_out["popup"], {"x": 1})
        self.assertTrue(tag_out["show_popup"])
        self.assertIn("short_play_list", tag_out)
        self.assertIn("drama_info", tag_out)

    def test_qx_body_bytes_fallback(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        payload = json.dumps({"book_id": "b", "ad_info": {"x": 1}}).encode("utf-8")
        scenarios = [
            {
                "request": {"url": url},
                "qx": True,
                "noTextDecoder": True,
                "argument": {"clean_api": 1},
                "response": {
                    "status": "HTTP/1.1 200 OK",
                    "body": "",
                    "bodyBytes": list(payload),
                },
            },
            {
                "request": {"url": url},
                "qx": True,
                "noTextDecoder": True,
                "argument": {"clean_api": 1},
                "response": {
                    "status": "HTTP/1.1 200 OK",
                    "body": [],
                    "bodyBytes": list(payload),
                },
            },
        ]
        results = run_script("DragonReadPure.js", scenarios)
        for result in results:
            self.assertEqual(_json_body(_done(result)), {"book_id": "b"})

    def test_clean_api_logs_traversal_limit_in_debug(self):
        nested = {"ad_info": {"x": 1}}
        for _ in range(12):
            nested = {"wrap": nested}
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        result = run_script(
            "DragonReadPure.js",
            [self._response(url, nested, argument={"clean_api": 1, "debug": 1})],
        )[0]
        self.assertEqual(_done(result), {})
        self.assertTrue(
            any("清理遍历达到上限" in line for line in result["logs"]), result["logs"]
        )

    def test_reading_api_passthrough_and_safety_guardrails(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        scenarios = [
            self._response(url, '[{"ad_info":{"x":1}},{"x":1}]', argument={"clean_api": 1}),
            self._response(
                "https://example.com/reading/bookapi/get",
                '{"ad_info":{"x":1}}',
                argument={"clean_api": 1},
            ),
            self._response(
                "https://api5-normal-lf.fqnovel.com/other",
                '{"ad_info":{"x":1}}',
                argument={"clean_api": 1},
            ),
            self._response(url, '{"ad_info":{"x":1}', argument={"clean_api": 1}),
            self._response(url, '{"ad_info":1}', argument={"clean_api": 1}),
            self._response(url, '  {"ad_info":{"x":1}}', argument={"clean_api": 1}),
            self._response(
                url,
                '{"book_id":"b","content":"normal text long enough"}',
                argument={"clean_api": 1},
            ),
            self._response(url, "not json but ad_info here", argument={"clean_api": 1}),
        ]
        results = run_script("DragonReadPure.js", scenarios)
        self.assertEqual(_json_body(_done(results[0])), [{"x": 1}])
        for result in results[1:5] + results[6:]:
            self.assertEqual(_done(result), {})
        self.assertEqual(_json_body(_done(results[5])), {})

    def test_root_arrays_auth_hosts_query_params_and_array_login_items(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        auth_host_urls = [
            "https://passport.fqnovel.com/api/config",
            "https://login.fqnovel.com/api/config",
            "https://auth.fqnovel.com/api/config",
            "https://sso.fqnovel.com/api/config",
            "https://account.fqnovel.com/api/config",
            "https://security.fqnovel.com/api/config",
            "https://captcha.fqnovel.com/api/config",
            "https://verify.fqnovel.com/api/config",
        ]
        query_urls = [
            f"{url}?login_url=https://example.com/login",
            f"{url}?is_login=1",
            f"{url}?need_login=1",
            f"{url}?must_login=1",
            f"{url}?one_key_login=1",
            f"{url}?need_auth=1",
            f"{url}?auth_type=1",
            f"{url}?auth_url=https://example.com/auth",
            f"{url}?passport_info=1",
            f"{url}?verify_type=1",
        ]
        root_array = [
            {"book_id": "b", "title": "普通书"},
            {"is_ad": True, "title": "广告条目"},
            {"drama_id": "d-1", "title": "短剧卡片", "cover": "x"},
            {"book_id": "b2", "title": "普通书2", "author": "作者"},
        ]
        scenarios = [
            self._response(url, root_array, argument={"clean_api": 1}),
            self._response(
                url,
                [
                    {"is_ad": True, "login_url": "https://example.com/login", "title": "登录提示广告项"},
                    {"is_ad": True, "title": "普通广告项"},
                ],
                argument={"clean_api": 1},
            ),
            self._response(
                url + "?access_token=1",
                {"book_id": "b", "ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
        ]
        scenarios += [
            self._response(auth_host_url, {"ad_info": {"x": 1}}, argument={"clean_api": 1})
            for auth_host_url in auth_host_urls
        ]
        scenarios += [
            self._response(query_url, {"ad_info": {"x": 1}}, argument={"clean_api": 1})
            for query_url in query_urls
        ]
        results = run_script("DragonReadPure.js", scenarios)
        self.assertEqual(
            _json_body(_done(results[0])),
            [
                {"book_id": "b", "title": "普通书"},
                {"book_id": "b2", "title": "普通书2", "author": "作者"},
            ],
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            [{"is_ad": True, "login_url": "https://example.com/login", "title": "登录提示广告项"}],
        )
        self.assertEqual(_json_body(_done(results[2])), {"book_id": "b"})
        for result in results[3:]:
            self.assertEqual(_done(result), {})

    def test_response_url_precedence(self):
        scenario = {
            "request": {"url": "https://example.com/not-reading"},
            "response": {
                "url": "https://api5-normal-lf.fqnovel.com/reading/bookapi/get",
                "body": json.dumps({"book_id": "b", "ad_info": {"x": 1}}),
            },
            "argument": {"clean_api": 1},
        }
        result = run_script("DragonReadPure.js", [scenario])[0]
        out = _json_body(_done(result))
        self.assertEqual(out, {"book_id": "b"})

    def test_login_paths_non_2xx_and_login_popups_are_protected(self):
        login_popup = {"login_url": "https://example.com/login", "title": "登录后阅读"}
        auth_popup = {"actions": [{"text": "去登录", "auth": {"token": "t"}}]}
        scenarios = [
            self._response(
                "https://api5-normal-lf.fqnovel.com/reading/bookapi/login",
                {"ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
            self._response(
                "https://api5-normal-lf.fqnovel.com/api/passport/auth",
                {"ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
            self._response(
                "https://reading.snssdk.com/reader/sso/check",
                {"ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
            {
                "request": {"url": "https://reading.snssdk.com/reading/bookapi/get"},
                "response": {"status": 500, "body": json.dumps({"ad_info": {"x": 1}})},
                "argument": {"clean_api": 1},
            },
            self._response(
                "https://api5-normal-lf.fqnovel.com/api/reading/get",
                {"book_id": "b", "ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
            self._response(
                "https://api5-normal-lf.fqnovel.com/api/reading/get",
                {"popup": login_popup, "ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
            self._response(
                "https://reading.snssdk.com/reading/bookapi/get",
                {"book_id": "b", "popup": auth_popup, "ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)
        for result in results[:4]:
            self.assertEqual(_done(result), {})
        self.assertEqual(_json_body(_done(results[4])), {"book_id": "b"})
        self.assertEqual(_json_body(_done(results[5])), {"popup": login_popup})
        self.assertEqual(
            _json_body(_done(results[6])),
            {"book_id": "b", "popup": auth_popup},
        )

    def test_login_popup_switches_and_field_variants_are_protected(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        protected = {"login_url": "https://example.com/login", "title": "登录后阅读"}
        scenarios = [
            self._response(
                url,
                {
                    "book_id": "b",
                    "show_popup": True,
                    "popup_enable": True,
                    "popup": protected,
                    "ad_info": {"x": 1},
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "show_popup": True,
                    "popup": {"id": 1},
                    "ad_info": {"x": 1},
                },
                argument={"clean_api": 1},
            ),
        ]
        variants = [
            {"loginStatus": 0},
            {"loginInfo": {"login_url": "https://example.com/login"}},
            {"authUrl": "https://example.com/auth"},
            {"needAuth": True},
            {"action": {"url": "https://example.com/reader/login?next=1"}},
            {"title": "登录后继续阅读"},
            {"authentication": {"method": "sms"}},
            {"authorize": "https://example.com/authorize"},
            {"signout": True},
        ]
        for variant in variants:
            scenarios.append(
                self._response(
                    url,
                    {"book_id": "b", "popup": variant, "ad_info": {"x": 1}},
                    argument={"clean_api": 1},
                )
            )
        results = run_script("DragonReadPure.js", scenarios)
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "show_popup": True,
                "popup_enable": True,
                "popup": protected,
            },
        )
        self.assertEqual(_json_body(_done(results[1])), {"show_popup": False})
        for variant, result in zip(variants, results[2:]):
            with self.subTest(variant=variant):
                self.assertEqual(
                    _json_body(_done(result)),
                    {"book_id": "b", "popup": variant},
                )

    def test_login_window_and_login_config_popups_preserve_popup_switches(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        login_window = {"login_url": "https://example.com/login", "title": "登录窗口"}
        login_config = {"authentication": True, "show_popup": False}
        scenarios = [
            self._response(
                url,
                {
                    "book_id": "b",
                    "show_popup": True,
                    "login_window": login_window,
                    "ad_info": {"x": 1},
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "book_id": "b",
                    "show_popup": True,
                    "login_config": login_config,
                    "ad_info": {"x": 1},
                },
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)
        self.assertEqual(
            _json_body(_done(results[0])),
            {"book_id": "b", "show_popup": True, "login_window": login_window},
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {
                "book_id": "b",
                "show_popup": True,
                "login_config": {"authentication": True, "show_popup": False},
            },
        )

    def test_json_string_login_popup_and_nested_array_item_are_protected(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        popup_json = '{"loginUrl":"https://example.com/login","needLogin":true,"title":"登录"}'
        scenarios = [
            self._response(
                url,
                {
                    "book_id": "b",
                    "show_popup": True,
                    "popup": popup_json,
                    "ad_info": {"x": 1},
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                [
                    {"is_ad": True, "popup": popup_json, "title": "登录字符串广告项"},
                    {"is_ad": True, "title": "普通广告项"},
                ],
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)
        self.assertEqual(
            _json_body(_done(results[0])),
            {"book_id": "b", "show_popup": True, "popup": popup_json},
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            [{"is_ad": True, "popup": popup_json, "title": "登录字符串广告项"}],
        )

    def test_compound_auth_paths_query_params_and_status_codes(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        skip_urls = [
            "https://api5-normal-lf.fqnovel.com/reader/loginCheck",
            "https://api5-normal-lf.fqnovel.com/reading/passportLogin",
            "https://api5-normal-lf.fqnovel.com/api/ssoLogin",
            "https://api5-normal-lf.fqnovel.com/reader/authenticate",
            "https://api5-normal-lf.fqnovel.com/reading/authentication",
            "https://api5-normal-lf.fqnovel.com/api/signout",
            "https://reading.snssdk.com/reading/bookapi/get?login=1",
            "https://api5-normal-lf.fqnovel.com/reading/bookapi/get?passport=1",
            "https://api5-normal-lf.fqnovel.com/reading/bookapi/get?auth=1",
            "https://api5-normal-lf.fqnovel.com/reading/bookapi/get?captcha=1",
            "https://api5-normal-lf.fqnovel.com/reading/bookapi/get?verify=1",
            "https://api5-normal-lf.fqnovel.com/reading/bookapi/get?authorization=1",
        ]
        scenarios = [
            self._response(skip_url, {"ad_info": {"x": 1}}, argument={"clean_api": 1})
            for skip_url in skip_urls
        ]
        scenarios.append(
            self._response(
                "https://api5-normal-lf.fqnovel.com/reader/author",
                {
                    "book_id": "b",
                    "author": "作者",
                    "authorInfo": {"name": "作者"},
                    "ad_info": {"x": 1},
                },
                argument={"clean_api": 1},
            )
        )
        scenarios.append(
            {
                "request": {"url": url},
                "response": {"status": 0, "body": json.dumps({"ad_info": {"x": 1}})},
                "argument": {"clean_api": 1},
            }
        )
        scenarios.append(
            {
                "request": {"url": url},
                "response": {
                    "status": "HTTP/1.1 503 Service Unavailable",
                    "body": json.dumps({"ad_info": {"x": 1}}),
                },
                "argument": {"clean_api": 1},
            }
        )
        scenarios.append(
            {
                "request": {"url": url},
                "response": {
                    "status": 200,
                    "body": json.dumps({"book_id": "b", "ad_info": {"x": 1}}),
                },
                "argument": {"clean_api": 1},
            }
        )
        scenarios.append(
            {
                "request": {"url": url},
                "response": {
                    "status": "HTTP/1.1 201 Created",
                    "body": json.dumps({"book_id": "b", "ad_info": {"x": 1}}),
                },
                "argument": {"clean_api": 1},
            }
        )
        results = run_script("DragonReadPure.js", scenarios)
        count = len(skip_urls)
        for result in results[:count]:
            self.assertEqual(_done(result), {})
        self.assertEqual(
            _json_body(_done(results[count])),
            {"book_id": "b", "author": "作者", "authorInfo": {"name": "作者"}},
        )
        self.assertEqual(_done(results[count + 1]), {})
        self.assertEqual(_done(results[count + 2]), {})
        self.assertEqual(
            _json_body(_done(results[count + 3])),
            {"book_id": "b"},
        )
        self.assertEqual(
            _json_body(_done(results[count + 4])),
            {"book_id": "b"},
        )

    def test_single_field_responses_trigger_early_scan(self):
        js = (SCRIPTS_DIR / "DragonReadPure.js").read_text(encoding="utf-8")

        def regex_keys(name: str) -> list[str]:
            match = re.search(rf"const {name} = /\^\(\?:([^)]*)\)\$/;", js)
            self.assertIsNotNone(match, name)
            keys = match.group(1).split("|")
            self.assertTrue(keys)
            for key in keys:
                self.assertRegex(key, r"^[A-Za-z0-9_]+$")
            return keys

        object_keys = list(dict.fromkeys(
            regex_keys("AD_OBJ_KEY") + regex_keys("POPUP_OBJ_KEY")
        ))
        switch_keys = list(dict.fromkeys(
            regex_keys("AD_SWITCH_KEY") + regex_keys("POPUP_SWITCH_KEY")
        ))
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        padding = "padding-value"
        scenarios = [
            self._response(
                url,
                {"book_id": "b", key: {"x": 1}, "padding": padding},
                argument={"clean_api": 1},
            )
            for key in object_keys
        ] + [
            self._response(
                url,
                {"book_id": "b", key: True, "padding": padding},
                argument={"clean_api": 1},
            )
            for key in switch_keys
        ]
        results = run_script("DragonReadPure.js", scenarios)

        for key, result in zip(object_keys, results[:len(object_keys)]):
            with self.subTest(kind="object", key=key):
                self.assertEqual(
                    _json_body(_done(result)),
                    {"book_id": "b", "padding": padding},
                )
        for key, result in zip(switch_keys, results[len(object_keys):]):
            with self.subTest(kind="switch", key=key):
                self.assertEqual(
                    _json_body(_done(result)),
                    {"book_id": "b", key: False, "padding": padding},
                )


    def test_reader_page_in_page_ads_and_bottom_promotions_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "chapter_title": "第一章",
            "content": "正文内容保持不变",
            "elements": [
                {"type": "paragraph", "text": "第一段正文"},
                {"type": "ad", "ad_id": "a1", "title": "页内广告"},
                {"element_type": "reader_ad", "ad_type": "native", "id": "a2"},
                {"type": "text_link_ad", "text": "文字链广告"},
                {"rec_id": "rec1", "title": "带推荐ID元素"},
                {"type": "recommend_book", "title": "推荐书元素"},
                {"type": "bottom_book_recommend", "title": "底部书籍元素"},
                {"type": "same_author_books", "title": "同作者元素"},
                {"type": "chapter_end_banner", "title": "章末横幅元素"},
                {"type": "bottom_recommend_list", "title": "底部推荐列表元素"},
                {"type": "page_bottom_recommend_book", "title": "页面底部推荐书元素"},
                {"type": "end_page_recommend", "title": "结束页推荐元素"},
                {"type": "chapter_end_recommend", "title": "章末推荐元素"},
                {"type": "chapter_end_promo_items", "title": "动态类型推广元素"},
                {"page_bottom_promo_id": "pid42", "title": "动态ID推广元素"},
                {"type": "login_banner", "title": "登录横幅元素"},
                {"type": "download_card", "title": "下载卡片元素"},
                {"type": "guide_banner", "title": "引导横幅元素"},
                {"type": "promo_card", "promo_id": "p1", "title": "底部推广卡"},
                {"is_promo": True, "login_url": "https://example.com/login", "title": "登录推广项"},
                {"type": "paragraph", "text": "无广告段落", "ad_type": 0},
                {"type": "paragraph", "text": "第二段正文"},
            ],
            "reader_bottom_ad": {"id": "bottom-ad"},
            "bottom_recommend": [{"book_id": "r1", "title": "底部推荐"}],
            "chapter_end_recommend": {"book_id": "r2", "title": "章末推荐"},
            "recommend_books": [{"book_id": "r3", "title": "推荐书"}],
            "guess_like": [{"book_id": "r4", "title": "猜你喜欢"}],
            "banner_info": {"id": "b1", "title": "顶部横幅"},
            "recommend": [{"book_id": "r6", "title": "推荐模块"}],
            "invite_banner": {"title": "邀请横幅"},
            "float_banner": {"title": "浮层横幅"},
            "reader_promo_banner": "https://example.com/banner.png",
            "bottom_promo": '{"book_id":"r5","title":"JSON推广"}',
            "bottom_ad": {"id": "bottom-ad2"},
            "bottom_ads": [{"id": "bottom-ad3"}],
            "page_bottom_banner": {"title": "底部横幅"},
            "related_books": [{"book_id": "r7", "title": "相关推荐"}],
            "similar_books": [{"book_id": "r8", "title": "相似推荐"}],
            "same_author": {"login_url": "https://example.com/login", "title": "同作者登录提示"},
            "same_category": [{"book_id": "r9", "title": "同分类"}],
            "more_recommend": {"book_id": "r10", "title": "更多推荐"},
            "bottom_modules": [{"type": "bottom_module", "title": "底部模块"}],
            "reader_bottom_modules": [{"type": "recommend_book", "title": "阅读底部模块"}],
            "chapter_end_banner": {"title": "章末横幅"},
            "end_page_ad": {"id": "end-ad"},
            "reader_end_banner": {"title": "阅读结束横幅"},
            "bottom_recommend_card": {"title": "底部推荐卡"},
            "bottom_books": [{"book_id": "r11", "title": "底部书籍"}],
            "bottom_book_recommend": {"book_id": "r12", "title": "底部书籍推荐"},
            "page_bottom_recommend": [{"book_id": "r13", "title": "页面底部推荐"}],
            "reader_related_books": [{"book_id": "r14", "title": "阅读相关书"}],
            "same_author_books": [{"book_id": "r15", "title": "同作者书"}],
            "same_category_books": [{"book_id": "r16", "title": "同分类书"}],
            "author_recommend": [{"book_id": "r17", "title": "作者推荐"}],
            "category_recommend": [{"book_id": "r18", "title": "分类推荐"}],
            "more_books": [{"book_id": "r19", "title": "更多书籍"}],
            "bottom_ad_list": [{"id": "ba1"}],
            "bottom_ad_info": {"id": "ba2"},
            "bottom_ad_data": {"id": "ba3"},
            "bottom_banner_list": [{"title": "底部横幅列表"}],
            "bottom_banner_info": {"title": "底部横幅信息"},
            "bottom_recommend_list": [{"book_id": "r20", "title": "底部推荐列表"}],
            "bottom_recommend_info": {"book_id": "r21", "title": "底部推荐信息"},
            "bottom_recommend_data": {"book_id": "r22", "title": "底部推荐数据"},
            "bottom_recommend_module": {"book_id": "r23", "title": "底部推荐模块"},
            "reader_bottom_recommend_list": [{"book_id": "r24", "title": "阅读底部推荐列表"}],
            "reader_bottom_recommend_info": {"book_id": "r25", "title": "阅读底部推荐信息"},
            "page_bottom_recommend_list": [{"book_id": "r26", "title": "页面底部推荐列表"}],
            "page_bottom_recommend_info": {"book_id": "r27", "title": "页面底部推荐信息"},
            "page_bottom_books": [{"book_id": "r28", "title": "页面底部书"}],
            "end_page_recommend": {"book_id": "r29", "title": "结束页推荐"},
            "end_page_recommend_books": [{"book_id": "r30", "title": "结束页推荐书"}],
            "chapter_end_recommend_books": [{"book_id": "r31", "title": "章末推荐书"}],
            "chapter_end_module": {"login_url": "https://example.com/login", "title": "章末登录模块"},
            "page_bottom_recommend_items": [{"book_id": "r40", "title": "动态推荐项"}],
            "page_author_recommend_items": [{"book_id": "r41", "title": "作者动态推荐项"}],
            "chapter_end_banner_items": {"title": "动态横幅项"},
            "chapter_end_ad_items": "https://example.com/dynamic.png",
            "page_bottom_promo_items": {"login_url": "https://example.com/login", "title": "登录动态推广"},
            "login_banner": {"title": "活动横幅"},
            "passport_banner": {"title": "个人中心横幅"},
            "banner_url": "https://example.com/banner.png",
            "page_bottom_banner_url": "https://example.com/page-banner.png",
            "chapter_end_promo_image": {"url": "https://example.com/promo.png"},
            "recommend_icon": "https://example.com/icon.png",
            "bottom_promo_link": "https://example.com/login",
            "login_banner_url": "https://example.com/login",
            "banner_image_url": "https://example.com/banner-image.png",
            "page_bottom_banner_bg_url": "https://example.com/banner-bg.png",
            "chapter_end_promo_popup_image": "https://example.com/popup.png",
            "page_bottom_recommend_book_cover": "https://example.com/cover.png",
            "banner_login_url": "https://example.com/special-link",
            "bottom_download": {"title": "底部下载"},
            "download_card": {"title": "下载卡片"},
            "download_banner": {"title": "下载横幅"},
            "app_download_card": {"title": "应用下载卡"},
            "app_download_banner": {"title": "应用下载横幅"},
            "open_app_card": {"title": "打开App卡"},
            "open_app_banner": {"title": "打开App横幅"},
            "deeplink_card": {"title": "跳转卡"},
            "deeplink_banner": {"title": "跳转横幅"},
            "cta_card": {"title": "CTA卡"},
            "cta_banner": {"login_url": "https://example.com/login", "title": "登录引导横幅"},
            "guide_card": {"title": "引导卡"},
            "guide_banner": {"title": "引导横幅"},
            "bottom_recommend_books": {"login_url": "https://example.com/login", "title": "登录推荐书"},
            "bottom_download_show": True,
            "download_card_show": "1",
            "download_banner_show": 1,
            "open_app_banner_show": True,
            "deeplink_banner_show": "1",
            "cta_banner_show": 1,
            "guide_card_show": True,
            "bottom_ad_list_show": True,
            "bottom_banner_list_show": "1",
            "bottom_recommend_list_show": 1,
            "bottom_recommend_card_show": True,
            "page_bottom_recommend_show": "1",
            "page_bottom_recommend_enable": 1,
            "end_page_recommend_show": True,
            "end_page_recommend_enable": "1",
            "chapter_end_recommend_show": 1,
            "chapter_end_recommend_enable": True,
            "reader_bottom_modules_show": "1",
            "reader_bottom_modules_enable": 1,
            "reader_related_show": True,
            "chapter_end_promo_visible": True,
            "page_author_recommend_show": True,
            "page_bottom_ad_show": True,
            "page_bottom_banner_show": "1",
            "reader_bottom_banner_show": 1,
            "chapter_banner_show": True,
            "end_page_ad_show": "1",
            "bottom_books_show": 1,
            "related_books_visible": True,
            "same_author_switch": "1",
            "reader_ad_show": True,
            "reader_banner_show": "1",
            "show_bottom_banner": 1,
            "bottom_recommend_show": True,
            "reader_recommend_enable": "1",
            "related_books_show": 1,
            "reader_promo": {"login_url": "https://example.com/login", "title": "登录提示推广"},
            "chapter_list": [{"chapter_id": "c2", "title": "第二章"}],
        }
        result = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "debug": 1})],
        )[0]
        self.assertEqual(
            _json_body(_done(result)),
            {
                "book_id": "b",
                "chapter_id": "c",
                "chapter_title": "第一章",
                "content": "正文内容保持不变",
                "elements": [
                    {"type": "paragraph", "text": "第一段正文"},
                    {"type": "login_banner", "title": "登录横幅元素"},
                    {"is_promo": True, "login_url": "https://example.com/login", "title": "登录推广项"},
                    {"type": "paragraph", "text": "无广告段落", "ad_type": 0},
                    {"type": "paragraph", "text": "第二段正文"},
                ],
                "reader_ad_show": False,
                "reader_banner_show": "0",
                "show_bottom_banner": 0,
                "bottom_download_show": False,
                "download_card_show": "0",
                "download_banner_show": 0,
                "open_app_banner_show": False,
                "deeplink_banner_show": "0",
                "cta_banner_show": 0,
                "guide_card_show": False,
                "bottom_ad_list_show": False,
                "bottom_banner_list_show": "0",
                "bottom_recommend_list_show": 0,
                "bottom_recommend_card_show": False,
                "page_bottom_recommend_show": "0",
                "page_bottom_recommend_enable": 0,
                "end_page_recommend_show": False,
                "end_page_recommend_enable": "0",
                "chapter_end_recommend_show": 0,
                "chapter_end_recommend_enable": False,
                "reader_bottom_modules_show": "0",
                "reader_bottom_modules_enable": 0,
                "reader_related_show": False,
                "chapter_end_promo_visible": False,
                "page_author_recommend_show": False,
                "page_bottom_ad_show": False,
                "page_bottom_banner_show": "0",
                "reader_bottom_banner_show": 0,
                "chapter_banner_show": False,
                "end_page_ad_show": "0",
                "bottom_books_show": 0,
                "related_books_visible": False,
                "same_author_switch": "0",
                "bottom_recommend_show": False,
                "reader_recommend_enable": "0",
                "related_books_show": 0,
                "same_author": {"login_url": "https://example.com/login", "title": "同作者登录提示"},
                "cta_banner": {"login_url": "https://example.com/login", "title": "登录引导横幅"},
                "chapter_end_module": {"login_url": "https://example.com/login", "title": "章末登录模块"},
                "page_bottom_promo_items": {"login_url": "https://example.com/login", "title": "登录动态推广"},
                "login_banner": {"title": "活动横幅"},
                "passport_banner": {"title": "个人中心横幅"},
                "bottom_promo_link": "https://example.com/login",
                "login_banner_url": "https://example.com/login",
                "banner_login_url": "https://example.com/special-link",
                "bottom_recommend_books": {"login_url": "https://example.com/login", "title": "登录推荐书"},
                "reader_promo": {"login_url": "https://example.com/login", "title": "登录提示推广"},
                "chapter_list": [{"chapter_id": "c2", "title": "第二章"}],
            },
        )
        self.assertTrue(
            any("阅读页推广" in line for line in result["logs"]), result["logs"]
        )

    def test_reader_clean_toggle_aliases_and_non_reader_context(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "ad_info": {"core": True},
            "reader_bottom_ad": {"id": "a"},
            "bottom_recommend": [{"book_id": "r", "title": "推荐"}],
            "bottom_ad": {"id": "a2"},
            "related_books": [{"book_id": "r2", "title": "相关推荐"}],
            "bottom_books": [{"book_id": "r3", "title": "底部书籍"}],
            "bottom_recommend_list": [{"book_id": "r4", "title": "底部推荐列表"}],
            "open_app_card": {"title": "打开App卡"},
            "bottom_recommend_show": True,
            "download_card_show": True,
            "end_page_recommend_show": True,
            "page_bottom_ad_show": True,
            "elements": [
                {"element_type": "reader_ad", "title": "阅读页广告"},
                {"type": "paragraph", "text": "正文段落"},
            ],
        }
        scenarios = [
            self._response(url, body, argument={"clean_api": 1, "drama_clean": 0}),
            self._response(
                url,
                body,
                argument={"clean_api": 1, "reader_clean": 0, "drama_clean": 0},
            ),
            self._response(
                url,
                body,
                argument={"clean_api": 1, "阅读页广告推广净化": "FALSE", "drama_clean": 0},
            ),
            self._response(url, body, argument=[1, 1, 0, 0, 0, 0]),
            self._response(
                url, body, argument="clean_api=1&reader_clean=0&drama_clean=0"
            ),
            self._response(
                url,
                {"chapter_id": "c", "content": "正文", "reader_bottom_ad": {"id": "a"}},
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "book_id": "b",
                    "recommend_books": [{"book_id": "r", "title": "推荐"}],
                    "reader_bottom_ad": {"id": "a"},
                    "bottom_ad": {"id": "a2"},
                    "related_books": [{"book_id": "r2", "title": "相关推荐"}],
                    "bottom_recommend_list": [{"book_id": "r4", "title": "非阅读推荐列表"}],
                    "open_app_card": {"title": "非阅读打开App卡"},
                    "bottom_recommend_show": True,
                    "download_card_show": True,
                    "end_page_recommend_show": True,
                    "page_bottom_recommend_items": [{"book_id": "r5", "title": "非阅读动态推荐"}],
                    "chapter_end_promo_visible": True,
                    "banner_image_url": "https://example.com/nonreader-composite.png",
                    "ad_info": {"x": 1},
                },
                argument={"clean_api": 1, "drama_clean": 0},
            ),
            self._response(
                url,
                {
                    "book_id": "b",
                    "reader_elements": [
                        {"type": "paragraph", "text": "正文"},
                        {"type": "ad", "title": "页内广告"},
                        {"type": "recommend_book", "title": "底部推荐"},
                        {"type": "paragraph", "text": "第二段"},
                    ],
                    "bottom_ad": {"id": "a"},
                    "related_books": [{"book_id": "r", "title": "推荐"}],
                    "bottom_recommend_show": True,
                },
                argument={"clean_api": 1, "drama_clean": 0},
            ),
            self._response(
                url,
                [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "paragraph", "text": "正文二"},
                    {"type": "ad", "title": "页内广告"},
                    {"type": "bottom_book_recommend", "title": "底部推荐"},
                ],
                argument={"clean_api": 1, "drama_clean": 0},
            ),
            self._response(
                url,
                [
                    {"type": "paragraph", "text": "唯一正文"},
                    {"type": "bottom_book_recommend", "title": "普通推荐"},
                    {"type": "link", "title": "普通链接"},
                ],
                argument={"clean_api": 1, "drama_clean": 0},
            ),
            self._response(
                url,
                {
                    "reader_content": "正文",
                    "bottom_books": [{"book_id": "r", "title": "底部书"}],
                    "end_page_ad": {"id": "a"},
                },
                argument={"clean_api": 1, "drama_clean": 0},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "content": "正文",
                    "page_bottom_recommend_items": [{"book_id": "r", "title": "动态推荐"}],
                    "chapter_end_promo_visible": True,
                },
                argument={"clean_api": 1, "drama_clean": 0},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        on_out = _json_body(_done(results[0]))
        self.assertEqual(
            on_out,
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "bottom_recommend_show": False,
                "download_card_show": False,
                "end_page_recommend_show": False,
                "page_bottom_ad_show": False,
                "elements": [{"type": "paragraph", "text": "正文段落"}],
            },
        )
        expected_off = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "reader_bottom_ad": {"id": "a"},
            "bottom_recommend": [{"book_id": "r", "title": "推荐"}],
            "bottom_ad": {"id": "a2"},
            "related_books": [{"book_id": "r2", "title": "相关推荐"}],
            "bottom_books": [{"book_id": "r3", "title": "底部书籍"}],
            "bottom_recommend_list": [{"book_id": "r4", "title": "底部推荐列表"}],
            "open_app_card": {"title": "打开App卡"},
            "bottom_recommend_show": True,
            "download_card_show": True,
            "end_page_recommend_show": True,
            "page_bottom_ad_show": True,
            "elements": [
                {"element_type": "reader_ad", "title": "阅读页广告"},
                {"type": "paragraph", "text": "正文段落"},
            ],
        }
        for result in results[1:5]:
            with self.subTest(result=result):
                self.assertEqual(_json_body(_done(result)), expected_off)
        self.assertEqual(
            _json_body(_done(results[5])),
            {"chapter_id": "c", "content": "正文"},
        )
        self.assertEqual(
            _json_body(_done(results[6])),
            {
                "book_id": "b",
                "recommend_books": [{"book_id": "r", "title": "推荐"}],
                "reader_bottom_ad": {"id": "a"},
                "bottom_ad": {"id": "a2"},
                "related_books": [{"book_id": "r2", "title": "相关推荐"}],
                "bottom_recommend_list": [{"book_id": "r4", "title": "非阅读推荐列表"}],
                "open_app_card": {"title": "非阅读打开App卡"},
                "bottom_recommend_show": True,
                "download_card_show": True,
                "end_page_recommend_show": True,
                "page_bottom_recommend_items": [{"book_id": "r5", "title": "非阅读动态推荐"}],
                "chapter_end_promo_visible": True,
                "banner_image_url": "https://example.com/nonreader-composite.png",
            },
        )
        self.assertEqual(
            _json_body(_done(results[7])),
            {
                "book_id": "b",
                "reader_elements": [
                    {"type": "paragraph", "text": "正文"},
                    {"type": "paragraph", "text": "第二段"},
                ],
                "bottom_recommend_show": False,
            },
        )
        self.assertEqual(
            _json_body(_done(results[8])),
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )
        self.assertEqual(_done(results[9]), {})
        self.assertEqual(
            _json_body(_done(results[10])),
            {"reader_content": "正文"},
        )
        self.assertEqual(
            _json_body(_done(results[11])),
            {
                "chapter_id": "c",
                "content": "正文",
                "chapter_end_promo_visible": False,
            },
        )

    def test_reader_container_aliases_switch_states_and_nested_promo_items(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "page_bottom_recommend_area": [{"book_id": "r", "title": "区域推荐"}],
            "chapter_end_promo_box": {"title": "盒推广"},
            "bottom_ad_section": {"id": "s1"},
            "reader_banner_wrapper": "https://example.com/wrapper.png",
            "page_bottom_promo_panel": [{"id": "p1"}],
            "page_bottom_banner_images": [
                "https://example.com/1.png",
                "https://example.com/2.png",
            ],
            "chapter_end_promo_resources": {"items": [1, 2]},
            "page_bottom_ad_links": ["https://example.com/cta"],
            "reader_recommend_covers": ["https://example.com/cover.png"],
            "page_bottom_ad_display": True,
            "chapter_end_promo_allowed": "1",
            "reader_banner_on": "true",
            "page_bottom_promo_on": "open",
            "page_bottom_ad_on": "on",
            "bottom_ad_display": "show",
            "reader_recommend_enabled": "enabled",
            "page_bottom_recommend_panel": {
                "login_url": "https://example.com/login",
                "title": "登录推荐面板",
            },
            "page_bottom_banner_links": ["https://example.com/login"],
            "elements": [
                {
                    "title": "嵌套推荐卡",
                    "recommend_info": {"book_id": "r2", "title": "嵌套推荐"},
                },
                {
                    "title": "嵌套动态推广卡",
                    "page_bottom_promo_card": {"title": "动态推广"},
                },
                {
                    "title": "嵌套登录卡",
                    "recommend_info": {
                        "login_url": "https://example.com/login",
                        "title": "登录推荐",
                    },
                },
                {"title": "空嵌套卡", "recommend_info": {}},
                {
                    "title": "普通段落",
                    "text": "正文",
                    "recommend": False,
                },
                {"type": "paragraph", "text": "正文段落"},
            ],
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url,
                {
                    "bookId": "b",
                    "page_bottom_recommend_area": [
                        {"book_id": "r3", "title": "非阅读区域推荐"}
                    ],
                    "page_bottom_ad_display": True,
                    "page_bottom_banner_images": ["https://example.com/nr.png"],
                    "elements": [
                        {
                            "title": "非阅读嵌套卡",
                            "recommend_info": {"book_id": "r4", "title": "非阅读推荐"},
                        }
                    ],
                    "ad_info": {"id": 1},
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "content": "正文",
                    "page_bottom_recommend_area": [
                        {"book_id": "r5", "title": "关闭开关区域推荐"}
                    ],
                    "page_bottom_ad_display": True,
                    "elements": [
                        {
                            "title": "关闭开关嵌套卡",
                            "recommend_info": {"book_id": "r6", "title": "关闭开关推荐"},
                        }
                    ],
                },
                argument={"clean_api": 1, "reader_clean": 0},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "page_bottom_ad_display": False,
                "chapter_end_promo_allowed": "0",
                "reader_banner_on": "false",
                "page_bottom_promo_on": "close",
                "page_bottom_ad_on": "off",
                "bottom_ad_display": "hide",
                "reader_recommend_enabled": "disabled",
                "page_bottom_recommend_panel": {
                    "login_url": "https://example.com/login",
                    "title": "登录推荐面板",
                },
                "page_bottom_banner_links": ["https://example.com/login"],
                "elements": [
                    {
                        "title": "嵌套登录卡",
                        "recommend_info": {
                            "login_url": "https://example.com/login",
                            "title": "登录推荐",
                        },
                    },
                    {"title": "空嵌套卡", "recommend_info": {}},
                    {
                        "title": "普通段落",
                        "text": "正文",
                        "recommend": False,
                    },
                    {"type": "paragraph", "text": "正文段落"},
                ],
            },
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {
                "bookId": "b",
                "page_bottom_recommend_area": [
                    {"book_id": "r3", "title": "非阅读区域推荐"}
                ],
                "page_bottom_ad_display": True,
                "page_bottom_banner_images": ["https://example.com/nr.png"],
                "elements": [
                    {
                        "title": "非阅读嵌套卡",
                        "recommend_info": {"book_id": "r4", "title": "非阅读推荐"},
                    }
                ],
            },
        )
        self.assertEqual(_done(results[2]), {})

    def test_reader_camel_dynamic_keys_and_types_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "pageBottomRecommendItems": [{"book_id": "r1", "title": "驼峰推荐"}],
            "chapterEndPromoVisible": True,
            "isPageBottomPromo": True,
            "bannerImageUrl": "https://example.com/banner-image.png",
            "pageBottomPromoLink": "https://example.com/special-offer",
            "pageAuthorRecommendShow": "1",
            "bannerLoginUrl": "https://example.com/special-link",
            "loginBanner": {"title": "活动横幅"},
            "pageLoginBanner": {"title": "登录横幅"},
            "readerConfig": {
                "hasChapterEndRecommend": "1",
                "bannerAuthUrl": "https://example.com/special-link",
            },
            "elements": [
                {"type": "chapterEndPromoItems", "title": "驼峰类型推广"},
                {"pageBottomPromoId": "pid-camel", "title": "驼峰ID推广"},
                {"type": "loginBanner", "title": "驼峰登录横幅"},
                {"type": "paragraph", "text": "正文段落"},
            ],
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "content": "正文",
                    "pageBottomRecommendItems": [
                        {"book_id": "r2", "title": "仅驼峰推荐"}
                    ],
                    "chapterEndPromoVisible": True,
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "bookId": "b",
                    "isPageBottomPromo": True,
                    "pageBottomRecommendItems": [
                        {"book_id": "r3", "title": "非阅读驼峰推荐"}
                    ],
                    "bannerImageUrl": "https://example.com/nonreader-camel.png",
                    "ad_info": {"id": 1},
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "content": "正文",
                    "isPageBottomPromo": True,
                    "bannerImageUrl": "https://example.com/off-camel.png",
                },
                argument={"clean_api": 1, "reader_clean": 0},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "content": "正文",
                    "PageBottomRecommendItems": [
                        {"book_id": "r4", "title": "帕斯卡推荐"}
                    ],
                    "ChapterEndPromoVisible": True,
                    "BannerImageUrl": "https://example.com/pascal.png",
                },
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "chapterEndPromoVisible": False,
                "isPageBottomPromo": False,
                "pageAuthorRecommendShow": "0",
                "bannerLoginUrl": "https://example.com/special-link",
                "loginBanner": {"title": "活动横幅"},
                "pageLoginBanner": {"title": "登录横幅"},
                "readerConfig": {
                    "hasChapterEndRecommend": "0",
                    "bannerAuthUrl": "https://example.com/special-link",
                },
                "elements": [
                    {"type": "loginBanner", "title": "驼峰登录横幅"},
                    {"type": "paragraph", "text": "正文段落"},
                ],
            },
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {
                "chapter_id": "c",
                "content": "正文",
                "chapterEndPromoVisible": False,
            },
        )
        self.assertEqual(
            _json_body(_done(results[2])),
            {
                "bookId": "b",
                "isPageBottomPromo": True,
                "pageBottomRecommendItems": [
                    {"book_id": "r3", "title": "非阅读驼峰推荐"}
                ],
                "bannerImageUrl": "https://example.com/nonreader-camel.png",
            },
        )
        self.assertEqual(_done(results[3]), {})
        self.assertEqual(
            _json_body(_done(results[4])),
            {
                "chapter_id": "c",
                "content": "正文",
                "ChapterEndPromoVisible": False,
            },
        )

    def test_reader_promo_flags_are_cleared_only_in_reader_context(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "is_promo": True,
            "is_reader_ad": "1",
            "is_recommend": 1,
            "has_promo": "true",
            "is_banner_ad": "yes",
            "is_related_book": True,
            "is_related": True,
            "is_same_author": True,
            "is_page_bottom_promo": True,
            "has_chapter_end_recommend": "1",
            "need_page_bottom_banner": "true",
            "is_page_author_banner": 1,
            "has_recommend": {
                "login_url": "https://example.com/login",
                "title": "登录推荐",
            },
            "reader_config": {
                "is_promo": True,
                "has_recommend": "1",
                "is_banner_ad": 1,
                "is_related": True,
                "is_page_bottom_promo": "yes",
                "login_hint": "登录后查看完整推荐",
            },
            "elements": [
                {"is_promo": True, "title": "数组推广"},
                {"is_page_bottom_promo": True, "title": "动态标记推广"},
                {
                    "has_chapter_end_recommend": True,
                    "login_url": "https://example.com/login",
                    "title": "登录动态标记推广",
                },
                {"type": "paragraph", "text": "正文段落"},
            ],
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1, "debug": 1}),
            self._response(
                url,
                {
                    "book_id": "b",
                    "is_promo": True,
                    "has_recommend": "1",
                    "is_page_bottom_promo": True,
                    "has_chapter_end_recommend": "1",
                    "page_bottom_banner_url": "https://example.com/nonreader-banner.png",
                    "reader_config": {"is_related": True},
                    "ad_info": {"id": 1},
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "content": "正文",
                    "is_promo": True,
                    "has_recommend": "1",
                    "banner_image_url": "https://example.com/off-composite.png",
                    "elements": [
                        {"type": "chapter_end_promo_items", "title": "关闭开关动态类型"},
                        {"page_bottom_promo_id": "pid-off", "title": "关闭开关动态ID"},
                    ],
                },
                argument={"clean_api": 1, "reader_clean": 0},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "is_promo": False,
                "is_reader_ad": "0",
                "is_recommend": 0,
                "has_promo": "false",
                "is_banner_ad": "no",
                "is_related_book": False,
                "is_related": False,
                "is_same_author": False,
                "is_page_bottom_promo": False,
                "has_chapter_end_recommend": "0",
                "need_page_bottom_banner": "false",
                "is_page_author_banner": 0,
                "has_recommend": {
                    "login_url": "https://example.com/login",
                    "title": "登录推荐",
                },
                "reader_config": {
                    "is_promo": False,
                    "has_recommend": "0",
                    "is_banner_ad": 0,
                    "is_related": False,
                    "is_page_bottom_promo": "no",
                    "login_hint": "登录后查看完整推荐",
                },
                "elements": [
                    {
                        "has_chapter_end_recommend": True,
                        "login_url": "https://example.com/login",
                        "title": "登录动态标记推广",
                    },
                    {"type": "paragraph", "text": "正文段落"},
                ],
            },
        )
        self.assertTrue(
            any("阅读页标记:is_promo" in line for line in results[0]["logs"]),
            results[0]["logs"],
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {
                "book_id": "b",
                "is_promo": True,
                "has_recommend": "1",
                "is_page_bottom_promo": True,
                "has_chapter_end_recommend": "1",
                "page_bottom_banner_url": "https://example.com/nonreader-banner.png",
                "reader_config": {"is_related": True},
            },
        )
        self.assertEqual(_done(results[2]), {})

    def test_reader_clean_preserves_login_popup_and_login_hint_fields(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "show_popup": True,
            "popup": {"login_url": "https://example.com/login", "title": "登录弹窗"},
            "reader_bottom_ad": {"id": "ad"},
            "reader_promo": {
                "loginUrl": "https://example.com/login",
                "needLogin": True,
                "title": "登录推广",
            },
            "bottom_recommend": [{"book_id": "r", "title": "普通推荐"}],
        }
        result = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1})],
        )[0]
        self.assertEqual(
            _json_body(_done(result)),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "show_popup": True,
                "popup": {"login_url": "https://example.com/login", "title": "登录弹窗"},
                "reader_promo": {
                    "loginUrl": "https://example.com/login",
                    "needLogin": True,
                    "title": "登录推广",
                },
            },
        )

    def test_reader_book_prefixes_verb_switches_and_placeholder_values(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "book_page_bottom_ad": {"id": "bpa"},
            "novel_chapter_end_recommend": [{"book_id": "r1"}],
            "book_reader_banner_widget": "https://example.com/widget.png",
            "novel_bottom_promo_layout": {"title": "推广布局"},
            "show_page_bottom_ad": True,
            "showPageBottomPromoList": "1",
            "enable_chapter_end_promo_card": True,
            "need_reader_bottom_banner": "true",
            "page_bottom_ad_creative_id": "crid",
            "chapter_end_banner_template_id": "tpl",
            "page_bottom_ad_html": "<div>ad</div>",
            "chapter_end_promo_desc": "推广描述",
            "book_page_bottom_ad_login_url": "https://example.com/login",
            "elements": [
                {"type": "paragraph", "text": "正文1", "recommend_info": "{}"},
                {"type": "paragraph", "text": "正文2", "page_bottom_banner_images": []},
                {
                    "type": "paragraph",
                    "text": "正文3",
                    "recommend_info": {"enabled": False},
                },
                {"type": "paragraph", "text": "正文4", "recommend_info": "false"},
                {"type": "paragraph", "text": "正文5", "recommend_info": "0"},
                {"is_promo": "on", "title": "开关值推广"},
                {"type": "ad", "is_ad": "enabled", "title": "开关值广告"},
                {
                    "novel_page_bottom_promo_card": {"title": "嵌套动推"},
                    "title": "嵌套推广",
                },
                {"recommend_info": "false", "text": "保留正文", "type": "paragraph"},
            ],
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1, "debug": 1}),
            self._response(
                url,
                {
                    "bookId": "b",
                    "book_page_bottom_ad": {"id": "n1"},
                    "show_page_bottom_ad": True,
                    "need_reader_bottom_banner": "true",
                    "page_bottom_ad_html": "<div>nonreader</div>",
                    "page_bottom_ad_creative_id": "cid",
                    "ad_info": {"id": 1},
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "content": "正文",
                    "book_page_bottom_ad": {"id": "off"},
                    "showPageBottomPromoList": "1",
                },
                argument={"clean_api": 1, "reader_clean": 0},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "show_page_bottom_ad": False,
                "showPageBottomPromoList": "0",
                "enable_chapter_end_promo_card": False,
                "need_reader_bottom_banner": "false",
                "book_page_bottom_ad_login_url": "https://example.com/login",
                "elements": [
                    {"type": "paragraph", "text": "正文1", "recommend_info": "{}"},
                    {
                        "type": "paragraph",
                        "text": "正文2",
                        "page_bottom_banner_images": [],
                    },
                    {
                        "type": "paragraph",
                        "text": "正文3",
                        "recommend_info": {"enabled": False},
                    },
                    {"type": "paragraph", "text": "正文4", "recommend_info": "false"},
                    {"type": "paragraph", "text": "正文5", "recommend_info": "0"},
                    {
                        "recommend_info": "false",
                        "text": "保留正文",
                        "type": "paragraph",
                    },
                ],
            },
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {
                "bookId": "b",
                "book_page_bottom_ad": {"id": "n1"},
                "show_page_bottom_ad": True,
                "need_reader_bottom_banner": "true",
                "page_bottom_ad_html": "<div>nonreader</div>",
                "page_bottom_ad_creative_id": "cid",
            },
        )
        self.assertEqual(_done(results[2]), {})

    def test_reader_placeholder_promo_ids_login_keys_and_status_suffixes(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "rec_id": 0,
            "page_bottom_promo_id": "pid-1",
            "page_bottom_ad_status": True,
            "isChapterEndPromoActive": "1",
            "reader_bottom_banner_available": 1,
            "showPageBottomPromoState": True,
            "elements": [
                {"type": "paragraph", "text": "默认ID段落", "rec_id": 0},
                {"type": "paragraph", "text": "默认ID字符串", "rec_id": "0"},
                {
                    "type": "paragraph",
                    "text": "负数ID段落",
                    "page_bottom_promo_id": "-1",
                },
                {"type": "paragraph", "text": "有效ID段落", "rec_id": "rec-2"},
                {"type": "paragraph", "text": "动态有效ID", "page_bottom_promo_id": 42},
                {
                    "type": "paragraph",
                    "text": "嵌套登录键",
                    "reader_bottom_ad": {
                        "loginBanner": {"title": "登录提示"},
                    },
                },
                {"type": "paragraph", "text": "普通正文"},
            ],
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url,
                {
                    "bookId": "b",
                    "page_bottom_ad_status": True,
                    "isChapterEndPromoActive": "1",
                    "showPageBottomPromoState": True,
                    "elements": [
                        {"type": "paragraph", "text": "默认ID", "rec_id": 0}
                    ],
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                [
                    {"type": "chapterParagraph", "text": "正文一"},
                    {"type": "pageText", "text": "正文二"},
                    {"type": "pageBottomPromoCard", "title": "底部推广"},
                ],
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "content": "正文",
                    "page_bottom_ad_status": True,
                    "showPageBottomPromoState": True,
                    "page_bottom_promo_id": "pid-off",
                },
                argument={"clean_api": 1, "reader_clean": 0},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "rec_id": 0,
                "page_bottom_ad_status": False,
                "isChapterEndPromoActive": "0",
                "reader_bottom_banner_available": 0,
                "showPageBottomPromoState": False,
                "elements": [
                    {"type": "paragraph", "text": "默认ID段落", "rec_id": 0},
                    {"type": "paragraph", "text": "默认ID字符串", "rec_id": "0"},
                    {
                        "type": "paragraph",
                        "text": "负数ID段落",
                        "page_bottom_promo_id": "-1",
                    },
                    {
                        "type": "paragraph",
                        "text": "嵌套登录键",
                        "reader_bottom_ad": {
                            "loginBanner": {"title": "登录提示"},
                        },
                    },
                    {"type": "paragraph", "text": "普通正文"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(
            _json_body(_done(results[2])),
            [
                {"type": "chapterParagraph", "text": "正文一"},
                {"type": "pageText", "text": "正文二"},
            ],
        )
        self.assertEqual(_done(results[3]), {})

    def test_reader_ad_login_guards_camel_types_and_bottom_containers(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "page_bottom_recommend_shelf": [{"book_id": "r1"}],
            "reader_chapter_promo_rail": {"title": "栏杆推广"},
            "chapter_end_ad_dock": "https://example.com/dock.png",
            "bottom_banner_tray": [{"id": "t1"}],
            "page_bottom_promo_channel": {"id": "ch"},
            "reader_recommend_band": [{"id": 1}],
            "pageBottomPromoRail": {"title": "驼峰推广栏"},
            "pageBottomPromoBox": True,
            "chapter_end_ad_toggle": "1",
            "isChapterEndAdToggle": "show",
            "ad_enable": True,
            "ad_info": {
                "login_url": "https://example.com/login",
                "title": "登录广告配置",
            },
            "show_ad": {"loginBanner": {"title": "登录提示"}},
            "ad_data": {"id": "normal"},
            "elements": [
                {"type": "paragraph", "text": "正文1"},
                {"type": "paragraph", "text": "正文2"},
                {"type": "adCard", "title": "驼峰广告卡"},
                {"itemType": "nativeAd", "title": "原生广告"},
                {"cardType": "chapterAd", "title": "章节广告"},
                {"type": "pageBottomBannerAd", "title": "页面底部广告"},
                {"type": "paragraph", "text": "正文3"},
            ],
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url,
                {
                    "bookId": "b",
                    "page_bottom_recommend_shelf": [{"book_id": "r2"}],
                    "chapter_end_ad_toggle": "1",
                    "ad_data": {"id": 1},
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "content": "正文",
                    "page_bottom_recommend_shelf": [{"book_id": "r3"}],
                    "chapter_end_ad_toggle": "1",
                },
                argument={"clean_api": 1, "reader_clean": 0},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "pageBottomPromoBox": False,
                "chapter_end_ad_toggle": "0",
                "isChapterEndAdToggle": "hide",
                "ad_enable": False,
                "ad_info": {
                    "login_url": "https://example.com/login",
                    "title": "登录广告配置",
                },
                "show_ad": {"loginBanner": {"title": "登录提示"}},
                "elements": [
                    {"type": "paragraph", "text": "正文1"},
                    {"type": "paragraph", "text": "正文2"},
                    {"type": "paragraph", "text": "正文3"},
                ],
            },
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {
                "bookId": "b",
                "page_bottom_recommend_shelf": [{"book_id": "r2"}],
                "chapter_end_ad_toggle": "1",
            },
        )
        self.assertEqual(_done(results[2]), {})

    def test_reader_long_arrays_compound_ad_markers_and_minus_one_placeholders(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        long_elements = [
            {"type": "paragraph", "text": f"正文{i}"} for i in range(1100)
        ]
        long_elements.append({"type": "bottomPromoCard", "title": "长章节底部推广"})
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文1"},
                {"type": "paragraph", "text": "正文2"},
                {
                    "type": "paragraph",
                    "text": "占位负一",
                    "page_bottom_promo_card": "-1",
                },
                {
                    "pageBottomAdType": "native",
                    "title": "复合广告类型",
                },
                {
                    "chapterEndAdCreativeId": "cid-1",
                    "title": "复合广告创意",
                },
                {
                    "readerBottomAdSlotId": "slot-1",
                    "title": "复合广告位",
                },
                {"type": "paragraph", "text": "正文3"},
            ],
        }
        scenarios = [
            self._response(url, long_elements, argument={"clean_api": 1}),
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url,
                {
                    "bookId": "b",
                    "elements": [
                        {"type": "paragraph", "text": "正文"},
                        {
                            "pageBottomAdType": "native",
                            "title": "非阅读复合广告",
                        },
                    ],
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "content": "正文",
                    "elements": [
                        {"type": "paragraph", "text": "正文"},
                        {"pageBottomAdType": "native", "title": "关闭开关广告"},
                    ],
                },
                argument={"clean_api": 1, "reader_clean": 0},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            [{"type": "paragraph", "text": f"正文{i}"} for i in range(1100)],
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文1"},
                    {"type": "paragraph", "text": "正文2"},
                    {
                        "type": "paragraph",
                        "text": "占位负一",
                        "page_bottom_promo_card": "-1",
                    },
                    {"type": "paragraph", "text": "正文3"},
                ],
            },
        )
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_reader_long_root_array_with_middle_ad_is_fully_scanned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        elements = [{"type": "paragraph", "text": f"正文{i}"} for i in range(2000)]
        elements[1050] = {"pageAdTitle": "中段广告标题", "type": "paragraph", "text": "正文1050"}
        elements[1500] = {"type": "bottomPromoCard", "title": "中段推广卡片"}
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, elements, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        cleaned = _json_body(_done(results[0]))
        self.assertEqual(len(cleaned), 1999)
        self.assertFalse(any(item.get("title") == "中段推广卡片" for item in cleaned))
        self.assertEqual(cleaned[1050], {"type": "paragraph", "text": "正文1050"})

    def test_reader_judgement_prefixed_verb_switches(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "isShowPageBottomAd": True,
            "canShowChapterEndPromo": "1",
            "shouldShowReaderBanner": True,
            "isOpenPageBottomRecommendList": "true",
            "hasShowBottomBanner": 1,
            "isOpenAppCard": True,
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url,
                {
                    "bookId": "b",
                    "isShowPageBottomAd": True,
                    "canShowChapterEndPromo": "1",
                    "shouldShowReaderBanner": True,
                    "isOpenPageBottomRecommendList": "true",
                    "hasShowBottomBanner": 1,
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "content": "正文",
                    "isShowPageBottomAd": True,
                    "canShowChapterEndPromo": "1",
                },
                argument={"clean_api": 1, "reader_clean": 0},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "isShowPageBottomAd": False,
                "canShowChapterEndPromo": "0",
                "shouldShowReaderBanner": False,
                "isOpenPageBottomRecommendList": "false",
                "hasShowBottomBanner": 0,
                "isOpenAppCard": False,
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_reader_type_tokens_cover_page_and_bottom_ads_without_false_positives(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "image_ad", "title": "图片广告"},
                {"type": "bottom_image_ad", "title": "底部图片广告"},
                {"item_type": "pic_ad", "title": "图片广告二"},
                {"element_type": "book_recommend_card", "title": "底部推荐"},
                {"type": "bottomPromoCard", "title": "底部推广"},
                {"type": "readerRecommendCard", "title": "阅读器推荐"},
                {"type": "image_ad", "title": "登录广告", "login_url": "https://example.com/login"},
                {"type": "paragraph", "text": "正文二"},
                {"type": "thread", "text": "普通 thread 元素"},
                {"type": "download", "text": "普通 download 元素"},
                {"type": "author", "text": "普通 author 元素"},
                {"type": "adfree", "text": "adfree 非独立 token"},
                {"type": "paragraph", "text": "正文三"},
            ],
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "type": "image_ad",
                        "title": "登录广告",
                        "login_url": "https://example.com/login",
                    },
                    {"type": "paragraph", "text": "正文二"},
                    {"type": "thread", "text": "普通 thread 元素"},
                    {"type": "download", "text": "普通 download 元素"},
                    {"type": "author", "text": "普通 author 元素"},
                    {"type": "adfree", "text": "adfree 非独立 token"},
                    {"type": "paragraph", "text": "正文三"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_reader_banner_type_tokens_are_cleaned_without_false_positives(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "image_banner", "title": "图片横幅"},
                {"type": "native_banner", "title": "原生横幅"},
                {"type": "Banner-Card", "title": "混合写法横幅"},
                {
                    "type": "image_banner",
                    "title": "登录横幅",
                    "login_url": "https://example.com/login",
                },
                {"type": "bannerless", "text": "非独立 banner token"},
                {"type": "thread", "text": "普通元素"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "type": "image_banner",
                        "title": "登录横幅",
                        "login_url": "https://example.com/login",
                    },
                    {"type": "bannerless", "text": "非独立 banner token"},
                    {"type": "thread", "text": "普通元素"},
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_reader_hyphen_keys_types_and_root_arrays_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "bottom-promo-card": {"title": "底部推广对象"},
            "bottom-promo-show": True,
            "show-bottom-ad": True,
            "login-url": "https://example.com/login",
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "image-ad", "title": "连字符图片广告"},
                {"item-type": "image-ad", "title": "item-type 图片广告"},
                {"type": "bottom-promo-card", "title": "连字符推广"},
                {"element-type": "book-recommend-card", "title": "连字符推荐"},
                {
                    "type": "bottom-promo-card",
                    "title": "登录推广",
                    "login-url": "https://example.com/login",
                },
                {"type": "paragraph", "text": "正文二"},
                {"type": "thread", "text": "普通 thread 元素"},
                {"type": "download", "text": "普通 download 元素"},
                {"type": "adfree", "text": "普通 adfree 元素"},
            ],
        }
        root_array = [
            {"type": "paragraph", "text": "正文一"},
            {"type": "paragraph", "text": "正文二"},
            {"type": "bottom-promo-card", "title": "根数组底部推广"},
            {"type": "image-ad", "title": "根数组图片广告"},
        ]
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(url, root_array, argument={"clean_api": 1}),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "bottom-promo-show": False,
                "show-bottom-ad": False,
                "login-url": "https://example.com/login",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "type": "bottom-promo-card",
                        "title": "登录推广",
                        "login-url": "https://example.com/login",
                    },
                    {"type": "paragraph", "text": "正文二"},
                    {"type": "thread", "text": "普通 thread 元素"},
                    {"type": "download", "text": "普通 download 元素"},
                    {"type": "adfree", "text": "普通 adfree 元素"},
                ],
            },
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )
        self.assertEqual(_done(results[2]), {})


    def test_hyphen_fixed_keys_reader_context_and_login_guards(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        scenarios = [
            self._response(url, {"popup-config": {"title": "活动弹窗"}, "keep": 1}),
            self._response(url, {"short-drama": {"drama-id": "d1", "title": "短剧"}, "keep": 1}),
            self._response(url, {"ad-config": {"banner": True}, "ad-switch": True, "keep": 1}),
            self._response(
                url,
                {
                    "login-popup": {
                        "need-login": True,
                        "login-url": "https://example.com/login",
                    },
                    "popup-config": {"login-url": "https://example.com/login"},
                    "show-popup": True,
                    "ad-config": {"banner": True},
                    "keep": 1,
                },
            ),
            self._response(
                url,
                {
                    "book-id": "b",
                    "content": "正文",
                    "in-page-ad": {"x": 1},
                    "bottom-promo-card": {"title": "底部推广"},
                    "is-promo": True,
                    "promo-id": "p1",
                    "show-bottom-ad": True,
                    "keep": 1,
                },
            ),
            self._response(url, {"chapter-id": "c", "bottom-promo-card": {"title": "底部推广"}, "keep": 1}),
            self._response(
                url,
                {"book-id": "b", "content": "正文", "reader-settings": {"font-size": 18}, "keep": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(_json_body(_done(results[0])), {"keep": 1})
        self.assertEqual(_json_body(_done(results[1])), {"keep": 1})
        self.assertEqual(_json_body(_done(results[2])), {"ad-switch": False, "keep": 1})
        self.assertEqual(
            _json_body(_done(results[3])),
            {
                "login-popup": {
                    "need-login": True,
                    "login-url": "https://example.com/login",
                },
                "popup-config": {"login-url": "https://example.com/login"},
                "show-popup": True,
                "keep": 1,
            },
        )
        self.assertEqual(
            _json_body(_done(results[4])),
            {
                "book-id": "b",
                "content": "正文",
                "is-promo": False,
                "show-bottom-ad": False,
                "keep": 1,
            },
        )
        self.assertEqual(_json_body(_done(results[5])), {"chapter-id": "c", "keep": 1})
        self.assertEqual(_done(results[6]), {})


    def test_mixed_camel_hyphen_hints_trigger_cleanup_and_preserve_login(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        scenarios = [
            self._response(url, {"ad-Config": {"banner": True}, "keep": 1}),
            self._response(url, {"ad-Info-List": [{"id": 1}], "keep": 1}),
            self._response(url, {"popup-Config": {"title": "活动弹窗"}, "keep": 1}),
            self._response(url, {"show-Popup": True, "keep": 1}),
            self._response(url, {"short-Drama": {"drama-Id": "d1", "title": "短剧"}, "keep": 1}),
            self._response(
                url,
                {
                    "book-id": "b",
                    "content": "正文",
                    "bottomPromo-card": {"title": "混合推广一"},
                    "bottom-promoCard": {"title": "混合推广二"},
                    "showBottom-ad": True,
                    "in-Page-ad": {"x": 1},
                    "keep": 1,
                },
            ),
            self._response(
                url,
                {
                    "login-Popup": {
                        "need-Login": True,
                        "login-Url": "https://example.com/login",
                    },
                    "popup-Config": {"login-Url": "https://example.com/login"},
                    "show-Popup": True,
                    "ad-Config": {"x": 1},
                    "keep": 1,
                },
            ),
            self._response(
                url,
                {"book-id": "b", "content": "正文", "layout-Settings": {"fontSize": 18}, "keep": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(_json_body(_done(results[0])), {"keep": 1})
        self.assertEqual(_json_body(_done(results[1])), {"keep": 1})
        self.assertEqual(_json_body(_done(results[2])), {"keep": 1})
        self.assertEqual(_json_body(_done(results[3])), {"show-Popup": False, "keep": 1})
        self.assertEqual(_json_body(_done(results[4])), {"keep": 1})
        self.assertEqual(
            _json_body(_done(results[5])),
            {
                "book-id": "b",
                "content": "正文",
                "showBottom-ad": False,
                "keep": 1,
            },
        )
        self.assertEqual(
            _json_body(_done(results[6])),
            {
                "login-Popup": {
                    "need-Login": True,
                    "login-Url": "https://example.com/login",
                },
                "popup-Config": {"login-Url": "https://example.com/login"},
                "show-Popup": True,
                "keep": 1,
            },
        )
        self.assertEqual(_done(results[7]), {})

    def test_deeply_nested_login_popups_are_preserved_and_common_popups_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        deep_login_popup = {"content": {"actions": [{"action": "login", "label": "去登录"}]}}
        deep_popup_json = json.dumps(deep_login_popup, ensure_ascii=False)
        deep_common_popup = {"content": {"actions": [{"action": "open_page", "label": "活动弹窗"}]}}
        scenarios = [
            self._response(
                url,
                {
                    "book_id": "b",
                    "show_popup": True,
                    "popup": deep_login_popup,
                    "ad_info": {"x": 1},
                    "ad_config": {"x": 1},
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "book_id": "b",
                    "show_popup": True,
                    "popup": deep_popup_json,
                    "ad_info": {"x": 1},
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "book_id": "b",
                    "show_popup": True,
                    "popup": deep_common_popup,
                    "ad_info": {"x": 1},
                },
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {"book_id": "b", "show_popup": True, "popup": deep_login_popup},
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {"book_id": "b", "show_popup": True, "popup": deep_popup_json},
        )
        self.assertEqual(
            _json_body(_done(results[2])),
            {"book_id": "b", "show_popup": False},
        )

    def test_root_array_drama_hyphen_show_fields_and_toggle(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        preserved = [
            {"book-id": "b1", "title": "普通阅读条目", "cover-url": "https://example.com/book.jpg"},
            {"drama-id": "d4"},
            {"drama-id": "d5", "video-url": ""},
        ]
        body = [
            preserved[0],
            {"drama-id": "d1", "cover-url": "https://example.com/c.jpg"},
            {"drama-Id": "d2", "play-Url": "https://example.com/p"},
            {"drama-id": "d3", "total-episode": 80},
            preserved[1],
            preserved[2],
        ]
        scenarios = [
            self._response(url, body, argument={"clean_api": 1}),
            self._response(url, body, argument={"clean_api": 1, "drama_clean": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(_json_body(_done(results[0])), preserved)
        self.assertEqual(_done(results[1]), {})

    def test_drama_promo_objects_hyphen_show_fields_and_toggle(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "book_id": "b",
            "promo_slot": {"drama-id": "d1", "total-episode": 80},
            "slot2": {"drama-Id": "d2", "episode-cnt": 60},
            "slot3": {"drama-id": "d3", "video": "https://example.com/v.mp4"},
            "slot4": {"drama-id": "d4", "author": "作者"},
            "keep": 1,
        }
        guarded_slot = {"book-id": "b", "drama-id": "d5", "total-episode": 10}
        guarded_body = {
            "book-id": "b",
            "promo_slot": guarded_slot,
            "ad_config": {"x": 1},
            "keep": 1,
        }
        scenarios = [
            self._response(url, body, argument={"clean_api": 1}),
            self._response(url, guarded_body, argument={"clean_api": 1}),
            self._response(url, body, argument={"clean_api": 1, "drama_clean": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(_json_body(_done(results[0])), {"book_id": "b", "keep": 1})
        self.assertEqual(
            _json_body(_done(results[1])),
            {"book-id": "b", "promo_slot": guarded_slot, "keep": 1},
        )
        self.assertEqual(_done(results[2]), {})

    def test_reader_bare_promo_promotion_keys_and_login_guards(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        scenarios = [
            self._response(
                url,
                {
                    "book-id": "b",
                    "content": "正文",
                    "promo": {"title": "阅读页推广"},
                    "promotion": [{"promo-id": "p1", "title": "活动"}],
                    "keep": 1,
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "book-id": "b",
                    "content": "正文",
                    "promo": {"login-url": "https://example.com/login", "title": "登录推广"},
                    "ad-config": {"x": 1},
                    "keep": 1,
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {"promo": {"title": "普通响应"}, "promotion": [{"title": "x"}], "keep": 1},
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "book-id": "b",
                    "content": "正文",
                    "elements": [
                        {"type": "paragraph", "text": "正文一"},
                        {"type": "paragraph", "text": "正文二"},
                        {"promo": {"title": "推广条目"}, "keep": 1},
                    ],
                    "keep": 1,
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {"book-id": "b", "content": "正文", "note": "普通", "keep": 1},
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {"book-id": "b", "content": "正文", "keep": 1},
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {
                "book-id": "b",
                "content": "正文",
                "promo": {"login-url": "https://example.com/login", "title": "登录推广"},
                "keep": 1,
            },
        )
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(
            _json_body(_done(results[3])),
            {
                "book-id": "b",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "paragraph", "text": "正文二"},
                ],
                "keep": 1,
            },
        )
        self.assertEqual(_done(results[4]), {})

    def test_generic_ad_ads_keys_case_normalized_on_array_items(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        scenarios = [
            self._response(
                url,
                [
                    {"book_id": "b1", "title": "普通书"},
                    {"AD": True, "title": "大写广告条目"},
                    {"Ads": {"id": "a2"}, "title": "混合广告对象"},
                    {"AD": "placeholder", "title": "大写占位条目"},
                    {"AD": {}, "title": "大写空对象条目"},
                    {"book_id": "b2", "title": "普通书2"},
                ],
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                [
                    {"AD": True, "login_url": "https://example.com/login", "title": "登录提示广告项"},
                    {"Ads": {"id": "a2"}, "title": "普通广告项"},
                ],
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            [
                {"book_id": "b1", "title": "普通书"},
                {"AD": "placeholder", "title": "大写占位条目"},
                {"AD": {}, "title": "大写空对象条目"},
                {"book_id": "b2", "title": "普通书2"},
            ],
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            [{"AD": True, "login_url": "https://example.com/login", "title": "登录提示广告项"}],
        )

    def test_reader_dynamic_uppercase_camel_tokens_trigger_cleanup(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        scenarios = [
            self._response(
                url,
                {
                    "book_id": "b",
                    "content": "正文",
                    "contentADCard": {"title": "阅读页广告"},
                    "keep": 1,
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "book-id": "b",
                    "content": "正文",
                    "elements": [
                        {"type": "paragraph", "text": "正文一"},
                        {"type": "paragraph", "text": "正文二"},
                        {"chapterPROMOBanner": {"title": "推广"}, "keep": 1},
                    ],
                    "keep": 1,
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "book_id": "b",
                    "content": "正文",
                    "contentADCard": {
                        "login-url": "https://example.com/login",
                        "title": "登录推广",
                    },
                    "keep": 1,
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {"contentADCard": {"x": 1}, "keep": 1},
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {"book_id": "b", "content": "正文", "keep": 1},
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {
                "book-id": "b",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "paragraph", "text": "正文二"},
                ],
                "keep": 1,
            },
        )
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_camel_case_encoded_auth_paths_and_queries_are_protected(self):
        base = "https://api5-normal-lf.fqnovel.com"
        blocked = [
            f"{base}/reading/bookapi/get?isLogin=1",
            f"{base}/reading/bookapi/get?needLogin=1",
            f"{base}/reading/bookapi/get?loginUrl=https%3A%2F%2Fexample.com%2Flogin",
            f"{base}/reading/bookapi/get?authToken=abc",
            f"{base}/reading/bookapi/get?verifyCode=123",
            f"{base}/reading/bookapi/get?isNeedLogin=1",
            f"{base}/reading/bookapi/get?isNeedAuth=1",
            f"{base}/reading/bookapi/get?is%5Fneed%5Flogin=1",
            f"{base}/reading/bookapi/get?loginRequired=1",
            f"{base}/reading/bookapi/get?loginPrompt=1",
            f"{base}/reading/bookapi/get?loginToken=abc",
            f"{base}/reading/bookapi/get?login-token=abc",
            f"{base}/reading/bookapi/get?is-login=1",
            f"{base}/reading/bookapi/get?is%5Flogin=1",
            f"{base}/reading/bookapi/get?author=1&isLogin=1",
            f"{base}/reading/authInfo/config",
            f"{base}/reader/needAuth",
            f"{base}/reading/needAuthorize",
            f"{base}/reading/sms-code/check",
        ]
        allowed = [
            f"{base}/reading/bookapi/get?author=1",
            f"{base}/reading/bookapi/get?access_token=1",
            f"{base}/reading/bookapi/get?authorInfo=1",
            f"{base}/reader/author",
        ]
        scenarios = [
            self._response(url, {"book_id": "b", "ad_info": {"x": 1}}, argument={"clean_api": 1})
            for url in blocked + allowed
        ]
        results = run_script("DragonReadPure.js", scenarios)

        for url, result in zip(blocked, results[:len(blocked)]):
            self.assertEqual(_done(result), {}, url)
        for url, result in zip(allowed, results[len(blocked):]):
            self.assertEqual(_json_body(_done(result)), {"book_id": "b"}, url)

    def test_login_query_and_is_need_auth_fields_are_protected(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        scenarios = [
            self._response(
                url,
                {
                    "book_id": "b",
                    "show_popup": True,
                    "popup": {"isNeedAuth": True, "title": "登录鉴权弹窗"},
                    "ad_info": {"x": 1},
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                [
                    {"AD": True, "isNeedAuth": True, "title": "鉴权广告项"},
                    {"AD": True, "loginRequired": True, "title": "需登录广告项"},
                    {"AD": True, "isNeedLogin": True, "title": "需登录广告项二"},
                    {"AD": True, "sms-count": 1, "title": "普通广告项"},
                ],
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "book_id": "b",
                    "chapter_id": "c",
                    "content": "正文",
                    "elements": [
                        {"type": "paragraph", "text": "正文一"},
                        {
                            "type": "image_banner",
                            "isNeedAuth": True,
                            "title": "登录鉴权横幅",
                        },
                        {"type": "image_banner", "title": "普通横幅"},
                        {"type": "paragraph", "text": "正文二"},
                    ],
                },
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "show_popup": True,
                "popup": {"isNeedAuth": True, "title": "登录鉴权弹窗"},
            },
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            [
                {"AD": True, "isNeedAuth": True, "title": "鉴权广告项"},
                {"AD": True, "loginRequired": True, "title": "需登录广告项"},
                {"AD": True, "isNeedLogin": True, "title": "需登录广告项二"},
            ],
        )
        self.assertEqual(
            _json_body(_done(results[2])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "type": "image_banner",
                        "isNeedAuth": True,
                        "title": "登录鉴权横幅",
                    },
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )

    def test_hyphenated_login_hint_fields_protect_popups_items_and_reader_promos(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        popup_variants = [
            {"sms-code": "123456", "title": "短信验证码登录"},
            {"phone-number": "13800000000", "title": "手机号登录"},
            {"v-code": "1234", "title": "验证码"},
        ]
        scenarios = [
            self._response(
                url,
                {
                    "book_id": "b",
                    "show_popup": True,
                    "popup": variant,
                    "ad_info": {"x": 1},
                },
                argument={"clean_api": 1},
            )
            for variant in popup_variants
        ]
        scenarios += [
            self._response(
                url,
                [
                    {"AD": True, "sms-code": "123456", "title": "登录提示广告项"},
                    {"AD": True, "sms-count": 1, "title": "普通广告项"},
                ],
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "book_id": "b",
                    "content": "正文",
                    "contentADCard": {
                        "phone-number": "13800000000",
                        "title": "登录推广",
                    },
                    "keep": 1,
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "book_id": "b",
                    "content": "正文",
                    "contentADCard": {"sms-count": 1, "title": "普通广告"},
                    "keep": 1,
                },
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        for index, variant in enumerate(popup_variants):
            self.assertEqual(
                _json_body(_done(results[index])),
                {"book_id": "b", "show_popup": True, "popup": variant},
            )
        self.assertEqual(
            _json_body(_done(results[3])),
            [{"AD": True, "sms-code": "123456", "title": "登录提示广告项"}],
        )
        self.assertEqual(_done(results[4]), {})
        self.assertEqual(
            _json_body(_done(results[5])),
            {"book_id": "b", "content": "正文", "keep": 1},
        )

    def test_reader_invite_type_tokens_are_cleaned_without_false_positives(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "invite_card", "title": "邀请卡片"},
                {"type": "inviteCard", "title": "camel 邀请卡"},
                {"type": "bottom-invite", "title": "底部邀请"},
                {"type": "inviteGift", "title": "camel 邀请礼包"},
                {
                    "type": "invite_card",
                    "title": "登录邀请",
                    "login_url": "https://example.com/login",
                },
                {"type": "invitation", "text": "普通邀请文案"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {
            "items": [{"type": "invite_card", "title": "非阅读上下文邀请"}]
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "type": "invite_card",
                        "title": "登录邀请",
                        "login_url": "https://example.com/login",
                    },
                    {"type": "invitation", "text": "普通邀请文案"},
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_reader_bare_token_switches_and_flags_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "banner_show": True,
            "bannerShow": "1",
            "banner-enable": True,
            "bannerVisible": "1",
            "hasBanner": True,
            "isBanner": "1",
            "has-banner": True,
            "show_banner": True,
            "banner_count": 2,
            "bannerless": True,
            "keep": 1,
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"hasBanner": True, "title": "仅标记横幅推广"},
                {
                    "hasBanner": True,
                    "title": "登录标记横幅",
                    "login_url": "https://example.com/login",
                },
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {"banner_show": True, "hasBanner": True, "keep": 1}
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "banner_show": False,
                "bannerShow": "0",
                "banner-enable": False,
                "bannerVisible": "0",
                "hasBanner": False,
                "isBanner": "0",
                "has-banner": False,
                "show_banner": False,
                "banner_count": 2,
                "bannerless": True,
                "keep": 1,
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "hasBanner": True,
                        "title": "登录标记横幅",
                        "login_url": "https://example.com/login",
                    },
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_reader_welfare_and_activity_cards_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "welfare_card": {"title": "福利卡字段"},
            "activity-card": {"title": "活动卡字段"},
            "activityCard": {
                "title": "登录活动卡字段",
                "login_url": "https://example.com/login",
            },
            "keep": 1,
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "welfare_card", "title": "福利卡元素"},
                {"type": "welfareCard", "title": "camel 福利卡元素"},
                {"type": "activityCard", "title": "camel 活动卡元素"},
                {"type": "activity-card", "title": "连字符活动卡元素"},
                {"type": "activity_center", "text": "普通活动中心元素"},
                {
                    "type": "activityCard",
                    "title": "登录活动卡元素",
                    "login_url": "https://example.com/login",
                },
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {
            "welfare_card": {"title": "非阅读上下文福利卡"},
            "activityCard": {"title": "非阅读上下文活动卡"},
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "activityCard": {
                    "title": "登录活动卡字段",
                    "login_url": "https://example.com/login",
                },
                "keep": 1,
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "activity_center", "text": "普通活动中心元素"},
                    {
                        "type": "activityCard",
                        "title": "登录活动卡元素",
                        "login_url": "https://example.com/login",
                    },
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_reader_banner_compound_object_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "banner_card": {"title": "横幅卡字段"},
            "banner-card": {"title": "连字符横幅卡字段"},
            "bannerModule": {"title": "横幅模块字段"},
            "banner_box": {"title": "横幅盒字段"},
            "bannerCard": {
                "title": "登录横幅卡字段",
                "login_url": "https://example.com/login",
            },
            "banner_count": 2,
            "bannerless": True,
            "keep": 1,
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"bannerCard": {"title": "横幅卡条目"}},
                {
                    "bannerCard": {"title": "登录横幅卡条目"},
                    "login_url": "https://example.com/login",
                },
                {"type": "banner_card", "title": "横幅卡元素"},
                {"bannerless": True, "text": "普通无横幅元素"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {
            "bannerCard": {"title": "非阅读上下文横幅卡"},
            "banner_module": {"title": "非阅读上下文横幅模块"},
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "bannerCard": {
                    "title": "登录横幅卡字段",
                    "login_url": "https://example.com/login",
                },
                "banner_count": 2,
                "bannerless": True,
                "keep": 1,
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "bannerCard": {"title": "登录横幅卡条目"},
                        "login_url": "https://example.com/login",
                    },
                    {"bannerless": True, "text": "普通无横幅元素"},
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_reader_recommendation_objects_and_book_switches_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "recommendation": {"title": "推荐对象"},
            "recommendationList": [{"book_id": "r1"}],
            "recommendation_card": {"title": "推荐卡对象"},
            "recommendationCard": {
                "title": "登录推荐卡对象",
                "login_url": "https://example.com/login",
            },
            "showBookBanner": True,
            "enable-book-banner": "1",
            "book_banner_show": True,
            "book_banner_count": 2,
            "recommendation_count": 2,
            "keep": 1,
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {
                    "recommendation": {"title": "推荐对象条目"},
                    "title": "推荐条目",
                },
                {"type": "paragraph", "text": "正文二"},
                {
                    "type": "paragraph",
                    "text": "正文三",
                    "recommendation_info": "{}",
                },
                {"type": "paragraph", "text": "正文四"},
            ],
        }
        non_reader_body = {
            "recommendation": {"title": "非阅读推荐对象"},
            "showBookBanner": True,
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "recommendationCard": {
                    "title": "登录推荐卡对象",
                    "login_url": "https://example.com/login",
                },
                "showBookBanner": False,
                "enable-book-banner": "0",
                "book_banner_show": False,
                "book_banner_count": 2,
                "recommendation_count": 2,
                "keep": 1,
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "paragraph", "text": "正文二"},
                    {
                        "type": "paragraph",
                        "text": "正文三",
                        "recommendation_info": "{}",
                    },
                    {"type": "paragraph", "text": "正文四"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_reader_image_native_video_banner_objects_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "image_banner": {"title": "图片横幅字段"},
            "imageBanner": {
                "title": "登录图片横幅字段",
                "login_url": "https://example.com/login",
            },
            "native-banner": {"title": "连字符原生横幅字段"},
            "nativeBanner": {"title": "原生横幅字段"},
            "video_banner": {"title": "视频横幅字段"},
            "videoBanner": {"title": "camel 视频横幅字段"},
            "image_banner_count": 2,
            "keep": 1,
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"imageBanner": {"title": "图片横幅条目"}},
                {
                    "imageBanner": {"title": "登录图片横幅条目"},
                    "login_url": "https://example.com/login",
                },
                {"image_banner_count": 2, "text": "统计元素"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {
            "imageBanner": {"title": "非阅读图片横幅"},
            "video_banner": {"title": "非阅读视频横幅"},
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "imageBanner": {
                    "title": "登录图片横幅字段",
                    "login_url": "https://example.com/login",
                },
                "image_banner_count": 2,
                "keep": 1,
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "imageBanner": {"title": "登录图片横幅条目"},
                        "login_url": "https://example.com/login",
                    },
                    {"image_banner_count": 2, "text": "统计元素"},
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_reader_short_root_arrays_with_single_paragraph_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        short_root_array = [
            {"type": "paragraph", "text": "短章正文"},
            {"type": "bottom-promo-card", "title": "短根数组推广"},
        ]
        short_three_array = [
            {"type": "paragraph", "text": "短章正文"},
            {"type": "image_ad", "title": "短根数组广告"},
            {"type": "bottom-promo-card", "title": "短根数组推广"},
        ]
        short_login_array = [
            {"type": "paragraph", "text": "短章正文"},
            {
                "type": "bottom-promo-card",
                "title": "登录推广",
                "login_url": "https://example.com/login",
            },
        ]
        ambiguous_array = [
            {"type": "paragraph", "text": "普通正文", "is_promo": True},
            {"foo": 1},
        ]
        scenarios = [
            self._response(url, short_root_array, argument={"clean_api": 1}),
            self._response(url, short_three_array, argument={"clean_api": 1}),
            self._response(url, short_login_array, argument={"clean_api": 1}),
            self._response(url, ambiguous_array, argument={"clean_api": 1}),
            self._response(
                url, short_root_array, argument={"clean_api": 1, "reader_clean": 0}
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            [{"type": "paragraph", "text": "短章正文"}],
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            [{"type": "paragraph", "text": "短章正文"}],
        )
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})
        self.assertEqual(_done(results[4]), {})

    def test_reader_paragraph_items_with_nested_promo_fields_are_preserved(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {
                    "type": "paragraph",
                    "text": "正文二",
                    "recommendation": {"title": "段落内推荐字段"},
                },
                {
                    "type": "paragraph",
                    "text": "正文三",
                    "page_bottom_promo_card": {"title": "段落内推广卡"},
                },
                {
                    "type": "paragraph",
                    "text": "正文四",
                    "recommendationCard": {
                        "title": "段落内登录推荐",
                        "login_url": "https://example.com/login",
                    },
                },
                {
                    "type": "paragraph",
                    "text": "正文五",
                    "recommendation_info": "{}",
                },
                {
                    "type": "paragraph",
                    "text": "正文六",
                    "is_promo": True,
                },
                {
                    "title": "纯标题推广卡",
                    "page_bottom_promo_card": {"title": "整条删除推广"},
                },
            ],
        }
        non_reader_body = {
            "bookId": "b",
            "elements": [
                {
                    "type": "paragraph",
                    "text": "非阅读正文",
                    "recommendation": {"title": "非阅读段内推荐"},
                    "is_promo": True,
                }
            ],
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "paragraph", "text": "正文二"},
                    {"type": "paragraph", "text": "正文三"},
                    {
                        "type": "paragraph",
                        "text": "正文四",
                        "recommendationCard": {
                            "title": "段落内登录推荐",
                            "login_url": "https://example.com/login",
                        },
                    },
                    {
                        "type": "paragraph",
                        "text": "正文五",
                        "recommendation_info": "{}",
                    },
                    {
                        "type": "paragraph",
                        "text": "正文六",
                        "is_promo": False,
                    },
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_reader_welfare_activity_invite_compound_keys_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "activityRecommend": {"title": "活动推荐对象"},
            "welfareAdCard": {"title": "福利广告卡对象"},
            "invite_recommend_module": {"title": "邀请推荐模块"},
            "welfareRecommend": {
                "title": "登录福利推荐",
                "login_url": "https://example.com/login",
            },
            "activityRecommendShow": True,
            "welfareAdEnable": "1",
            "invitePromoFlag": True,
            "activityRecommendUrl": "https://example.com/activity",
            "invite_promo_id": "pid-1",
            "activity_center": {"title": "普通活动中心"},
            "welfare_gift": {"title": "普通福利"},
            "invite_friend": {"title": "普通邀请"},
            "keep": 1,
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"activityRecommend": {"title": "活动推荐条目"}},
                {
                    "welfareAdCard": {"title": "登录福利广告条目"},
                    "login_url": "https://example.com/login",
                },
                {
                    "type": "paragraph",
                    "text": "正文二",
                    "activityRecommend": {"title": "段内活动推荐"},
                },
                {"type": "paragraph", "text": "正文三"},
            ],
        }
        non_reader_body = {
            "activityRecommend": {"title": "非阅读活动推荐"},
            "welfareAdEnable": "1",
            "invitePromoFlag": True,
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "welfareRecommend": {
                    "title": "登录福利推荐",
                    "login_url": "https://example.com/login",
                },
                "activityRecommendShow": False,
                "welfareAdEnable": "0",
                "invitePromoFlag": False,
                "activity_center": {"title": "普通活动中心"},
                "welfare_gift": {"title": "普通福利"},
                "invite_friend": {"title": "普通邀请"},
                "keep": 1,
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "welfareAdCard": {"title": "登录福利广告条目"},
                        "login_url": "https://example.com/login",
                    },
                    {"type": "paragraph", "text": "正文二"},
                    {"type": "paragraph", "text": "正文三"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_reader_bare_promo_token_container_keys_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "recommendation_panel": {"title": "推荐面板对象"},
            "promo_box": {"title": "推广盒对象"},
            "banner_container": {"title": "横幅容器对象"},
            "recommend_widget": {"title": "推荐组件对象"},
            "promo_panel": {
                "title": "登录推广面板",
                "login_url": "https://example.com/login",
            },
            "promo_code": "ABC123",
            "recommend_reason": "因为你喜欢",
            "book_promo": {"title": "普通书籍促销"},
            "keep": 1,
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"promo_box": {"title": "推广盒条目"}},
                {
                    "recommendation_panel": {"title": "登录推荐面板条目"},
                    "login_url": "https://example.com/login",
                },
                {
                    "type": "paragraph",
                    "text": "正文二",
                    "recommendation_panel": {"title": "段内推荐面板"},
                },
                {"type": "paragraph", "text": "正文三"},
            ],
        }
        non_reader_body = {
            "recommendation_panel": {"title": "非阅读推荐面板"},
            "promo_box": {"title": "非阅读推广盒"},
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "promo_panel": {
                    "title": "登录推广面板",
                    "login_url": "https://example.com/login",
                },
                "promo_code": "ABC123",
                "recommend_reason": "因为你喜欢",
                "book_promo": {"title": "普通书籍促销"},
                "keep": 1,
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "recommendation_panel": {"title": "登录推荐面板条目"},
                        "login_url": "https://example.com/login",
                    },
                    {"type": "paragraph", "text": "正文二"},
                    {"type": "paragraph", "text": "正文三"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_reader_book_novel_prefix_flag_keys_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "bookBannerFlag": True,
            "novelBannerVisible": "1",
            "book_promo_flag": True,
            "bookBanner": {"title": "书横幅对象"},
            "book_banner_card": {"title": "书横幅卡片"},
            "novelBanner": {"title": "小说横幅对象"},
            "bookBannerUrl": "https://example.com/banner.png",
            "book_recommend_id": 123,
            "book_promo_id": 99,
            "book_promo": {"title": "书籍普通促销"},
            "book_banner_count": 2,
            "novel_bannerless": True,
            "keep": 1,
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"bookBannerFlag": True, "title": "书横幅标记条目"},
                {"bookBanner": {"title": "仅书横幅条目"}},
                {"bookBannerUrl": "https://example.com/banner.png", "title": "仅横幅链接条目"},
                {
                    "novelBannerVisible": "1",
                    "title": "登录书横幅标记条目",
                    "login_url": "https://example.com/login",
                },
                {
                    "type": "paragraph",
                    "text": "正文二",
                    "bookBannerFlag": True,
                },
                {"type": "paragraph", "text": "正文三"},
            ],
        }
        non_reader_body = {
            "bookBannerFlag": True,
            "novelBannerVisible": "1",
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "bookBannerFlag": False,
                "novelBannerVisible": "0",
                "book_promo_flag": False,
                "book_promo_id": 99,
                "book_promo": {"title": "书籍普通促销"},
                "book_banner_count": 2,
                "novel_bannerless": True,
                "keep": 1,
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "novelBannerVisible": "1",
                        "title": "登录书横幅标记条目",
                        "login_url": "https://example.com/login",
                    },
                    {
                        "type": "paragraph",
                        "text": "正文二",
                        "bookBannerFlag": False,
                    },
                    {"type": "paragraph", "text": "正文三"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_reader_bare_ad_token_container_keys_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "ad_box": {"id": "a1", "title": "广告盒"},
            "adContainer": {"id": "a2"},
            "ads_wrapper": [{"id": "a3"}],
            "advertisement_panel": "https://example.com/ad",
            "ad_slot_config": {"id": "a5"},
            "ad_count": 3,
            "bookShowBanner": True,
            "novelEnableBanner": "1",
            "login_ad_box": {
                "login_url": "https://example.com/login",
                "title": "登录广告盒",
            },
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"ad_container": {"id": "a4"}},
                {
                    "title": "登录广告容器",
                    "ad_box": {"login_url": "https://example.com/login"},
                },
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {
            "ad_box": {"id": "a1"},
            "ads_wrapper": [{"id": "a3"}],
            "bookShowBanner": True,
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "ad_count": 3,
                "bookShowBanner": False,
                "novelEnableBanner": "0",
                "login_ad_box": {
                    "login_url": "https://example.com/login",
                    "title": "登录广告盒",
                },
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "title": "登录广告容器",
                        "ad_box": {"login_url": "https://example.com/login"},
                    },
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_reader_book_novel_leading_flags_and_login_sensitive_keys(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "bookHasBanner": True,
            "novelIsPromo": "1",
            "book_has_promo": True,
            "book_banner_count": 2,
            "token_ad_box": {"id": "t1"},
            "session_banner": {"id": "s1"},
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"bookHasBanner": True, "title": "书判断标记条目"},
                {
                    "token_ad_box": {"id": "t2"},
                    "title": "登录敏感条目",
                },
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {
            "bookHasBanner": True,
            "token_ad_box": {"id": "t1"},
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "bookHasBanner": False,
                "novelIsPromo": "0",
                "book_has_promo": False,
                "book_banner_count": 2,
                "token_ad_box": {"id": "t1"},
                "session_banner": {"id": "s1"},
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "token_ad_box": {"id": "t2"},
                        "title": "登录敏感条目",
                    },
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_drama_type_only_array_items_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "short_drama_card", "title": "短剧卡片"},
                {"item_type": "short_play", "title": "短剧条目"},
                {"type": "playlet_card", "title": "短剧卡片二"},
                {"type": "short_drama_card", "title": "书内短剧", "book_id": "b"},
                {
                    "item_id": "i1",
                    "item_type": "short_play",
                    "title": "带 item_id 短剧",
                },
                {
                    "type": "short_drama_card",
                    "title": "登录短剧",
                    "login_url": "https://example.com/login",
                },
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {
            "items": [
                {"type": "short_drama_card", "title": "短剧卡片"},
                {"item_type": "short_play", "title": "短剧条目"},
            ]
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "drama_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "short_drama_card", "title": "书内短剧", "book_id": "b"},
                    {
                        "item_id": "i1",
                        "item_type": "short_play",
                        "title": "带 item_id 短剧",
                    },
                    {
                        "type": "short_drama_card",
                        "title": "登录短剧",
                        "login_url": "https://example.com/login",
                    },
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_json_body(_done(results[2])), {"items": []})

    def test_drama_objects_with_login_hints_are_preserved(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "drama_info": {
                "drama_id": "d1",
                "title": "登录短剧",
                "login_url": "https://example.com/login",
            },
            "playlet_card": {
                "type": "short_drama_card",
                "title": "需要登录短剧",
                "need_login": True,
            },
            "type_card": {
                "item_type": "short_play",
                "title": "仅类型登录短剧",
                "login_url": "https://example.com/login",
            },
            "drama_normal": {"drama_id": "d2", "title": "普通短剧", "cover": "x"},
            "playlet_normal": {"type": "short_drama_card", "title": "普通类型短剧"},
        }
        scenarios = [
            self._response(url, body, argument={"clean_api": 1}),
            self._response(
                url, body, argument={"clean_api": 1, "drama_clean": 0}
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "drama_info": {
                    "drama_id": "d1",
                    "title": "登录短剧",
                    "login_url": "https://example.com/login",
                },
                "playlet_card": {
                    "type": "short_drama_card",
                    "title": "需要登录短剧",
                    "need_login": True,
                },
                "type_card": {
                    "item_type": "short_play",
                    "title": "仅类型登录短剧",
                    "login_url": "https://example.com/login",
                },
            },
        )
        self.assertEqual(_done(results[1]), {})

    def test_video_drama_type_items_are_detected_and_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "video_drama", "title": "视频短剧"},
                {"type": "video_drama_card", "title": "视频短剧卡"},
                {"type": "video-drama", "title": "连字符视频短剧"},
                {"type": "videoDrama", "title": "驼峰视频短剧"},
                {
                    "type": "video_drama",
                    "title": "登录视频短剧",
                    "login_url": "https://example.com/login",
                },
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        scenarios = [
            self._response(url, body, argument={"clean_api": 1}),
            self._response(
                url, body, argument={"clean_api": 1, "drama_clean": 0}
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "type": "video_drama",
                        "title": "登录视频短剧",
                        "login_url": "https://example.com/login",
                    },
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})

    def test_reader_welfare_and_activity_banner_types_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "welfare_banner", "title": "福利横幅"},
                {"type": "welfareBanner", "title": "camel 福利横幅"},
                {"type": "activity_banner", "title": "活动横幅"},
                {"type": "activityBanner", "title": "camel 活动横幅"},
                {"type": "activity_center", "text": "普通活动中心元素"},
                {
                    "type": "welfare_banner",
                    "title": "登录福利横幅",
                    "login_url": "https://example.com/login",
                },
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {
            "items": [{"type": "welfare_banner", "title": "非阅读上下文福利横幅"}]
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "activity_center", "text": "普通活动中心元素"},
                    {
                        "type": "welfare_banner",
                        "title": "登录福利横幅",
                        "login_url": "https://example.com/login",
                    },
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_reader_feed_and_end_card_types_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "bottom_feed", "title": "底部推荐流"},
                {"type": "reader_feed", "title": "阅读器推荐流"},
                {"type": "end_feed", "title": "章末推荐流"},
                {"type": "end_card", "title": "章末卡片"},
                {"type": "chapter-end-card", "title": "连字符章末卡片"},
                {"type": "chapterEndModule", "title": "章末模块"},
                {"type": "content_feed", "title": "普通内容流"},
                {
                    "type": "bottom_feed",
                    "title": "登录底部推荐流",
                    "login_url": "https://example.com/login",
                },
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {
            "items": [{"type": "bottom_feed", "title": "非阅读上下文推荐流"}]
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "content_feed", "title": "普通内容流"},
                    {
                        "type": "bottom_feed",
                        "title": "登录底部推荐流",
                        "login_url": "https://example.com/login",
                    },
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_reader_more_books_and_page_bottom_books_types_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "more_books", "title": "更多书籍"},
                {"type": "moreBookList", "title": "更多书籍列表"},
                {"type": "page_bottom_books", "title": "页面底部书籍"},
                {"type": "pageBottomBook", "title": "页面底部单本"},
                {"type": "book_list", "title": "普通书籍列表"},
                {"type": "my_books", "title": "我的书籍"},
                {
                    "type": "page_bottom_books",
                    "title": "登录页面底部书籍",
                    "login_url": "https://example.com/login",
                },
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {
            "items": [{"type": "more_books", "title": "非阅读上下文更多书籍"}]
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "book_list", "title": "普通书籍列表"},
                    {"type": "my_books", "title": "我的书籍"},
                    {
                        "type": "page_bottom_books",
                        "title": "登录页面底部书籍",
                        "login_url": "https://example.com/login",
                    },
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_reader_drama_and_video_dynamic_prefix_keys_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "dramaRecommendBox": {"title": "短剧推荐框"},
            "shortPlayPromoCard": {"title": "短剧推广卡"},
            "playlet_banner": "https://example.com/p.png",
            "videoDramaBanner": {"title": "视频短剧横幅"},
            "shortDramaBannerShow": True,
            "drama_recommend_flag": True,
            "short_video_banner_count": 2,
            "drama_genre": "都市",
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"dramaRecommendBox": {"title": "条目短剧框"}},
                {
                    "shortPlayPromoCard": {
                        "title": "登录短剧",
                        "login_url": "https://example.com/login",
                    }
                },
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {"dramaRecommendBox": {"title": "非阅读短剧框"}}
        scenarios = [
            self._response(
                url, reader_body, argument={"clean_api": 1, "drama_clean": 0}
            ),
            self._response(
                url,
                reader_body,
                argument={"clean_api": 1, "drama_clean": 0, "reader_clean": 0},
            ),
            self._response(
                url, non_reader_body, argument={"clean_api": 1, "drama_clean": 0}
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "shortDramaBannerShow": False,
                "drama_recommend_flag": False,
                "short_video_banner_count": 2,
                "drama_genre": "都市",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "shortPlayPromoCard": {
                            "title": "登录短剧",
                            "login_url": "https://example.com/login",
                        }
                    },
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_reader_judgement_prefixed_status_switches_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "isBottomBannerDisplay": True,
            "isAdEnable": "1",
            "hasReaderPromoVisible": 1,
            "needBookBannerOpen": "true",
            "shouldDramaRecommendSwitch": True,
            "canPageBottomAdShow": "1",
            "willVideoPromoDisplayed": True,
            "isReaderBottomAdAllowed": True,
            "hasPromoEnable": True,
            "promoCount": 2,
            "isLoginBannerDisplay": True,
            "isTokenPromoDisplay": True,
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(
                url,
                {"isBottomBannerDisplay": True, "hasPromoEnable": True},
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "isBottomBannerDisplay": False,
                "isAdEnable": "0",
                "hasReaderPromoVisible": 0,
                "needBookBannerOpen": "false",
                "shouldDramaRecommendSwitch": False,
                "canPageBottomAdShow": "0",
                "willVideoPromoDisplayed": False,
                "isReaderBottomAdAllowed": False,
                "hasPromoEnable": False,
                "promoCount": 2,
                "isLoginBannerDisplay": True,
                "isTokenPromoDisplay": True,
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_reader_verb_prefixed_status_suffix_switches_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "showBannerFlag": True,
            "enablePromoFlag": "1",
            "displayBannerVisible": "true",
            "showBottomAdEnabled": 1,
            "enableReaderBannerDisplay": "yes",
            "showBookBannerFlag": True,
            "displayDramaRecommendSwitch": True,
            "showBannerCount": 2,
            "isLoginBannerFlag": True,
            "showTokenBannerFlag": True,
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(
                url, {"showBannerFlag": True, "enablePromoFlag": "1"},
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "showBannerFlag": False,
                "enablePromoFlag": "0",
                "displayBannerVisible": "false",
                "showBottomAdEnabled": 0,
                "enableReaderBannerDisplay": "no",
                "showBookBannerFlag": False,
                "displayDramaRecommendSwitch": False,
                "showBannerCount": 2,
                "isLoginBannerFlag": True,
                "showTokenBannerFlag": True,
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_reader_compound_card_module_dynamic_keys_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "readerDownloadCard": {"title": "下载卡片字段"},
            "showDownloadCardFlag": True,
            "readerGuideCardVisible": "1",
            "welfareCardPanel": {"title": "福利卡面板字段"},
            "showOpenAppCardFlag": True,
            "bookDownloadCard": {"title": "书下载卡片"},
            "readerDeeplinkCardUrl": "https://example.com/deeplink",
            "activityCardId": 123,
            "downloadCardCount": 2,
            "downloadConfig": {"title": "普通下载配置"},
            "download_url": "https://example.com/book.txt",
            "welfare_gift": {"title": "普通福利"},
            "invite_friend": {"title": "普通邀请"},
            "downloadCardLoginUrl": "https://example.com/login?next=/download",
            "keep": 1,
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(
                url,
                {
                    "readerDownloadCard": {"title": "非阅读下载卡片"},
                    "showDownloadCardFlag": True,
                    "activityCardId": 123,
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {"chapter_id": "c", "welfareCardPanel": {"title": "仅福利卡面板"}},
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "reader_download_card_url": "https://example.com/x",
                },
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "showDownloadCardFlag": False,
                "readerGuideCardVisible": "0",
                "showOpenAppCardFlag": False,
                "downloadCardCount": 2,
                "downloadConfig": {"title": "普通下载配置"},
                "download_url": "https://example.com/book.txt",
                "welfare_gift": {"title": "普通福利"},
                "invite_friend": {"title": "普通邀请"},
                "downloadCardLoginUrl": "https://example.com/login?next=/download",
                "keep": 1,
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_json_body(_done(results[3])), {"chapter_id": "c"})
        self.assertEqual(_json_body(_done(results[4])), {"chapter_id": "c"})

    def test_reader_plural_card_and_container_dynamic_keys_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "bannerCards": [{"title": "横幅卡数组"}],
            "promoCards": "https://example.com/promo",
            "recommendCards": [{"title": "推荐卡数组"}],
            "adCards": [{"id": "ad-1"}],
            "readerBannerPanels": {"title": "阅读器横幅面板"},
            "bottomPromoBoxes": [{"title": "底部推广盒数组"}],
            "showBannerCards": True,
            "enablePromoCards": "1",
            "downloadCards": [{"title": "下载卡数组"}],
            "guideCards": [{"title": "引导卡数组"}],
            "welfareCards": [{"title": "福利卡数组"}],
            "activityCards": [{"title": "活动卡数组"}],
            "inviteCards": [{"title": "邀请卡数组"}],
            "openAppCards": [{"title": "打开App卡数组"}],
            "deeplinkCards": [{"title": "跳转卡数组"}],
            "ctaCards": [{"title": "行动卡数组"}],
            "readerDownloadCardsUrl": "https://example.com/download-cards",
            "activityCardsId": 456,
            "readerGuideCardsFlag": True,
            "banner_count": 2,
            "downloadConfig": {"title": "普通下载配置"},
            "download_url": "https://example.com/book.txt",
            "welfare_gift": {"title": "普通福利"},
            "invite_friend": {"title": "普通邀请"},
            "downloadCardLoginUrl": "https://example.com/login?next=/download",
            "keep": 1,
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(
                url,
                {
                    "bannerCards": [{"title": "非阅读横幅卡"}],
                    "downloadCards": [{"title": "非阅读下载卡"}],
                    "showBannerCards": True,
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "readerDownloadCardsUrl": "https://example.com/download-cards",
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {"chapter_id": "c", "reader_banner_panels": {"title": "仅横幅面板"}},
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "showBannerCards": False,
                "enablePromoCards": "0",
                "readerGuideCardsFlag": False,
                "banner_count": 2,
                "downloadConfig": {"title": "普通下载配置"},
                "download_url": "https://example.com/book.txt",
                "welfare_gift": {"title": "普通福利"},
                "invite_friend": {"title": "普通邀请"},
                "downloadCardLoginUrl": "https://example.com/login?next=/download",
                "keep": 1,
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_json_body(_done(results[3])), {"chapter_id": "c"})
        self.assertEqual(_json_body(_done(results[4])), {"chapter_id": "c"})

    def test_reader_container_suffix_then_status_switch_keys_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "bannerCardsFlag": True,
            "readerDownloadCardsEnable": "1",
            "bottomPromoCardsShow": True,
            "bookBannerPanelsEnabled": "true",
            "isBannerCardsVisible": True,
            "hasActivityCardsSwitch": 1,
            "readerGuideCardsVisible": "yes",
            "bannerCardsCount": 3,
            "panelDataExtra": {"title": "普通数据"},
            "readerBannerCardsLoginFlag": True,
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(
                url,
                {"bannerCardsFlag": True, "hasActivityCardsSwitch": 1},
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "bannerCardsFlag": False,
                "readerDownloadCardsEnable": "0",
                "bottomPromoCardsShow": False,
                "bookBannerPanelsEnabled": "false",
                "isBannerCardsVisible": False,
                "hasActivityCardsSwitch": 0,
                "readerGuideCardsVisible": "no",
                "bannerCardsCount": 3,
                "panelDataExtra": {"title": "普通数据"},
                "readerBannerCardsLoginFlag": True,
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_dynamic_prefixed_popup_objects_and_switches_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "readerPopup": {"id": 1, "title": "阅读弹窗"},
            "pageDialog": {"id": 7, "title": "页面弹窗"},
            "chapterModal": '{"id": 2}',
            "bottomPopupConfig": {"id": 3},
            "readerSplashAd": {"id": 4},
            "readerFloatLayer": {"id": 5},
            "readerFloatWindow": {"id": 8},
            "welfarePopupCard": {"id": 6},
            "pageInterstitial": {"id": 9},
            "showReaderPopup": True,
            "readerPopupEnable": "1",
            "pageDialogVisible": "true",
            "isReaderPopupVisible": True,
            "chapterModalOpen": "yes",
            "readerShowPopup": "1",
            "readerConfig": {"title": "普通配置"},
            "floatValue": 1.5,
            "popupText": "普通文案",
            "readerPopupLogin": {"title": "普通字段"},
            "loginPopup": {"title": "普通字段"},
            "keep": 1,
        }
        login_body = {
            "readerPopup": {
                "title": "登录弹窗",
                "login_url": "https://example.com/login",
            },
            "pageDialog": {"title": "登录页面弹窗", "need_login": True},
            "showReaderPopup": True,
            "readerPopupEnable": "1",
            "pageDialogVisible": "true",
            "readerPopupLogin": {"title": "普通字段"},
            "loginPopup": {"title": "普通字段"},
            "keep": 1,
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(url, login_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "popup_clean": 0}
            ),
            self._response(
                url, {"readerPopup": {"id": 1}}, argument={"clean_api": 1}
            ),
            self._response(
                url,
                {"reader_popup_config": {"id": 1}},
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "showReaderPopup": False,
                "readerPopupEnable": "0",
                "pageDialogVisible": "false",
                "isReaderPopupVisible": False,
                "chapterModalOpen": "no",
                "readerShowPopup": "0",
                "readerConfig": {"title": "普通配置"},
                "floatValue": 1.5,
                "popupText": "普通文案",
                "readerPopupLogin": {"title": "普通字段"},
                "loginPopup": {"title": "普通字段"},
                "keep": 1,
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_json_body(_done(results[3])), {})
        self.assertEqual(_json_body(_done(results[4])), {})

    def test_dynamic_popup_plurals_judgement_flags_and_composite_switches_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "readerPopups": [{"id": 1, "title": "复数弹窗"}],
            "pageDialogs": {"id": 2},
            "chapterModals": '{"id": 3}',
            "readerFloatLayers": {"id": 4},
            "pageInterstitials": {"id": 5, "title": "插屏"},
            "bottomOpenScreens": {"id": 6},
            "readerSplashes": {"id": 7},
            "bookAiDramaPopup": {"id": 8},
            "bookDetailPopup": {"id": 9},
            "readerPopover": {"id": 10},
            "aiGcPopup": {"id": 11},
            "openAppPopup": {"id": 12, "title": "打开 App 弹窗"},
            "downloadAppPopup": {"id": 13, "title": "下载 App 弹窗"},
            "isReaderPopup": True,
            "hasPageDialog": "1",
            "needChapterModal": True,
            "shouldReaderSplash": "yes",
            "canPageInterstitial": 1,
            "willBottomPopup": True,
            "readerPopupShowFlag": True,
            "pageDialogConfigEnable": "1",
            "readerPopupEnableFlag": "true",
            "showReaderPopupVisible": "1",
            "isShowReaderPopup": "1",
            "showBookDetailPopup": True,
            "readerPopupsCount": 3,
            "readerConfig": {"title": "普通配置"},
            "floatValue": 1.5,
            "popupText": "普通文案",
            "keep": 1,
        }
        login_body = {
            "readerPopups": [
                {
                    "id": 1,
                    "title": "登录弹窗",
                    "login_url": "https://example.com/login",
                }
            ],
            "isReaderPopup": True,
            "hasPageDialog": "1",
            "readerPopupShowFlag": True,
            "keep": 1,
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(url, login_body, argument={"clean_api": 1}),
            self._response(
                url,
                reader_body,
                argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
            ),
            self._response(
                url,
                {"reader_popups": [{"id": 1, "title": "复数弹窗"}]},
                argument={"clean_api": 1},
            ),
            self._response(
                url, {"isReaderPopup": True}, argument={"clean_api": 1}
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "isReaderPopup": False,
                "hasPageDialog": "0",
                "needChapterModal": False,
                "shouldReaderSplash": "no",
                "canPageInterstitial": 0,
                "willBottomPopup": False,
                "readerPopupShowFlag": False,
                "pageDialogConfigEnable": "0",
                "readerPopupEnableFlag": "false",
                "showReaderPopupVisible": "0",
                "isShowReaderPopup": "0",
                "showBookDetailPopup": False,
                "readerPopupsCount": 3,
                "readerConfig": {"title": "普通配置"},
                "floatValue": 1.5,
                "popupText": "普通文案",
                "keep": 1,
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_json_body(_done(results[3])), {})
        self.assertEqual(_json_body(_done(results[4])), {"isReaderPopup": False})

    def test_ad_promo_fullscreen_prefixed_popup_and_reader_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        popup_body = {
            "adPopups": [{"id": 1, "title": "广告弹窗"}],
            "adsDialog": {"id": 2},
            "promoPopup": {"id": 3},
            "promotionModal": {"id": 4},
            "readerAdPopup": {"id": 5},
            "adSplash": {"id": 6},
            "fullScreenPopup": {"id": 7},
            "showAdPopup": True,
            "adPopupEnable": "1",
            "isAdSplash": True,
            "promoDialogVisible": "true",
            "fullScreenDialogOpen": "yes",
            "adPopupCount": 2,
            "promoText": "普通文案",
            "fullScreenMode": "normal",
            "keep": 1,
        }
        login_popup_body = {
            "adPopups": [
                {
                    "id": 1,
                    "title": "登录弹窗",
                    "login_url": "https://example.com/login",
                }
            ],
            "showAdPopup": True,
            "adPopupEnable": "1",
            "isAdSplash": True,
            "keep": 1,
        }
        fullscreen_body = {
            "chapterId": 1,
            "fullScreenAd": {"id": 1},
            "full_screen_banner": {"id": 2},
            "bottomFullScreenAdConfig": {"id": 3},
            "fullScreenAdShow": True,
            "fullScreenBannerEnable": "1",
            "fullscreenAdUrl": "https://example.com/ad",
            "fullScreenPromoId": 123,
            "fullScreenMode": "normal",
            "fullScreenAdCount": 2,
        }
        combined_body = {
            **popup_body,
            **{
                k: v
                for k, v in fullscreen_body.items()
                if k
                not in {
                    "fullScreenMode",
                    "chapterId",
                    "fullScreenAd",
                    "fullScreenAdShow",
                }
            },
            "chapterId": 1,
        }
        scenarios = [
            self._response(url, popup_body, argument={"clean_api": 1}),
            self._response(url, login_popup_body, argument={"clean_api": 1}),
            self._response(url, fullscreen_body, argument={"clean_api": 1}),
            self._response(
                url,
                combined_body,
                argument={"clean_api": 1, "popup_clean": 0, "reader_clean": 0},
            ),
            self._response(
                url,
                {"adPopups": [{"id": 1, "title": "广告弹窗"}]},
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "showAdPopup": False,
                "adPopupEnable": "0",
                "isAdSplash": False,
                "promoDialogVisible": "false",
                "fullScreenDialogOpen": "no",
                "adPopupCount": 2,
                "promoText": "普通文案",
                "fullScreenMode": "normal",
                "keep": 1,
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(
            _json_body(_done(results[2])),
            {
                "chapterId": 1,
                "fullScreenAdShow": False,
                "fullScreenBannerEnable": "0",
                "fullScreenMode": "normal",
                "fullScreenAdCount": 2,
            },
        )
        self.assertEqual(_done(results[3]), {})
        self.assertEqual(_json_body(_done(results[4])), {})

    def test_generic_fullscreen_ad_keys_are_cleaned_without_login_side_effects(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        generic_body = {
            "fullScreenAd": {"id": 1, "title": "全屏广告"},
            "fullScreenAdConfig": {"id": 2},
            "fullscreenAds": [{"id": 3}],
            "full_screen_ad_info": {"id": 4},
            "fullScreenAdCard": {"id": 5},
            "fullScreenAdShow": True,
            "fullScreenAdEnable": "1",
            "fullScreenAdEnabled": "true",
            "fullScreenAdSwitch": True,
            "fullScreenAdVisible": "true",
            "fullScreenAdFlag": "1",
            "fullScreenAdOpen": "yes",
            "fullScreenAdLoaded": 1,
            "fullScreenAdAvailable": "1",
            "isFullScreenAd": True,
            "has_fullscreen_ad": "yes",
            "needFullScreenAd": True,
            "showFullScreenAd": "1",
            "enableFullScreenAd": True,
            "fullScreenAdCount": 2,
            "fullScreenMode": "normal",
            "keep": 1,
        }
        login_body = {
            "fullScreenAd": {
                "id": 1,
                "title": "登录弹窗",
                "login_url": "https://example.com/login",
                "need_login": True,
            },
            "fullScreenAdLoginUrl": "https://example.com/login",
            "keep": 1,
        }
        scenarios = [
            self._response(url, generic_body, argument={"clean_api": 1}),
            self._response(url, login_body, argument={"clean_api": 1}),
            self._response(
                url, {"fullScreenAd": {"id": 1}}, argument={"clean_api": 1}
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "fullScreenAdShow": False,
                "fullScreenAdEnable": "0",
                "fullScreenAdEnabled": "false",
                "fullScreenAdSwitch": False,
                "fullScreenAdVisible": "false",
                "fullScreenAdFlag": "0",
                "fullScreenAdOpen": "no",
                "fullScreenAdLoaded": 0,
                "fullScreenAdAvailable": "0",
                "isFullScreenAd": False,
                "has_fullscreen_ad": "no",
                "needFullScreenAd": False,
                "showFullScreenAd": "0",
                "enableFullScreenAd": False,
                "fullScreenAdCount": 2,
                "fullScreenMode": "normal",
                "keep": 1,
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_json_body(_done(results[2])), {})

    def test_fullscreen_ad_switches_are_protected_when_login_prompt_present(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        login_body = {
            "fullScreenAd": {
                "id": 1,
                "title": "登录弹窗",
                "login_url": "https://example.com/login",
                "need_login": True,
            },
            "fullScreenAdShow": True,
            "fullScreenAdEnable": "1",
            "isFullScreenAd": True,
            "showFullScreenAd": "1",
            "fullScreenAdSwitch": True,
            "fullScreenAdCount": 2,
            "keep": 1,
        }
        control_body = {
            "fullScreenAd": {"id": 1, "title": "全屏广告"},
            "fullScreenAdShow": True,
            "fullScreenAdEnable": "1",
        }
        scenarios = [
            self._response(url, login_body, argument={"clean_api": 1}),
            self._response(
                url, login_body, argument={"clean_api": 1, "popup_clean": 0}
            ),
            self._response(url, control_body, argument={"clean_api": 1}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(_done(results[0]), {})
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(
            _json_body(_done(results[2])),
            {"fullScreenAdShow": False, "fullScreenAdEnable": "0"},
        )

    def test_fullscreen_ad_dynamic_containers_and_switches_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "fullScreenAdData": {"id": 1},
            "fullscreenAdModule": {"id": 2},
            "fullScreenAdsList": {"id": 3},
            "fullScreenAdDisplay": "true",
            "fullScreenAdAllowed": "1",
            "fullScreenAdToggle": True,
            "shouldFullScreenAd": True,
            "canFullScreenAd": "1",
            "mustFullScreenAd": "yes",
            "willFullScreenAd": True,
            "fullScreenAdShowFlag": True,
            "showFullScreenAdVisible": "true",
            "needFullScreenAd": True,
            "fullScreenAdCount": 2,
            "fullScreenMode": "normal",
            "keep": 1,
        }
        login_body = {
            "fullScreenAd": {
                "title": "登录弹窗",
                "login_url": "https://example.com/login",
            },
            "shouldFullScreenAd": True,
            "willFullScreenAd": "1",
            "keep": 1,
        }
        scenarios = [
            self._response(url, body, argument={"clean_api": 1}),
            self._response(url, login_body, argument={"clean_api": 1}),
            self._response(
                url, {"fullScreenAdData": {"id": 1}}, argument={"clean_api": 1}
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "fullScreenAdDisplay": "false",
                "fullScreenAdAllowed": "0",
                "fullScreenAdToggle": False,
                "shouldFullScreenAd": False,
                "canFullScreenAd": "0",
                "mustFullScreenAd": "no",
                "willFullScreenAd": False,
                "fullScreenAdShowFlag": False,
                "showFullScreenAdVisible": "false",
                "needFullScreenAd": False,
                "fullScreenAdCount": 2,
                "fullScreenMode": "normal",
                "keep": 1,
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_json_body(_done(results[2])), {})

    def test_page_between_transition_previous_and_interstitial_keys_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        object_keys = [
            "betweenPageAd",
            "pageBetweenAd",
            "between_pages_ad",
            "interPageAd",
            "midPageAd",
            "middlePageAd",
            "pageTransitionAd",
            "pageFlipAd",
            "previousPageAd",
            "prevPageAd",
            "pageOverlayAd",
            "insertPageAd",
            "pageTurnInterstitial",
        ]
        body = {"chapterId": "1", "chapterContent": "keep"}
        for key in object_keys:
            body[key] = {"adId": "ad-1"}
        body.update(
            {
                "showBetweenPageAd": True,
                "pageTransitionAdFlag": "1",
                "previousPageAdShow": "yes",
                "pageTurnInterstitialEnable": "true",
                "ordinaryPageCount": 3,
            }
        )
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "keep",
                "showBetweenPageAd": False,
                "pageTransitionAdFlag": "0",
                "previousPageAdShow": "no",
                "pageTurnInterstitialEnable": "false",
                "ordinaryPageCount": 3,
            },
        )

    def test_reader_ad_metadata_suffixes_and_compound_status_switches(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "keep",
            "pageAdPosition": {"slot": 1},
            "pageAdTag": {"tag": "x"},
            "pageAdLabel": {"label": "x"},
            "pageAdStyle": {"style": "x"},
            "pageAdTrace": {"trace": "x"},
            "pageAdEvent": {"event": "x"},
            "adFullScreen": {"id": 1},
            "pageDownloadCardPosition": {"slot": 2},
            "fullScreenAdIsShow": True,
            "fullScreenAdIsEnable": "1",
            "fullScreenAdIsOpen": "true",
            "betweenPageAdIsShow": True,
            "betweenPageAdShowFlag": "yes",
            "pageTurnAdIsShow": "1",
            "showFullScreenAdIsShow": "1",
            "pageTurnInterstitialIsShow": True,
            "readerInterstitialIsShow": "true",
            "ordinaryPosition": 2,
        }
        non_reader = {
            "isShowFullScreenAd": True,
            "fullScreenAdIsShow": "1",
            "showFullScreenAdIsShow": True,
            "adFullScreenIsShow": "true",
            "adFullScreen": {"id": 1},
            "fullScreenAdPosition": {"slot": 1},
            "keep": 1,
        }
        reader_only = {
            "chapterId": "2",
            "chapterContent": "keep",
            "pageTurnInterstitialIsShow": "1",
            "readerInterstitialIsOpen": True,
            "lastPageInterstitialIsEnable": "yes",
        }
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(url, body, argument={"clean_api": 1}),
                self._response(url, non_reader, argument={"clean_api": 1, "reader_clean": 0}),
                self._response(url, reader_only, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0}),
            ],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "keep",
                "fullScreenAdIsShow": False,
                "fullScreenAdIsEnable": "0",
                "fullScreenAdIsOpen": "false",
                "betweenPageAdIsShow": False,
                "betweenPageAdShowFlag": "no",
                "pageTurnAdIsShow": "0",
                "showFullScreenAdIsShow": "0",
                "pageTurnInterstitialIsShow": False,
                "readerInterstitialIsShow": "false",
                "ordinaryPosition": 2,
            },
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {
                "isShowFullScreenAd": False,
                "fullScreenAdIsShow": "0",
                "showFullScreenAdIsShow": False,
                "adFullScreenIsShow": "false",
                "keep": 1,
            },
        )
        self.assertEqual(
            _json_body(_done(results[2])),
            {
                "chapterId": "2",
                "chapterContent": "keep",
                "pageTurnInterstitialIsShow": "0",
                "readerInterstitialIsOpen": False,
                "lastPageInterstitialIsEnable": "no",
            },
        )

    def test_reader_interstitial_verb_switches_and_placement_metadata_suffixes(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "keep",
            "book_id": "b1",
            "pageTurnInterstitialExposureId": {"id": "e1"},
            "pageAdPlacement": {"slot": 1},
            "pageAdPlacementId": "p1",
            "pageAdScene": {"scene": "read"},
            "pageAdSceneId": "s1",
            "pageAdType": "banner",
            "pageAdIndex": 1,
            "pageAdPositionId": 9,
            "pageAdCreativeId": "c1",
            "fullScreenAdPlacement": {"slot": 1},
            "isShowPageTurnInterstitial": "1",
            "showPageTurnInterstitial": "1",
            "showPageTurnInterstitialFlag": True,
            "shouldShowPageTurnInterstitial": "1",
            "isNeedShowReaderInterstitial": "true",
            "enableReaderInterstitial": "1",
            "showReaderInterstitial": True,
            "isShowOpenScreen": "1",
            "showOpenScreen": "1",
            "showOpenScreenFlag": "1",
            "isReaderInterstitial": "1",
            "hasPageTurnInterstitial": True,
            "isLoginAdShow": True,
            "openScreenTime": 3,
            "interstitialCount": 2,
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "keep",
                "book_id": "b1",
                "pageAdIndex": 0,
                "isShowPageTurnInterstitial": "0",
                "showPageTurnInterstitial": "0",
                "showPageTurnInterstitialFlag": False,
                "shouldShowPageTurnInterstitial": "0",
                "isNeedShowReaderInterstitial": "false",
                "enableReaderInterstitial": "0",
                "showReaderInterstitial": False,
                "isShowOpenScreen": "0",
                "showOpenScreen": "0",
                "showOpenScreenFlag": "0",
                "isReaderInterstitial": "0",
                "hasPageTurnInterstitial": False,
                "isLoginAdShow": True,
                "openScreenTime": 3,
                "interstitialCount": 2,
            },
        )

    def test_reader_descriptive_metadata_suffixes_and_extra_only_elements_are_removed(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "pageAdTitle": "广告标题",
            "pageAdDesc": "广告描述",
            "pageAdStrategy": {"strategy": "s"},
            "pageAdExpireTime": 123,
            "pageAdDuration": 5,
            "pageAdJumpType": "deeplink",
            "pageAdButtonText": "立即下载",
            "fullScreenAdExpireTime": 456,
            "pageTitle": "正常标题",
            "ordinaryTime": 5,
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "paragraph", "text": "正文二"},
                {"pageAdPlacement": {"slot": 1}, "title": "推广卡片"},
                {"pageTurnInterstitialExposureId": {"id": "e"}, "title": "插屏卡片"},
                {"pageAdTitle": "卡片广告标题", "title": "推广卡片二"},
                {"pageAdStrategy": {"strategy": "s"}, "title": "策略卡片"},
                {"type": "paragraph", "text": "正文三", "pageAdTitle": "段落广告标题"},
            ],
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "pageAdExpireTime": 0,
                "pageAdDuration": 0,
                "fullScreenAdExpireTime": 0,
                "pageTitle": "正常标题",
                "ordinaryTime": 5,
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "paragraph", "text": "正文二"},
                    {"type": "paragraph", "text": "正文三"},
                ],
            },
        )

    def test_reader_open_screen_only_payload_passes_prescan_without_popup_clean(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "keep",
            "openScreenIsShow": "1",
            "showOpenScreen": "1",
            "pageOpenScreenFlag": "1",
            "pageOpenScreenPosition": {"slot": 1},
            "isLoginOpenScreen": True,
            "openScreenTime": 3,
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "keep",
                "openScreenIsShow": "0",
                "showOpenScreen": "0",
                "pageOpenScreenFlag": "0",
                "isLoginOpenScreen": True,
                "openScreenTime": 3,
            },
        )

    def test_reader_camel_case_subtitle_metadata_is_removed(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "pageAdSubTitle": "广告副标题",
            "pageTurnInterstitialSubTitle": {"text": "插屏副标题"},
            "fullScreenAdSubTitle": "全屏副标题",
            "fullScreenAdSubtitle": "全屏副标题二",
            "pageSubTitle": "正常副标题",
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "pageSubTitle": "正常副标题",
            },
        )

    def test_flat_login_popup_switches_are_protected_without_blocking_reader_content(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        scenarios = [
            self._response(
                url,
                {"book_id": "b", "show_popup": True, "title": "请登录后继续阅读", "ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {"book_id": "b", "popup_enable": True, "desc": "登录后可同步阅读进度", "ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {"book_id": "b", "fullScreenAdShow": True, "title": "登录后领取奖励", "ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {"chapterId": "1", "chapterContent": "请登录后继续阅读", "show_popup": True, "ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {"book_id": "b", "show_popup": True, "popup": {"id": 1}, "ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)
        self.assertEqual(
            _json_body(_done(results[0])),
            {"book_id": "b", "show_popup": True, "title": "请登录后继续阅读"},
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {"book_id": "b", "popup_enable": True, "desc": "登录后可同步阅读进度"},
        )
        self.assertEqual(
            _json_body(_done(results[2])),
            {"book_id": "b", "fullScreenAdShow": True, "title": "登录后领取奖励"},
        )
        self.assertEqual(
            _json_body(_done(results[3])),
            {"chapterId": "1", "chapterContent": "请登录后继续阅读", "show_popup": False},
        )
        self.assertEqual(_json_body(_done(results[4])), {"book_id": "b", "show_popup": False})

    def test_reader_fullscreen_ad_switches_are_preserved_for_login_hint(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        login_ad = {"login_url": "https://example.com/login", "title": "登录后领取奖励"}
        protected_body = {
            "chapterId": "1",
            "content": "正文",
            "showFullScreenAd": "1",
            "fullScreenAdEnable": True,
            "adFullScreenShow": "1",
            "fullScreenAdShow": "1",
            "fullScreenAd": login_ad,
            "ad_info": {"x": 1},
        }
        normal_body = {
            "chapterId": "1",
            "content": "正文",
            "showFullScreenAd": "1",
            "fullScreenAd": {"title": "开屏广告"},
            "ad_info": {"x": 1},
        }
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(url, protected_body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0}),
                self._response(url, protected_body, argument={"clean_api": 1, "popup_clean": 1}),
                self._response(url, normal_body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0}),
            ],
        )
        expected = {
            "chapterId": "1",
            "content": "正文",
            "showFullScreenAd": "1",
            "fullScreenAdEnable": True,
            "adFullScreenShow": "1",
            "fullScreenAdShow": "1",
            "fullScreenAd": login_ad,
        }
        self.assertEqual(_json_body(_done(results[0])), expected)
        self.assertEqual(_json_body(_done(results[1])), expected)
        self.assertEqual(
            _json_body(_done(results[2])),
            {"chapterId": "1", "content": "正文", "showFullScreenAd": "0"},
        )

    def test_reader_related_books_and_guide_switches_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "isReaderRelatedBook": "1",
            "readerRelatedBookVisible": "1",
            "sameAuthorBooksFlag": "1",
            "showGuessLike": "1",
            "moreBooksShow": "1",
            "isShowRelatedBook": True,
            "pageBottomBooksFlag": "1",
            "readerDownloadShow": "1",
            "readerGuideEnable": "1",
            "bookRelatedBookShow": "1",
            "hotRecommendShow": "1",
            "readerRelatedBook": {"id": 1},
            "moreBooks": {"id": 1},
            "guessLike": {"id": 1},
            "pageBottomBooks": {"id": 1},
            "book_list": ["保留书籍"],
            "author": "正常作者",
            "category": "正常分类",
            "downloadConfig": {"x": 1},
            "guideConfig": {"x": 1},
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "isReaderRelatedBook": "0",
                "readerRelatedBookVisible": "0",
                "sameAuthorBooksFlag": "0",
                "showGuessLike": "0",
                "moreBooksShow": "0",
                "isShowRelatedBook": False,
                "pageBottomBooksFlag": "0",
                "readerDownloadShow": "0",
                "readerGuideEnable": "0",
                "bookRelatedBookShow": "0",
                "hotRecommendShow": "0",
                "book_list": ["保留书籍"],
                "author": "正常作者",
                "category": "正常分类",
                "downloadConfig": {"x": 1},
                "guideConfig": {"x": 1},
            },
        )

    def test_reader_feed_end_card_and_module_switches_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "guessYouLikeShow": "1",
            "guessYouLike": {"id": 1},
            "bottomFeedShow": "1",
            "readerFeedVisible": "1",
            "endCardFlag": "1",
            "chapterEndCardEnable": True,
            "chapterEndModuleShow": "1",
            "bottomModuleShow": "1",
            "bottomModule": {"id": 1},
            "endCard": {"id": 1},
            "content_feed": ["保留"],
            "cardShow": "1",
            "moduleShow": "1",
            "feedShow": "1",
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "guessYouLikeShow": "0",
                "bottomFeedShow": "0",
                "readerFeedVisible": "0",
                "endCardFlag": "0",
                "chapterEndCardEnable": False,
                "chapterEndModuleShow": "0",
                "bottomModuleShow": "0",
                "content_feed": ["保留"],
                "cardShow": "1",
                "moduleShow": "1",
                "feedShow": "1",
            },
        )

    def test_flat_login_popup_reader_switches_are_protected_when_popup_clean_off(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        switches = {
            "openScreenShow": True,
            "openScreenIsShow": True,
            "showOpenScreenFlag": True,
            "interstitialShow": True,
            "insertScreenShow": True,
        }
        login_body = {
            "chapterId": "1",
            "chapterContent": "正文",
            **switches,
            "title": "请先登录",
        }
        normal_body = {
            "chapterId": "1",
            "chapterContent": "正文",
            **switches,
            "title": "活动提示",
        }
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(url, login_body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0}),
                self._response(url, login_body, argument={"clean_api": 1, "popup_clean": 1, "drama_clean": 0}),
                self._response(url, normal_body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0}),
            ],
        )
        for result in results[:2]:
            done = _done(result)
            if "body" in done:
                self.assertEqual(_json_body(done), login_body)
            else:
                self.assertEqual(done, {})
        self.assertEqual(
            _json_body(_done(results[2])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "openScreenShow": False,
                "openScreenIsShow": False,
                "showOpenScreenFlag": False,
                "interstitialShow": False,
                "insertScreenShow": False,
                "title": "活动提示",
            },
        )

    def test_reader_ad_close_and_confirm_metadata_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "pageAdCloseButton": "关闭",
            "pageAdCloseButtonText": "关闭",
            "pageAdConfirmButtonText": "确认",
            "pageTurnInterstitialCloseButton": "跳过",
            "readerPromoCancelText": "取消",
            "fullScreenAdCloseButton": "关闭",
            "bannerConfirmButton": "确认",
            "closeButton": "保留普通关闭按钮",
            "pageCloseButton": "保留页面关闭按钮",
            "confirmText": "保留普通确认文案",
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "closeButton": "保留普通关闭按钮",
                "pageCloseButton": "保留页面关闭按钮",
                "confirmText": "保留普通确认文案",
            },
        )


    def test_flat_login_popup_login_key_names_are_protected(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        login_body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "showPopup": True,
            "openScreenShow": True,
            "popupEnable": True,
            "showDialog": True,
            "fullScreenAdShow": True,
            "loginTitle": "立即开启",
        }
        passport_body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "popupEnable": True,
            "passportInfo": {"visible": True},
        }
        normal_body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "ordinaryTitle": "普通活动",
            "showPopup": True,
            "openScreenShow": True,
            "popupEnable": True,
            "showDialog": True,
            "fullScreenAdShow": True,
        }
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(url, login_body, argument={"clean_api": 1, "popup_clean": 1, "drama_clean": 0}),
                self._response(url, passport_body, argument={"clean_api": 1, "popup_clean": 1, "drama_clean": 0}),
                self._response(url, normal_body, argument={"clean_api": 1, "popup_clean": 1, "drama_clean": 0}),
            ],
        )
        for result, expected in zip(results[:2], [login_body, passport_body]):
            done = _done(result)
            if "body" in done:
                self.assertEqual(_json_body(done), expected)
            else:
                self.assertEqual(done, {})
        self.assertEqual(
            _json_body(_done(results[2])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "ordinaryTitle": "普通活动",
                "showPopup": False,
                "openScreenShow": False,
                "popupEnable": False,
                "showDialog": False,
                "fullScreenAdShow": False,
            },
        )


    def test_reader_ad_app_and_click_report_metadata_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "pageAdAppName": "应用",
            "pageAdPackageName": "com.app",
            "pageAdDeveloperName": "开发者",
            "pageAdClickArea": "按钮",
            "pageAdClickType": "deeplink",
            "pageAdReportType": "exposure",
            "pageAdCloseMode": "auto",
            "pageAdLandingType": "deeplink",
            "pageAdRiskType": "low",
            "pageAdMode": "normal",
            "pageAdRawData": {"x": 1},
            "pageAdExposureCount": 3,
            "pageAdShowCount": 2,
            "pageAdCount": 2,
            "appName": "普通应用名",
            "packageInfo": {"x": 1},
            "pageMode": "阅读模式",
            "clickType": "normal",
            "closeMode": "manual",
            "readerTitle": "正常标题",
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "pageAdExposureCount": 3,
                "pageAdShowCount": 2,
                "pageAdCount": 2,
                "appName": "普通应用名",
                "packageInfo": {"x": 1},
                "pageMode": "阅读模式",
                "clickType": "normal",
                "closeMode": "manual",
                "readerTitle": "正常标题",
            },
        )


    def test_flat_login_popup_login_state_keys_are_protected(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        login_body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "showPopup": True,
            "popupEnable": True,
            "needLogin": True,
            "isNeedLogin": True,
            "title": "继续",
        }
        reader_login_body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "openScreenShow": True,
            "fullScreenAdShow": True,
            "needAuth": True,
            "loginRequired": True,
            "title": "继续",
        }
        normal_body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "ordinaryFlag": True,
            "showPopup": True,
            "title": "继续",
        }
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(url, login_body, argument={"clean_api": 1, "popup_clean": 1, "drama_clean": 0}),
                self._response(url, reader_login_body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0}),
                self._response(url, normal_body, argument={"clean_api": 1, "popup_clean": 1, "drama_clean": 0}),
            ],
        )
        for result, expected in zip(results[:2], [login_body, reader_login_body]):
            done = _done(result)
            if "body" in done:
                self.assertEqual(_json_body(done), expected)
            else:
                self.assertEqual(done, {})
        self.assertEqual(
            _json_body(_done(results[2])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "ordinaryFlag": True,
                "showPopup": False,
                "title": "继续",
            },
        )

    def test_reader_page_interval_and_break_ad_prefixes_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "pageIntervalAd": {"id": 1},
            "pageIntervalAdShow": "1",
            "pageBreakAd": {"id": 1},
            "pageBreakAdShow": "1",
            "pageGapAd": {"id": 1},
            "gapAd": {"id": 1},
            "separatorAd": {"id": 1},
            "skipPageAd": {"id": 1},
            "chapterBreakBanner": {"id": 1},
            "chapterBreakBannerShow": "1",
            "gapConfig": {"x": 1},
            "breakPoint": 3,
            "skipConfig": {"x": 1},
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "pageIntervalAdShow": "0",
                "pageBreakAdShow": "0",
                "chapterBreakBannerShow": "0",
                "gapConfig": {"x": 1},
                "breakPoint": 3,
                "skipConfig": {"x": 1},
            },
        )

    def test_reader_page_interval_prefix_resources_and_promo_ids_are_deleted(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "pageIntervalAdImageUrl": "https://x/1.png",
            "pageBreakAdBannerUrl": "https://x/2.png",
            "gapAdDeeplinkUrl": "https://x/3",
            "skipPageAdIconUrl": "https://x/4.png",
            "separatorAdCover": "https://x/5.png",
            "pageGapAdJumpUrl": "https://x/6",
            "chapterBreakBannerImage": "https://x/7.png",
            "pageIntervalPromoId": 123,
            "gapAdId": 456,
            "pageBreakAdSlotId": 789,
            "isGapAd": True,
            "gapAdShow": True,
            "gapImageUrl": "https://x/normal.png",
            "pageBreakPoint": 2,
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "isGapAd": False,
                "gapAdShow": False,
                "gapImageUrl": "https://x/normal.png",
                "pageBreakPoint": 2,
            },
        )

    def test_flat_login_popup_button_and_action_clue_keys_are_protected(self):
        url = "https://api5-normal-lf.fqnovel.com/api/launch/config"
        login_fields = {
            "loginBtn": "WeChat",
            "loginBtnText": "WeChat",
            "loginButtonLabel": "WeChat",
            "loginAction": "wechat",
            "loginMethod": "phone",
            "loginIcon": "https://x/i.png",
            "loginAgreementUrl": "https://x/agreement",
        }
        for key, value in login_fields.items():
            body = {"showPopup": True, "popupTitle": "欢迎", key: value}
            results = run_script(
                "DragonReadPure.js",
                [self._response(url, body, argument={"popup_clean": 1, "reader_clean": 0, "drama_clean": 0})],
            )
            done = _done(results[0])
            self.assertEqual(_json_body(done) if "body" in done else body, body, key)
        ordinary = {"showPopup": True, "title": "活动", "buttonLabel": "立即参与"}
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, ordinary, argument={"popup_clean": 1, "reader_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(_json_body(_done(results[0])), {"showPopup": False, "title": "活动", "buttonLabel": "立即参与"})

    def test_page_interval_and_break_popup_prefixes_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/api/launch/config"
        body = {
            "gapPopup": {"title": "活动"},
            "pageBreakPopup": {"title": "活动"},
            "pageIntervalPopup": {"title": "活动"},
            "skipDialog": {"title": "活动"},
            "separatorModal": {"title": "活动"},
            "gapAdPopup": {"title": "活动"},
            "pageGapPopupShow": True,
            "showGapPopup": True,
            "isGapPopupVisible": True,
            "gapPopupEnable": True,
            "gapConfig": {"a": 1},
            "breakPoint": 2,
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"popup_clean": 1, "reader_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "pageGapPopupShow": False,
                "showGapPopup": False,
                "isGapPopupVisible": False,
                "gapPopupEnable": False,
                "gapConfig": {"a": 1},
                "breakPoint": 2,
            },
        )
        login_body = {"gapPopup": {"loginTitle": "WeChat", "loginBtn": "WeChat"}}
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, login_body, argument={"popup_clean": 1, "reader_clean": 0, "drama_clean": 0})],
        )
        done = _done(results[0])
        self.assertEqual(_json_body(done) if "body" in done else login_body, login_body)

    def test_reader_first_last_hot_and_interstitial_prefix_resources_and_ids_are_deleted(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "lastPageAdImageUrl": "https://x/1.png",
            "firstPageAdImageUrl": "https://x/2.png",
            "startPageAdImageUrl": "https://x/3.png",
            "beginPageAdImageUrl": "https://x/4.png",
            "finalPageAdImageUrl": "https://x/5.png",
            "hotRecommendImageUrl": "https://x/6.png",
            "interstitialAdImageUrl": "https://x/7.png",
            "lastPageAdId": 1,
            "firstPagePromoId": 2,
            "finalAdId": 3,
            "hotRecommendId": 4,
            "interstitialAdId": 5,
            "interstitialAdShow": True,
            "lastPageAdShow": True,
            "hotRecommendShow": True,
            "lastReadPage": 2,
            "hotSearch": 2,
            "finalScore": 2,
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "interstitialAdShow": False,
                "lastPageAdShow": False,
                "hotRecommendShow": False,
                "lastReadPage": 2,
                "hotSearch": 2,
                "finalScore": 2,
            },
        )

    def test_reader_recommend_card_resources_and_numeric_ids_are_deleted(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "guessYouLikeImageUrl": "https://x/1.png",
            "youMayLikeImageUrl": "https://x/2.png",
            "moreBooksImageUrl": "https://x/3.png",
            "relatedBooksImageUrl": "https://x/4.png",
            "similarBooksCover": "https://x/5.png",
            "sameAuthorAvatar": "https://x/6.png",
            "bottomFeedImageUrl": "https://x/7.png",
            "endCardImageUrl": "https://x/8.png",
            "chapterEndCardImageUrl": "https://x/9.png",
            "readerDownloadImageUrl": "https://x/10.png",
            "readerGuideImageUrl": "https://x/11.png",
            "guessYouLikeId": 1,
            "moreBooksId": 2,
            "relatedBooksId": 3,
            "endCardId": 4,
            "chapterEndCardId": 5,
            "similarBooksId": 6,
            "bookCover": "https://x/book.png",
            "authorAvatar": "https://x/author.png",
            "coverUrl": "https://x/cover.png",
            "bookName": "平凡的世界",
            "authorName": "路遥",
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "bookCover": "https://x/book.png",
                "authorAvatar": "https://x/author.png",
                "coverUrl": "https://x/cover.png",
                "bookName": "平凡的世界",
                "authorName": "路遥",
            },
        )

    def test_reader_card_elements_with_dynamic_promo_switch_flags_are_deleted(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文"},
                {"type": "paragraph", "text": "正文"},
                {"type": "card", "guessYouLikeShow": True, "title": "猜你喜欢"},
                {"type": "card", "moreBooksShow": True, "title": "更多书籍"},
                {"type": "card", "relatedBooksFlag": True, "title": "相关推荐"},
                {"type": "card", "bottomFeedShow": True, "title": "底部推荐"},
                {"type": "card", "endCardShow": True, "title": "章末卡片"},
                {"type": "card", "cardShow": True, "title": "活动"},
            ],
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文"},
                    {"type": "paragraph", "text": "正文"},
                    {"type": "card", "cardShow": True, "title": "活动"},
                ],
            },
        )

    def test_reader_card_elements_with_ad_config_objects_are_deleted(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文"},
                {"type": "paragraph", "text": "正文"},
                {"type": "card", "adParams": {"x": 1}, "title": "广告"},
                {"type": "card", "adMeta": {"x": 1}, "title": "广告"},
                {"type": "card", "adJson": {"x": 1}, "title": "广告"},
                {"type": "card", "adConfig": {"x": 1}, "title": "广告"},
                {"type": "card", "adParams": {}, "title": "空配置"},
                {"type": "paragraph", "text": "正文三", "adParams": {"x": 1}},
                {"type": "card", "cardShow": True, "title": "活动"},
            ],
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文"},
                    {"type": "paragraph", "text": "正文"},
                    {"type": "card", "adParams": {}, "title": "空配置"},
                    {"type": "paragraph", "text": "正文三"},
                    {"type": "card", "cardShow": True, "title": "活动"},
                ],
            },
        )

    def test_ai_interactive_drama_popups_cards_switches_and_login_hints(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "ai_drama_popup": {"ai_drama_id": "ad1", "title": "AI互动剧", "cover": "x"},
            "aiInteractiveDramaPopup": {"title": "AI真人互动剧", "cover": "y"},
            "ai_real_interactive_drama_popup": {"title": "AI真人互动剧弹窗", "cover": "y2"},
            "short_ai_drama_card": {"title": "AI短剧卡片", "cover": "y3"},
            "interactive_drama_guide": {"title": "互动剧引导", "cover": "z"},
            "ai_recommend_popup": {"title": "AI 推荐弹窗"},
            "ai_story_show": True,
            "real_ai_drama_show": True,
            "show_ai_drama_popup": True,
            "enable_ai_interactive_drama": True,
            "reader_config": {
                "ai_drama_popup_enabled": True,
                "reading_bottom_footer_banner": {"ad_id": "1"},
            },
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "ai_interactive_drama", "title": "AI互动剧卡片", "cover": "x"},
                {"type": "real_ai_drama_popup", "title": "AI真人互动剧弹窗"},
                {"item_id": "i1", "item_type": "ai_short_play", "title": "带 item_id 的 AI 短剧"},
                {"item_id": "keep", "type": "short_drama_card", "title": "普通带 item_id 短剧"},
                {"type": "interactive_drama_popup", "title": "互动剧弹窗条目"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        login_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "ai_drama_info": {
                "ai_drama_id": "login1",
                "title": "登录后观看 AI 互动剧",
                "login_url": "https://example.com/login",
            },
            "ai_drama_popup": {"title": "登录后查看 AI 互动剧", "need_login": True},
        }
        scenarios = [
            self._response(url, body, argument={"clean_api": 1}),
            self._response(url, body, argument={"clean_api": 1, "popup_clean": 0}),
            self._response(url, login_body, argument={"clean_api": 1}),
            self._response(url, body, argument={"clean_api": 1, "drama_clean": 0, "popup_clean": 0, "reader_clean": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)
        expected = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "ai_story_show": False,
            "real_ai_drama_show": False,
            "show_ai_drama_popup": False,
            "enable_ai_interactive_drama": False,
            "reader_config": {"ai_drama_popup_enabled": False},
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"item_id": "keep", "type": "short_drama_card", "title": "普通带 item_id 短剧"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        self.assertEqual(_json_body(_done(results[0])), expected)
        self.assertEqual(_json_body(_done(results[1])), expected)
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_bottom_footer_sticky_dock_bar_ads_and_url_context_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "footer_banner": {"ad_id": "1"},
            "reader_footer_ad": {"ad_id": "2"},
            "bottom_footer_banner": {"ad_id": "3"},
            "page_footer_ad": {"ad_id": "4"},
            "sticky_bottom_ad": {"ad_id": "5"},
            "dock_banner": {"ad_id": "6"},
            "bottom_bar_ad": {"ad_id": "7"},
            "bottom_bar_banner_label": "底栏广告",
            "bar_banner": {"ad_id": "11"},
            "pageFooterBanner": {"ad_id": "8"},
            "bottom_anchor_ad": {"ad_id": "9"},
            "bottom_footer_recommend": [{"book_id": "r", "title": "底栏推荐"}],
            "bottom_bar_card": {"title": "底栏", "footer_ad": {"ad_id": "10"}},
            "footer_banner_show": True,
            "bottom_footer_ad_enable": True,
            "is_footer_banner": True,
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "footer_banner", "title": "页脚广告"},
                {"type": "bottom_sticky_ad", "title": "吸底广告"},
                {"type": "bottom_bar", "title": "底栏"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {
            "book_id": "b",
            "footer_banner": {"ad_id": "1"},
            "bottom_footer_ad": {"ad_id": "2"},
            "bottom_recommend": [{"book_id": "r", "title": "推荐"}],
        }
        url_context_body = {
            "code": 0,
            "data": {
                "bottom_banner": {"ad_id": "1"},
                "footer_banner": {"ad_id": "2"},
                "bottom_recommend": [{"book_id": "r", "title": "推荐"}],
            },
        }
        scenarios = [
            self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0}),
            self._response(url, non_reader_body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0}),
            self._response(
                "https://reading.snssdk.com/reading/reader/bottom/banner",
                url_context_body,
                argument={"clean_api": 1, "empty_ad_sdk": 0, "popup_clean": 0, "drama_clean": 0},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "footer_banner_show": False,
                "bottom_footer_ad_enable": False,
                "is_footer_banner": False,
                "bottom_bar_card": {"title": "底栏"},
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "bottom_bar", "title": "底栏"},
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {
                "book_id": "b",
                "bottom_recommend": [{"book_id": "r", "title": "推荐"}],
            },
        )
        self.assertEqual(_json_body(_done(results[2])), {"code": 0, "data": {}})

    def test_ai_interactive_drama_prefixed_video_and_config_variants_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "reader_ai_drama_card": {"title": "AI互动剧卡片", "cover": "x"},
            "page_ai_interactive_drama_info": {"title": "AI互动剧信息", "cover": "y"},
            "bottom_ai_drama_banner": {"title": "底部AI互动剧", "cover": "z"},
            "reader_ai_drama_enable": True,
            "reader_ai_drama_popup": {"title": "AI互动剧弹窗", "cover": "p"},
            "ai_video_popup": {"title": "AI视频弹窗"},
            "interactive_video_card": {"title": "互动视频卡片"},
            "ai_short_video_card": {"title": "AI短视频卡片"},
            "short_video_ai": {"title": "短视频AI"},
            "ai_gc_drama": {"title": "AI GC 短剧"},
            "reader_short_drama_card": {"title": "前缀短剧卡片", "short_play_id": "sp1"},
            "bottom_short_play_list": [{"title": "底部短剧", "short_play_id": "sp2"}],
            "page_short_drama_enable": True,
            "reader_short_video_card": {"title": "前缀视频短剧卡片"},
            "bottom_short_video_list": [{"title": "底部视频短剧"}],
            "page_short_video_enable": True,
            "reader_interactive_ai_drama_popup": {"title": "互动 AI 短剧弹窗"},
            "ai_gc_short_video_card": {"title": "AI GC 短视频卡片"},
            "reader_ai_short_video_card": {"title": "AI 短视频卡片"},
            "book_detail_ai_drama_card": {"title": "书籍详情 AI 互动剧"},
            "reader_ai_drama_widget": {"title": "AI 互动剧组件"},
            "bottom_ai_drama_popover": {"title": "AI 互动剧气泡"},
            "reader_ai_drama_ball": {"title": "AI 互动剧球"},
            "ai_drama_fab": {"title": "AI互动剧悬浮按钮"},
            "ai_drama_orb": {"title": "AI互动剧浮球"},
            "ai_drama_launcher": {"title": "AI互动剧启动器"},
            "ai_drama_full_screen": {"title": "AI互动剧全屏"},
            "reader_ai_drama_entry_button": {"title": "AI互动剧入口按钮"},
            "book_detail_ai_drama_float_button": {"title": "AI互动剧详情浮窗"},
            "ai_manhua_drama_popup": {"title": "AI漫剧弹窗"},
            "ai_animation_drama_card": {"title": "AI动画剧卡片"},
            "manhua_ai_drama_ball": {"title": "漫剧AI互动剧球"},
            "comic_ai_drama_popup": {"title": "漫画AI互动剧弹窗"},
            "ai_manhua_popup": {"title": "AI漫剧"},
            "ai_manga_card": {"title": "AI漫画剧卡"},
            "nav_ai_drama": {"title": "导航AI互动剧"},
            "tab_ai_drama": {"title": "标签AI互动剧"},
            "menu_ai_drama": {"title": "菜单AI互动剧"},
            "underbar_ai_drama": {"title": "底栏AI互动剧"},
            "sidebar_ai_drama": {"title": "侧栏AI互动剧"},
            "corner_ai_drama": {"title": "角标AI互动剧"},
            "fab_ai_drama": {"title": "按钮AI互动剧"},
            "float_ball_ai_drama": {"title": "浮球AI互动剧"},
            "floating_ball_ai_drama": {"title": "浮球AI互动剧"},
            "float_button_ai_drama": {"title": "浮窗按钮AI互动剧"},
            "ai_drama_pip": {"title": "AI互动剧画中画"},
            "ai_drama_mini_window": {"title": "AI互动剧小窗"},
            "show_reader_ai_drama_fab": True,
            "ai_drama_fab_visible": True,
            "manhua_card": {"title": "普通漫画卡"},
            "ai_tool_card": {"title": "普通 AI 工具卡"},
            "ai_tool_fab": {"title": "普通 AI 工具悬浮按钮"},
            "reader_bottom_widget": {"title": "普通底部组件"},
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "reader_ai_drama", "title": "AI互动剧"},
                {"type": "ai_video", "title": "AI视频"},
                {"type": "short_video", "title": "短视频短剧"},
                {"scene_type": "interactive_ai_drama_popup", "title": "场景互动剧"},
                {"short_video_id": "sv1", "title": "短视频条目", "image_url": "x"},
                {"ai_video_id": "av1", "image_url": "y"},
                {"book_id": "b2", "title": "书内视频", "short_video_id": "sv9"},
                {"type": "ai_tool", "title": "普通 AI 工具"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        short_video_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "reader_short_video_card": {"title": "前缀视频短剧卡片"},
            "page_short_video_enable": True,
            "reader_bottom_widget": {"title": "普通底部组件"},
        }
        login_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "reader_ai_drama_card": {
                "title": "登录后观看 AI 互动剧",
                "login_url": "https://example.com/login",
            },
            "reader_short_drama_card": {
                "title": "登录后观看短剧",
                "need_login": True,
            },
        }
        scenarios = [
            self._response(url, body, argument={"clean_api": 1}),
            self._response(url, body, argument={"clean_api": 1, "popup_clean": 0}),
            self._response(url, short_video_body, argument={"clean_api": 1}),
            self._response(url, login_body, argument={"clean_api": 1}),
        ]
        results = run_script("DragonReadPure.js", scenarios)
        expected = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "reader_ai_drama_enable": False,
            "page_short_drama_enable": False,
            "page_short_video_enable": False,
            "show_reader_ai_drama_fab": False,
            "ai_drama_fab_visible": False,
            "manhua_card": {"title": "普通漫画卡"},
            "ai_tool_card": {"title": "普通 AI 工具卡"},
            "ai_tool_fab": {"title": "普通 AI 工具悬浮按钮"},
            "reader_bottom_widget": {"title": "普通底部组件"},
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"book_id": "b2", "title": "书内视频", "short_video_id": "sv9"},
                {"type": "ai_tool", "title": "普通 AI 工具"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        self.assertEqual(_json_body(_done(results[0])), expected)
        self.assertEqual(_json_body(_done(results[1])), expected)
        self.assertEqual(
            _json_body(_done(results[2])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "page_short_video_enable": False,
                "reader_bottom_widget": {"title": "普通底部组件"},
            },
        )
        self.assertEqual(_done(results[3]), {})

    def test_reader_config_and_bottom_dynamic_prefix_ads_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        body = {
            "layout": "vertical",
            "bottom_bar_banner_config": {"ad_id": "1"},
            "nav_bar_banner": {"ad_id": "2"},
            "read_bottom_ad": {"ad_id": "3"},
            "ad_footer": {"ad_id": "4"},
            "ad_footer_show": True,
            "reader_bottom_ad": {"ad_id": "5"},
            "bottom_tips_ad": {"ad_id": "6"},
            "bottom_reward_banner": {"ad_id": "7"},
            "footer_toast_ad_config": {"ad_id": "8"},
            "bottom_ad_tip": {"ad_id": "9"},
            "bottom_promo_overlay": {"ad_id": "10"},
            "reader_bottom_overlay_ad": {"ad_id": "11"},
            "bottom_banners": {"ad_id": "13"},
            "footer_advertisements": {"ad_id": "14"},
            "reader_promos": {"ad_id": "15"},
            "bottom_recommendations": [{"book_id": "r2", "title": "推荐"}],
            "bottom_banners_show": True,
            "bottom_ad_capsule": {"ad_id": "16"},
            "reader_bottom_ad_orb": {"ad_id": "17"},
            "reader_bottom_ad_button": {"ad_id": "18"},
            "bottom_reward_bubble": {"ad_id": "19"},
            "float_ball_ad": {"ad_id": "20"},
            "reader_orb_ad": {"ad_id": "21"},
            "reader_bottom_float_button_ad": {"ad_id": "22"},
            "bottom_button_ad": {"ad_id": "23"},
            "reader_bottom_reward_orb": {"ad_id": "24"},
            "bottom_reward_capsule": {"ad_id": "25"},
            "readerPromoBall": {"ad_id": "26"},
            "reader_bottom_mask": {"title": "普通遮罩"},
            "reader_bottom_float_button": {"title": "普通悬浮按钮"},
            "reader_ai_drama_card": {"title": "AI互动剧卡片"},
            "bottom_recommend": [{"book_id": "r", "title": "推荐"}],
            "reader_bottom_widget": {"title": "普通底部组件"},
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "layout": "vertical",
                "ad_footer_show": False,
                "bottom_banners_show": False,
                "reader_bottom_mask": {"title": "普通遮罩"},
                "reader_bottom_float_button": {"title": "普通悬浮按钮"},
                "reader_bottom_widget": {"title": "普通底部组件"},
            },
        )

        generic_config_url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        generic_config_body = {
            "book_id": "b",
            "bottom_bar_banner_config": {"ad_id": "1"},
            "nav_bar_banner": {"ad_id": "2"},
            "read_bottom_ad": {"ad_id": "3"},
            "ad_footer": {"ad_id": "4"},
            "ad_footer_show": True,
            "reader_bottom_widget": {"title": "普通底部组件"},
        }
        reader_config_path_body = {
            "bottom_banner": {"ad_id": "5"},
            "bottom_banner_switch": True,
            "reader_bottom_widget": {"title": "普通底部组件"},
        }
        bare_bottom_banner_body = {
            "book_id": "b",
            "bottom_bar_banner": {"ad_id": "12"},
            "reader_bottom_widget": {"title": "普通底部组件"},
        }
        extra_results = run_script(
            "DragonReadPure.js",
            [
                self._response(generic_config_url, generic_config_body, argument={"clean_api": 1, "popup_clean": 0}),
                self._response(
                    "https://api5-normal-lf.fqnovel.com/reading/reader/config",
                    reader_config_path_body,
                    argument={"clean_api": 1, "popup_clean": 0},
                ),
                self._response(generic_config_url, bare_bottom_banner_body, argument={"clean_api": 1, "popup_clean": 0}),
                self._response(
                    "https://api5-normal-lf.fqnovel.com/reading/bookapi/book_config",
                    reader_config_path_body,
                    argument={"clean_api": 1, "popup_clean": 0},
                ),
                self._response(
                    "https://api5-normal-lf.fqnovel.com/reading/reader/read_setting",
                    reader_config_path_body,
                    argument={"clean_api": 1, "popup_clean": 0},
                ),
            ],
        )
        self.assertEqual(
            _json_body(_done(extra_results[0])),
            {
                "book_id": "b",
                "ad_footer_show": False,
                "reader_bottom_widget": {"title": "普通底部组件"},
            },
        )
        self.assertEqual(
            _json_body(_done(extra_results[1])),
            {
                "bottom_banner_switch": False,
                "reader_bottom_widget": {"title": "普通底部组件"},
            },
        )
        self.assertEqual(
            _json_body(_done(extra_results[2])),
            {
                "book_id": "b",
                "reader_bottom_widget": {"title": "普通底部组件"},
            },
        )
        for result in extra_results[3:]:
            self.assertEqual(
                _json_body(_done(result)),
                {
                    "bottom_banner_switch": False,
                    "reader_bottom_widget": {"title": "普通底部组件"},
                },
            )

    def test_reader_plural_only_config_payload_is_cleaned_without_chapter_marker(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        body = {
            "layout": "vertical",
            "bottom_banners": {"ad_id": "1"},
            "footer_advertisements": {"ad_id": "2"},
            "reader_promos": {"ad_id": "3"},
            "bottom_recommendations": [{"book_id": "r", "title": "推荐"}],
            "reader_banners_title": "横幅标题",
            "bottom_banners_show": True,
            "reader_bottom_widget": {"title": "普通底部组件"},
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "layout": "vertical",
                "bottom_banners_show": False,
                "reader_bottom_widget": {"title": "普通底部组件"},
            },
        )

    def test_reading_promo_adv_sponsor_and_nested_bottom_paths_return_empty_list(self):
        urls = [
            "https://reading.snssdk.com/reading/reader/bottom_adv",
            "https://api5-normal-lf.fqnovel.com/reading/reader/footer_adv",
            "https://api5-normal-lf.fqnovel.com/reading/reader/page_bottom_adv?x=1",
            "https://reading.snssdk.com/reading/reader/ad/bottom",
            "https://reading.snssdk.com/reading/reader/banners/bottom",
            "https://api5-normal-lf.fqnovel.com/reading/reader/page_end_banner",
            "https://api5-normal-lf.fqnovel.com/reading/reader/pageEndBanner?x=1",
            "https://reading.snssdk.com/reading/reader/endPageBanner",
            "https://reading.snssdk.com/reading/reader/bottomBarBanner",
            "https://reading.snssdk.com/reading/reader/bottom/bar/banner",
            "https://reading.snssdk.com/reading/reader/chapter/end/ad",
            "https://reading.snssdk.com/reading/commerceapi/adv",
            "https://api5-normal-lf.fqnovel.com/reading/commerceapi/bottom/sponsored",
            "https://reading.snssdk.com/reading/reader/bottom/promoted",
        ]
        request_results = run_script(
            "DragonReadPure.js", [{"request": {"url": url}} for url in urls]
        )
        for result in request_results:
            self._assert_empty_list_response(result)

        body = {
            "code": 0,
            "data": {
                "adv_list": [{"ad_id": "1", "title": "推广"}],
                "sponsored_card": {"ad_id": "2"},
                "bottom_banner": {"ad_id": "3"},
                "recommend_list": [{"book_id": "9", "book_name": "推荐书"}],
            },
        }
        response_results = run_script(
            "DragonReadPure.js", [self._response(url, body) for url in urls]
        )
        for result in response_results:
            payload = json.loads(_done(result)["body"])
            self.assertEqual(payload["code"], 0)
            self.assertEqual(payload["data"]["banner_list"], [])
            self.assertEqual(payload["data"]["recommend_list"], [])
            self.assertNotIn("bottom_banner", payload["data"])

        for url in (
            "https://reading.snssdk.com/reading/reader/advance",
            "https://reading.snssdk.com/reading/reader/advice",
            "https://reading.snssdk.com/reading/reader/banner",
            "https://reading.snssdk.com/reading/reader/bottom/paragraph",
            "https://reading.snssdk.com/reading/reader/chapter/end/paragraph",
            "https://reading.snssdk.com/reading/bookapi/get",
        ):
            request = run_script("DragonReadPure.js", [{"request": {"url": url}}])[0]
            self.assertEqual(_done(request), {}, url)
            response = run_script(
                "DragonReadPure.js",
                [self._response(url, body, argument={"empty_ad_sdk": 1, "clean_api": 0})],
            )[0]
            self.assertEqual(_done(response), {}, url)

    def test_reader_adv_sponsor_promoted_and_ai_drama_entry_variants_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "bottom_adv": {"ad_id": "1"},
            "reader_bottom_adv": {"ad_id": "2"},
            "page_bottom_adv_show": True,
            "bottom_adv_id": "adv1",
            "reader_adv_card": {"ad_id": "3"},
            "bottom_sponsored": {"ad_id": "4"},
            "reader_sponsor_card": {"ad_id": "5"},
            "bottom_promote_card": {"ad_id": "6"},
            "page_promoted_banner": {"ad_id": "7"},
            "bottom_sponsor_show": True,
            "reader_promoted_card_switch": True,
            "reader_bottom_adv_url": "https://example.com/adv",
            "bottom_ad_badge": {"ad_id": "8"},
            "bottom_ad_sticker": {"ad_id": "9"},
            "bottom_advance_card": {"title": "普通进阶卡"},
            "reader_advice": {"title": "普通提示"},
            "book_promo": {"book_id": "keep"},
            "book_promo_id": "keep",
            "reader_bottom_mask": {"title": "普通遮罩"},
            "reader_bottom_float_button": {"title": "普通悬浮按钮"},
            "reader_ai_drama_card": {"title": "AI互动剧卡片"},
            "pip_ai_drama": {"title": "画中画互动剧"},
            "interstitial_ai_drama": {"title": "插屏互动剧"},
            "splash_ai_drama": {"title": "开屏互动剧"},
            "window_ai_drama": {"title": "悬浮窗互动剧"},
            "task_ai_drama": {"title": "任务互动剧"},
            "reward_ai_drama": {"title": "奖励互动剧"},
            "bubble_ai_drama": {"title": "气泡互动剧"},
            "card_ai_drama": {"title": "卡片互动剧"},
            "dialog_ai_drama": {"title": "弹窗互动剧"},
            "full_screen_ai_drama": {"title": "全屏互动剧"},
            "top_right_ai_drama": {"title": "角标互动剧"},
            "ai_drama_suspend": {"title": "挂起互动剧"},
            "ai_drama_pendant": {"title": "挂件互动剧"},
            "ai_drama_sticker": {"title": "贴纸互动剧"},
            "ai_drama_task": {"title": "任务入口互动剧"},
            "ai_drama_mission": {"title": "任务互动剧"},
            "ai_drama_exit": {"title": "退出互动剧"},
            "pip_ai_drama_show": True,
            "interstitial_ai_drama_enabled": True,
            "ai_tool_pip": {"title": "普通AI画中画"},
            "ai_tool_card": {"title": "普通AI工具卡"},
            "manhua_card": {"title": "普通漫画卡"},
            "reader_bottom_widget": {"title": "普通底部组件"},
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "adv_card", "title": "广告卡"},
                {"type": "bottom_adv", "title": "底部广告"},
                {"type": "reader_adv_tip", "title": "广告提示"},
                {"type": "bottom_sponsored", "title": "赞助卡"},
                {"type": "reader_promoted_card", "title": "推广卡"},
                {"type": "reader_bottom_adv", "title": "底部推广"},
                {"type": "advice", "title": "普通建议"},
                {"type": "pip_ai_drama", "title": "画中画互动剧"},
                {"type": "interstitial_ai_drama", "title": "插屏互动剧"},
                {"type": "ai_drama_sticker", "title": "贴纸互动剧"},
                {"type": "ai_drama_task", "title": "任务互动剧"},
                {"type": "ai_tool", "title": "普通AI工具"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        login_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "reader_bottom_adv": {
                "title": "登录后查看推广",
                "login_url": "https://example.com/login",
            },
            "pip_ai_drama": {"title": "登录后看互动剧", "need_login": True},
        }
        scenarios = [
            self._response(url, body, argument={"clean_api": 1, "popup_clean": 0}),
            self._response(url, body, argument={"clean_api": 1}),
            self._response(url, login_body, argument={"clean_api": 1}),
            self._response(
                url,
                {"layout": "vertical", "bottom_adv": {"ad_id": "1"}},
                argument={"clean_api": 1, "popup_clean": 0},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)
        expected = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "page_bottom_adv_show": False,
            "bottom_sponsor_show": False,
            "reader_promoted_card_switch": False,
            "bottom_advance_card": {"title": "普通进阶卡"},
            "reader_advice": {"title": "普通提示"},
            "book_promo": {"book_id": "keep"},
            "book_promo_id": "keep",
            "reader_bottom_mask": {"title": "普通遮罩"},
            "reader_bottom_float_button": {"title": "普通悬浮按钮"},
            "pip_ai_drama_show": False,
            "interstitial_ai_drama_enabled": False,
            "ai_tool_pip": {"title": "普通AI画中画"},
            "ai_tool_card": {"title": "普通AI工具卡"},
            "manhua_card": {"title": "普通漫画卡"},
            "reader_bottom_widget": {"title": "普通底部组件"},
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "advice", "title": "普通建议"},
                {"type": "ai_tool", "title": "普通AI工具"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        self.assertEqual(_json_body(_done(results[0])), expected)
        self.assertEqual(_json_body(_done(results[1])), expected)
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_json_body(_done(results[3])), {"layout": "vertical"})

    def test_reading_promo_brand_commercial_nested_and_download_paths_return_empty_list(self):
        urls = [
            "https://reading.snssdk.com/reading/reader/brand_ad",
            "https://api5-normal-lf.fqnovel.com/reading/reader/bottom/brand_ad",
            "https://reading.snssdk.com/reading/reader/brand/bottom",
            "https://reading.snssdk.com/reading/commerceapi/brand/ad",
            "https://reading.snssdk.com/reading/commerceapi/ad/brand",
            "https://api5-normal-lf.fqnovel.com/reading/reader/info_flow/ad",
            "https://reading.snssdk.com/reading/reader/native/ad",
            "https://reading.snssdk.com/reading/reader/union/ad",
            "https://reading.snssdk.com/reading/reader/pangle/ad",
            "https://reading.snssdk.com/reading/reader/gromore/ad",
            "https://reading.snssdk.com/reading/reader/bottom/download_bar",
            "https://api5-normal-lf.fqnovel.com/reading/reader/page_bottom/download",
            "https://reading.snssdk.com/reading/reader/open_app_card",
            "https://reading.snssdk.com/reading/reader/bottom/open_app",
            "https://reading.snssdk.com/reading/reader/bottom/bar/ad",
            "https://reading.snssdk.com/reading/reader/footer/banner",
            "https://reading.snssdk.com/reading/reader/page/bottom/banner",
            "https://api5-normal-lf.fqnovel.com/reading/reader/page/footer/banner",
            "https://reading.snssdk.com/reading/reader/chapter/end/banner",
            "https://reading.snssdk.com/reading/reader/chapter/bottom/ad",
            "https://reading.snssdk.com/reading/reader/end/banner",
            "https://reading.snssdk.com/reading/reader/end/ad",
            "https://reading.snssdk.com/reading/reader/ad/end",
            "https://reading.snssdk.com/reading/reader/bottom/commercial",
            "https://reading.snssdk.com/reading/reader/bottom/marketing",
            "https://reading.snssdk.com/reading/reader/commercial/bottom",
            "https://reading.snssdk.com/reading/commerceapi/commercial/ad",
            "https://reading.snssdk.com/reading/commerceapi/brand/bottom",
            "https://reading.snssdk.com/reading/reader/cover/ad",
            "https://reading.snssdk.com/reading/reader/catalog/ad",
            "https://reading.snssdk.com/reading/reader/comment/ad",
            "https://reading.snssdk.com/reading/reader/page/bottom/ad",
        ]
        request_results = run_script(
            "DragonReadPure.js", [{"request": {"url": url}} for url in urls]
        )
        for result in request_results:
            self._assert_empty_list_response(result)

        body = {
            "code": 0,
            "data": {
                "brand_ad": {"ad_id": "1", "title": "品牌广告"},
                "bottom_banner": {"ad_id": "2", "title": "底部广告"},
                "recommend_list": [{"book_id": "9", "book_name": "推荐书"}],
            },
        }
        response_results = run_script(
            "DragonReadPure.js", [self._response(url, body) for url in urls]
        )
        for result in response_results:
            payload = json.loads(_done(result)["body"])
            self.assertEqual(payload["code"], 0)
            self.assertEqual(payload["data"]["banner_list"], [])
            self.assertEqual(payload["data"]["recommend_list"], [])
            self.assertNotIn("brand_ad", payload["data"])
            self.assertNotIn("bottom_banner", payload["data"])

        for url in (
            "https://reading.snssdk.com/reading/reader/brand",
            "https://reading.snssdk.com/reading/reader/bottom/brand",
            "https://reading.snssdk.com/reading/reader/commercial",
            "https://reading.snssdk.com/reading/reader/marketing",
            "https://reading.snssdk.com/reading/reader/end/paragraph",
            "https://reading.snssdk.com/reading/reader/page/bottom/paragraph",
            "https://reading.snssdk.com/reading/reader/cover/paragraph",
            "https://reading.snssdk.com/reading/reader/download",
            "https://reading.snssdk.com/reading/reader/open_app",
            "https://reading.snssdk.com/reading/reader/ad/paragraph",
            "https://reading.snssdk.com/reading/commerceapi/brand",
            "https://reading.snssdk.com/reading/reader/business",
            "https://reading.snssdk.com/reading/reader/bottom/brand_card_placeholder",
        ):
            request = run_script("DragonReadPure.js", [{"request": {"url": url}}])[0]
            self.assertEqual(_done(request), {}, url)
            response = run_script(
                "DragonReadPure.js",
                [self._response(url, body, argument={"empty_ad_sdk": 1, "clean_api": 0})],
            )[0]
            self.assertEqual(_done(response), {}, url)

        for url, key, value in (
            ("https://reading.snssdk.com/reading/reader/brand_ad", "brand_ad", {"title": "品牌广告"}),
            ("https://reading.snssdk.com/reading/reader/open_app_card", "open_app_card", {"title": "打开 App"}),
        ):
            result = run_script(
                "DragonReadPure.js",
                [
                    self._response(
                        url,
                        {"book_name": "正常书籍", key: value},
                        argument={"empty_ad_sdk": 0, "clean_api": 1, "popup_clean": 0},
                    )
                ],
            )[0]
            self.assertEqual(_json_body(_done(result)), {"book_name": "正常书籍"}, url)

    def test_reader_brand_commercial_manju_cross_platform_and_guide_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        removed = {
            "ad_pos": "3",
            "ad_click": "click",
            "ad_callback": {"url": "https://example.com/cb"},
            "ad_report": ["report"],
            "brand_ad": {"title": "品牌广告"},
            "brandAd": {"title": "驼峰品牌广告"},
            "brand_banner": {"title": "品牌横幅"},
            "brand_promo": {"title": "品牌推广"},
            "brand_commercial": {"title": "品牌商业推广"},
            "reader_brand_ad": {"title": "阅读器品牌广告"},
            "commercial_card": {"title": "商业卡"},
            "reader_commercial": {"title": "阅读器商业推广"},
            "bottom_commercial": {"title": "底部商业推广"},
            "marketing_banner": {"title": "营销横幅"},
            "marketing_popup": {"title": "营销弹窗"},
            "native_card": {"title": "原生卡"},
            "info_flow_ad": {"title": "信息流广告"},
            "union_ad": {"title": "联盟广告"},
            "union_banner": {"title": "联盟横幅"},
            "pangle_ad": {"title": "穿山甲广告"},
            "gromore_ad": {"title": "巨量广告"},
            "download_bar": {"title": "下载底栏"},
            "download_guide": {"title": "下载引导"},
            "book_download_bar": {"title": "书籍下载底栏"},
            "download_app_bar": {"title": "下载 App 底栏"},
            "app_open_card": {"title": "打开 App 卡片"},
            "open_app_bar": {"title": "打开 App 底栏"},
            "open_url_card": {"title": "打开链接卡片"},
            "deep_link_bar": {"title": "深链底栏"},
            "deeplink_bar": {"title": "深链底栏二"},
            "scheme_bar": {"title": "Scheme 底栏"},
            "ai_manju": {"title": "AI 漫剧"},
            "manju": {"title": "漫剧"},
            "manju_card": {"title": "漫剧卡片"},
            "ai_manju_popup": {"title": "漫剧弹窗"},
            "manju_ai": {"title": "漫剧 AI"},
            "manju_drama": {"title": "漫剧短剧"},
            "interactive_manju": {"title": "互动漫剧"},
            "douyin_short_play": {"title": "抖音短剧"},
            "hongguo_drama": {"title": "红果短剧"},
            "fanqie_short_drama": {"title": "番茄短剧"},
            "tomato_drama": {"title": "番茄短剧二"},
            "red_fruit_short_play": {"title": "红果短剧二"},
            "xigua_short_video": {"title": "西瓜短剧"},
            "related_drama": {"title": "相关短剧"},
            "external_ai_drama": {"title": "站外 AI 互动剧"},
            "app_short_play": {"title": "App 短剧"},
            "ai_drama_tooltip": {"title": "提示"},
            "ai_drama_red_packet": {"title": "红包"},
            "ai_drama_redpacket": {"title": "红包二"},
            "ai_drama_lottery": {"title": "抽奖"},
            "ai_drama_welfare": {"title": "福利"},
            "ai_drama_corner": {"title": "角标"},
            "ai_drama_side": {"title": "侧边入口"},
        }
        preserved = {
            "brand_name": {"title": "普通品牌名"},
            "commerce_order": {"title": "普通商业订单"},
            "download_url": "https://example.com/book.epub",
            "app_open_time": "12:00",
            "ai_drama_player": {"title": "互动剧播放器"},
            "ai_drama_close": {"title": "关闭互动剧"},
            "ai_tool_pip": {"title": "普通 AI 画中画"},
            "manhua_card": {"title": "普通漫画卡"},
        }
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "bottom_brand_ad_enable": True,
            "brand_ad_show": True,
            "ai_manju_show": True,
            **removed,
            **preserved,
        }
        body["elements"] = [
            {"type": "paragraph", "text": "正文一"},
            {"type": "brand_ad", "title": "品牌广告"},
            {"type": "commercial_card", "title": "商业卡"},
            {"type": "ai_manju", "title": "AI 漫剧"},
            {"type": "manju", "title": "漫剧"},
            {"type": "hongguo_short_play", "title": "红果短剧"},
            {"type": "ai_drama_tooltip", "title": "互动剧提示"},
            {"type": "manhua_card", "title": "普通漫画卡"},
            {"type": "paragraph", "text": "正文二"},
        ]
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(url, body, argument={"clean_api": 1, "popup_clean": 0}),
                self._response(
                    url,
                    {"layout": "vertical", "manju_card": {"title": "仅漫剧字段"}},
                    argument={"clean_api": 1, "drama_clean": 1},
                ),
                self._response(
                    url,
                    {"layout": "vertical", "commercial_card": {"title": "仅商业字段"}},
                    argument={"clean_api": 1, "popup_clean": 0},
                ),
            ],
        )
        payload = _json_body(_done(results[0]))
        for key in removed:
            self.assertNotIn(key, payload)
        for key, value in preserved.items():
            self.assertEqual(payload[key], value)
        self.assertFalse(payload["bottom_brand_ad_enable"])
        self.assertFalse(payload["brand_ad_show"])
        self.assertFalse(payload["ai_manju_show"])
        self.assertEqual(
            payload["elements"],
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "manhua_card", "title": "普通漫画卡"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )
        self.assertEqual(_json_body(_done(results[1])), {"layout": "vertical"})
        self.assertEqual(_json_body(_done(results[2])), {"layout": "vertical"})

        login_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "brand_ad": {"title": "登录后查看品牌广告", "login_url": "https://example.com/login"},
            "ai_manju": {"title": "登录后查看漫剧", "need_login": True},
        }
        login_result = run_script(
            "DragonReadPure.js", [self._response(url, login_body, argument={"clean_api": 1})]
        )[0]
        self.assertEqual(_done(login_result), {})

    def test_reading_promo_expanded_brand_commercial_infoflow_and_guide_paths_return_empty_list(self):
        paths = (
            "brand_float",
            "brand_entry",
            "brand_module",
            "brand_banner_info",
            "brand_ad_info",
            "commercial_entry",
            "commerce_ad",
            "commerce_banner",
            "commerce_popup",
            "commerce_entry",
            "commerce_module",
            "commerce_tab",
            "info_flow",
            "info_flow_card",
            "info_flow_nav",
            "download_app_card",
            "download_app_banner",
            "open_app_entry",
            "open_app_popup",
            "open_app_float",
            "open_url_popup",
            "deep_link_popup",
            "deeplink_popup",
            "scheme_popup",
            "jump_app_popup",
            "jump_app_card",
            "launch_app_popup",
            "reader_guide",
            "reader_download",
            "bottom_guide",
            "promotion_popup",
            "promo_popup",
            "page/commercial_card",
            "page/bottom/download_app_card",
            "chapter/end/brand_card",
            "chapter_end/brand_card",
        )
        urls = [
            prefix + path + "?x=1"
            for prefix in (
                "https://reading.snssdk.com/reading/reader/",
                "https://reading.snssdk.com/reading/commerceapi/",
            )
            for path in paths
        ]
        request_results = run_script(
            "DragonReadPure.js", [{"request": {"url": url}} for url in urls]
        )
        for result in request_results:
            self._assert_empty_list_response(result)

        disabled = run_script(
            "DragonReadPure.js",
            [
                {
                    "request": {"url": urls[index]},
                    "argument": {"empty_ad_sdk": 0},
                }
                for index in (0, len(paths), len(urls) - 1)
            ],
        )
        for result in disabled:
            self.assertEqual(_done(result), {})
            self.assertIsNone(result["error"])

        for url in (
            "https://reading.snssdk.com/reading/reader/brand_card_placeholder",
            "https://reading.snssdk.com/reading/reader/info_flow_placeholder",
            "https://reading.snssdk.com/reading/reader/brand/name",
            "https://reading.snssdk.com/reading/reader/commerce/order",
        ):
            result = run_script("DragonReadPure.js", [{"request": {"url": url}}])[0]
            self.assertEqual(_done(result), {}, url)

    def test_reader_brand_infoflow_commerce_tracking_and_drama_nav_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        removed = {
            "brand_card": {"title": "品牌卡片"},
            "brand_cards": {"title": "品牌卡片组"},
            "brand_entry": {"title": "品牌入口"},
            "brand_bar": {"title": "品牌底栏"},
            "brand_float": {"title": "品牌浮层"},
            "brand_module": {"title": "品牌模块"},
            "brand_content": {"title": "品牌内容"},
            "brand_guide": {"title": "品牌引导"},
            "brand_tooltip": {"title": "品牌提示"},
            "brand_activity": {"title": "品牌活动"},
            "brand_welfare": {"title": "品牌福利"},
            "brand_lottery": {"title": "品牌抽奖"},
            "brand_btn": {"title": "品牌按钮"},
            "brand_button": {"title": "品牌按钮二"},
            "brand_link": "https://example.com/brand",
            "brand_url": "https://example.com/brand-url",
            "reader_brand_card": {"title": "阅读器品牌卡"},
            "bottom_brand_card": {"title": "底部品牌卡"},
            "brand_popup_card": {"title": "品牌弹窗卡"},
            "brand_float_ball": {"title": "品牌浮球"},
            "brand_popup": {"title": "品牌弹窗"},
            "brand_dialog": {"title": "品牌对话框"},
            "commerce_popup": {"title": "电商弹窗"},
            "native_popup": {"title": "原生弹窗"},
            "native_dialog": {"title": "原生对话框"},
            "union_popup": {"title": "联盟弹窗"},
            "pangle_popup": {"title": "穿山甲弹窗"},
            "gromore_popup": {"title": "巨量弹窗"},
            "info_flow_popup": {"title": "信息流弹窗"},
            "deep_link_popup": {"title": "深链弹窗"},
            "scheme_popup": {"title": "Scheme 弹窗"},
            "jump_app_popup": {"title": "跳转 App 弹窗"},
            "commercial_guide": {"title": "商业引导"},
            "commercial_content": {"title": "商业内容"},
            "commercial_btn": {"title": "商业按钮"},
            "marketing_guide": {"title": "营销引导"},
            "marketing_btn": {"title": "营销按钮"},
            "info_flow": {"title": "信息流"},
            "info_flow_card": {"title": "信息流卡片"},
            "info_flow_popup": {"title": "信息流弹窗二"},
            "info_flow_entry": {"title": "信息流入口"},
            "info_flow_module": {"title": "信息流模块"},
            "info_flow_tab": {"title": "信息流标签"},
            "info_flow_nav": {"title": "信息流导航"},
            "commerce_ad": {"title": "电商广告"},
            "commerce_banner": {"title": "电商横幅"},
            "commerce_entry": {"title": "电商入口"},
            "commerce_module": {"title": "电商模块"},
            "commerce_tab": {"title": "电商标签"},
            "ad_expose": "1",
            "ad_log": "2",
            "adlog": "3",
            "ad_tracking": "4",
            "ad_request_id": "req-1",
            "ad_pos_id": "pos-1",
            "ad_pos_info": {"pos": "1"},
            "ad_material_id": "mat-1",
            "ad_source_id": "src-1",
            "ad_plan_id": "plan-1",
            "ad_show_time": "10",
            "ad_click_id": "click-1",
            "ad_clickid": "click-2",
            "ad_trackid": "track-1",
            "ad_expose_id": "expose-1",
            "ad_show_count": "3",
            "ad_play_count": "4",
            "ad_interval": "30",
            "ad_cooldown": "60",
            "ad_frequency": "5",
            "ad_frequency_control": "6",
            "ad_load_timeout": "3000",
            "ad_wait_time": "1000",
            "ad_retry": "2",
            "ad_max_count": "9",
            "ad_plan": {"title": "广告计划"},
            "download_app_card": {"title": "下载 App 卡片"},
            "download_app_banner": {"title": "下载 App 横幅"},
            "open_app_entry": {"title": "打开 App 入口"},
            "open_app_btn": {"title": "打开 App 按钮"},
            "open_app_float": {"title": "打开 App 浮层"},
            "download_float": {"title": "下载浮层"},
            "open_url_popup": {"title": "打开链接弹窗"},
            "deep_link_popup": {"title": "深链弹窗二"},
            "scheme_popup": {"title": "Scheme 弹窗二"},
            "jump_app_popup": {"title": "跳转 App 弹窗二"},
            "jump_app_card": {"title": "跳转 App 卡片"},
            "launch_app_card": {"title": "启动 App 卡片"},
            "launch_app_popup": {"title": "启动 App 弹窗"},
            "jump_app_bar": {"title": "跳转 App 底栏"},
            "jumpAppBar": {"title": "跳转 App 底栏二"},
            "manju_nav": {"title": "漫剧导航"},
            "manju_center": {"title": "漫剧中心"},
            "manju_mask": {"title": "漫剧蒙层"},
            "manju_interstitial": {"title": "漫剧插屏"},
            "manju_splash": {"title": "漫剧开屏"},
            "manju_launch": {"title": "漫剧启动器"},
            "manju_open_screen": {"title": "漫剧开屏二"},
            "manju_retain": {"title": "漫剧留存"},
            "aigc_manju_nav": {"title": "AIGC 漫剧导航"},
            "interactive_manju_center": {"title": "互动漫剧中心"},
            "ai_drama_nav": {"title": "AI 剧导航"},
            "ai_drama_center": {"title": "AI 剧中心"},
            "ai_drama_mask": {"title": "AI 剧蒙层"},
            "ai_drama_retain": {"title": "AI 剧留存"},
            "ai_manju_interactive_card": {"title": "AI 漫剧互动卡"},
            "drama_tooltip": {"title": "短剧提示"},
            "drama_red_packet": {"title": "短剧红包"},
            "drama_lottery": {"title": "短剧抽奖"},
            "drama_welfare": {"title": "短剧福利"},
            "drama_corner": {"title": "短剧角标"},
            "drama_side": {"title": "短剧侧边入口"},
            "drama_tab": {"title": "短剧标签"},
            "drama_nav": {"title": "短剧导航"},
            "drama_guide": {"title": "短剧引导"},
            "drama_float": {"title": "短剧浮层"},
            "drama_icon": {"title": "短剧图标"},
            "drama_button": {"title": "短剧按钮"},
            "drama_bubble": {"title": "短剧气泡"},
            "drama_badge": {"title": "短剧角标二"},
            "drama_entry": {"title": "短剧入口"},
            "drama_entry_icon": {"title": "短剧入口图标"},
            "drama_popup_card": {"title": "短剧弹窗卡"},
            "drama_promo_card": {"title": "短剧推广卡"},
        }
        preserved = {
            "brand_name": {"title": "普通品牌名"},
            "brand_id": "brand-normal",
            "brand_info": {"title": "品牌介绍"},
            "brand_data": {"title": "品牌资料"},
            "commerce_order": {"order_id": "o1", "title": "普通订单"},
            "commerce_card": {"title": "普通商品卡"},
            "reader_bottom_mask": {"title": "普通遮罩"},
            "reader_bottom_float_button": {"title": "普通悬浮按钮"},
            "reader_bottom_widget": {"title": "普通底部组件"},
            "bottom_welfare_button": {"title": "普通福利按钮"},
            "book_promo": {"book_id": "keep"},
            "book_promo_id": "keep",
            "manhua_card": {"title": "普通漫画卡"},
            "ai_tool_card": {"title": "普通 AI 工具卡"},
            "ai_tool_fab": {"title": "普通 AI 悬浮按钮"},
            "ai_tool_pip": {"title": "普通 AI 画中画"},
            "bottom_advance_card": {"title": "普通进阶卡"},
            "reader_advice": {"title": "普通提示"},
            "advice": "普通建议",
            "ai_drama_player": {"title": "互动剧播放器"},
            "ai_drama_close": {"title": "关闭互动剧"},
            "drama_id": "d1",
            "drama_name": "普通短剧名",
            "drama_type": "normal",
            "download_url": "https://example.com/book.epub",
            "app_open_time": "12:00",
            "chapter_content": "正常正文",
            "book_name": "书名",
            "ad_count": "8",
        }
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "brand_card_show": True,
            "info_flow_enable": True,
            "manju_nav_show": True,
            "commerce_popup_enable": True,
            **removed,
            **preserved,
        }
        body["elements"] = [
            {"type": "paragraph", "text": "正文一"},
            {"type": "brand_card", "title": "品牌卡片"},
            {"type": "info_flow", "title": "信息流"},
            {"type": "commerce_popup", "title": "电商弹窗"},
            {"type": "open_app_entry", "title": "打开 App 入口"},
            {"type": "drama_tooltip", "title": "短剧提示"},
            {"type": "drama_nav", "title": "短剧导航"},
            {"type": "drama_icon", "title": "短剧图标"},
            {"type": "ai_drama_nav", "title": "AI 剧导航"},
            {"type": "manju_nav", "title": "漫剧导航"},
            {"type": "advice", "title": "普通建议"},
            {"type": "paragraph", "text": "正文二"},
        ]
        login_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "brand_card": {
                "title": "登录后查看品牌卡",
                "login_url": "https://example.com/login",
            },
            "drama_nav": {"title": "登录后观看短剧", "need_login": True},
        }
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(url, body, argument={"clean_api": 1}),
                self._response(url, body, argument={"clean_api": 1, "popup_clean": 0}),
                self._response(url, login_body, argument={"clean_api": 1}),
            ],
        )
        payload = _json_body(_done(results[0]))
        for key in removed:
            self.assertNotIn(key, payload)
        for key, value in preserved.items():
            self.assertEqual(payload[key], value)
        self.assertFalse(payload["brand_card_show"])
        self.assertFalse(payload["info_flow_enable"])
        self.assertFalse(payload["manju_nav_show"])
        self.assertFalse(payload["commerce_popup_enable"])
        self.assertEqual(
            payload["elements"],
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "advice", "title": "普通建议"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )
        second = _json_body(_done(results[1]))
        for key in removed:
            if key.endswith(("_popup", "_dialog")):
                continue
            self.assertNotIn(key, second)
        for key in ("native_popup", "native_dialog", "union_popup", "pangle_popup", "gromore_popup"):
            self.assertIn(key, second)
        self.assertEqual(_done(results[2]), {})


    def test_reading_promo_v136_guide_download_app_infoflow_and_brand_paths_return_empty_list(self):
        paths = (
            "brand_splash",
            "brand_interstitial",
            "brand_task",
            "brand_icon",
            "brand_sticker",
            "brand_capsule",
            "brand_bubble",
            "brand_toast",
            "brand_notice",
            "brand_badge",
            "brand_tag",
            "brand_label",
            "brand_tab",
            "brand_nav",
            "brand_center",
            "brand_mask",
            "brand_red_packet",
            "commerce_red_packet",
            "commerce_welfare",
            "commerce_nav",
            "commerce_guide",
            "commerce_float",
            "commerce_mask",
            "commerce_activity",
            "commerce_recommend",
            "ecommerce/ad",
            "ecommerce_popup",
            "ecommerce_banner",
            "shop_popup",
            "mall_popup",
            "goods_popup",
            "product_popup",
            "infoflow",
            "information_flow",
            "infoflow_card",
            "guide_bar",
            "guide_entry",
            "guide_btn",
            "guide_button",
            "guide_float",
            "guide_tab",
            "guide_module",
            "reader_guide_bar",
            "download_entry",
            "download_btn",
            "download_tab",
            "download_mask",
            "app_download_bar",
            "app_download_entry",
            "app_download_btn",
            "book_download_entry",
            "open_url_guide",
            "open_url_entry",
            "open_url_float",
            "open_url_tab",
            "open_app_tab",
            "open_app_mask",
            "open_app_module",
            "open_app_page",
            "jump_app_tab",
            "jump_app_mask",
            "jump_app_guide",
            "deep_link_guide",
            "deep_link_entry",
            "deeplink_guide",
            "scheme_guide",
            "scheme_float",
            "mini_program_card",
            "mini_program_popup",
            "miniprogram_card",
            "app_jump_card",
            "app_redirect_card",
            "app_launch_card",
        )
        urls = [
            prefix + path + "?x=1"
            for prefix in (
                "https://reading.snssdk.com/reading/reader/",
                "https://reading.snssdk.com/reading/commerceapi/",
            )
            for path in paths
        ]
        request_results = run_script(
            "DragonReadPure.js", [{"request": {"url": url}} for url in urls]
        )
        for result in request_results:
            self._assert_empty_list_response(result)

        disabled = run_script(
            "DragonReadPure.js",
            [
                {
                    "request": {"url": urls[index]},
                    "argument": {"empty_ad_sdk": 0},
                }
                for index in (0, len(paths), len(urls) - 1)
            ],
        )
        for result in disabled:
            self.assertEqual(_done(result), {})
            self.assertIsNone(result["error"])

        for url in (
            "https://reading.snssdk.com/reading/reader/download_url",
            "https://reading.snssdk.com/reading/reader/guide_config",
            "https://reading.snssdk.com/reading/reader/brand_placeholder",
            "https://reading.snssdk.com/reading/reader/brand_tag_placeholder",
            "https://reading.snssdk.com/reading/reader/info_flow_placeholder",
            "https://reading.snssdk.com/reading/reader/mini_program",
            "https://reading.snssdk.com/reading/reader/app_redirect",
            "https://reading.snssdk.com/reading/reader/commerce_order",
            "https://reading.snssdk.com/reading/reader/product_card",
            "https://reading.snssdk.com/reading/reader/shop_card",
            "https://reading.snssdk.com/reading/reader/brand_type",
        ):
            result = run_script("DragonReadPure.js", [{"request": {"url": url}}])[0]
            self.assertEqual(_done(result), {}, url)

        context_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    "https://reading.snssdk.com/reading/reader/commerce",
                    {"layout": "vertical", "commerce_banner": {"title": "电商横幅"}},
                    argument={"clean_api": 1},
                ),
                self._response(
                    "https://reading.snssdk.com/reading/reader/brands",
                    {"layout": "vertical", "brand_tab": {"title": "品牌标签"}},
                    argument={"clean_api": 1},
                ),
                self._response(
                    "https://reading.snssdk.com/reading/reader/promo",
                    {"layout": "vertical", "brand_tab": {"title": "推广标签"}},
                    argument={"clean_api": 1},
                ),
                self._response(
                    "https://reading.snssdk.com/reading/reader/market/banner",
                    {"layout": "vertical", "brand_tab": {"title": "营销标签"}},
                    argument={"clean_api": 1},
                ),
            ],
        )
        for result in context_results:
            payload = _json_body(_done(result))
            self.assertNotIn("commerce_banner", payload)
            self.assertNotIn("brand_tab", payload)

    def test_reader_v136_guide_download_brand_commerce_infoflow_tracking_and_short_drama_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        removed = {
            "brand_splash": {"title": "品牌开屏"},
            "brand_interstitial": {"title": "品牌插屏"},
            "brand_red_packet": {"title": "品牌红包"},
            "brand_task": {"title": "品牌任务"},
            "brand_mission": {"title": "品牌任务二"},
            "brand_sign": {"title": "品牌签到"},
            "brand_corner": {"title": "品牌角标"},
            "brand_side": {"title": "品牌侧边"},
            "brand_icon": {"title": "品牌图标"},
            "brand_tag": {"title": "品牌标签"},
            "brand_label": {"title": "品牌文案"},
            "brand_badge": {"title": "品牌徽章"},
            "brand_sticker": {"title": "品牌贴纸"},
            "brand_capsule": {"title": "品牌胶囊"},
            "brand_bubble": {"title": "品牌气泡"},
            "brand_toast": {"title": "品牌轻提示"},
            "brand_notice": {"title": "品牌通知"},
            "commerce_welfare": {"title": "电商福利"},
            "commerce_lottery": {"title": "电商抽奖"},
            "commerce_recommend": {"title": "电商推荐"},
            "commerce_nav": {"title": "电商导航"},
            "commerce_guide": {"title": "电商引导"},
            "commerce_float": {"title": "电商浮层"},
            "commerce_mask": {"title": "电商蒙层"},
            "commerce_splash": {"title": "电商开屏"},
            "commerce_activity": {"title": "电商活动"},
            "commerce_red_packet": {"title": "电商红包"},
            "native_entry": {"title": "原生入口"},
            "native_module": {"title": "原生模块"},
            "union_card": {"title": "联盟卡片"},
            "union_entry": {"title": "联盟入口"},
            "pangle_card": {"title": "穿山甲卡片"},
            "pangle_banner": {"title": "穿山甲横幅"},
            "gromore_card": {"title": "巨量卡片"},
            "gromore_entry": {"title": "巨量入口"},
            "infoflow": {"title": "信息流"},
            "information_flow": {"title": "信息流二"},
            "flow_card": {"title": "信息流卡"},
            "stream_card": {"title": "信息流卡二"},
            "business_card": {"title": "商业卡"},
            "ecommerce_popup": {"title": "电商弹窗"},
            "ecommerce_banner": {"title": "电商横幅"},
            "shop_popup": {"title": "商城弹窗"},
            "mall_popup": {"title": "商场弹窗"},
            "goods_popup": {"title": "商品弹窗"},
            "product_popup": {"title": "商品弹窗二"},
            "native_popup": {"title": "原生弹窗"},
            "native_dialog": {"title": "原生对话框"},
            "union_popup": {"title": "联盟弹窗"},
            "pangle_popup": {"title": "穿山甲弹窗"},
            "gromore_popup": {"title": "巨量弹窗"},
            "guide_bar": {"title": "引导条"},
            "bottom_guide": {"title": "底部引导"},
            "reader_guide_bar": {"title": "阅读器引导条"},
            "guide_entry": {"title": "引导入口"},
            "guide_btn": {"title": "引导按钮"},
            "guide_float": {"title": "引导浮层"},
            "guide_tab": {"title": "引导标签"},
            "guide_nav": {"title": "引导导航"},
            "guide_module": {"title": "引导模块"},
            "download_entry": {"title": "下载入口"},
            "download_button": {"title": "下载按钮"},
            "download_btn": {"title": "下载按钮二"},
            "download_tab": {"title": "下载标签"},
            "download_mask": {"title": "下载蒙层"},
            "app_download_bar": {"title": "应用下载条"},
            "app_download_entry": {"title": "应用下载入口"},
            "app_download_btn": {"title": "应用下载按钮"},
            "book_download_entry": {"title": "书籍下载入口"},
            "open_url_guide": {"title": "外链引导"},
            "open_url_entry": {"title": "外链入口"},
            "open_url_float": {"title": "外链浮层"},
            "open_url_module": {"title": "外链模块"},
            "open_app_tab": {"title": "打开 App 标签"},
            "open_app_mask": {"title": "打开 App 蒙层"},
            "open_app_module": {"title": "打开 App 模块"},
            "open_app_page": {"title": "打开 App 页"},
            "jump_app_tab": {"title": "跳转 App 标签"},
            "jump_app_mask": {"title": "跳转 App 蒙层"},
            "app_jump_card": {"title": "应用跳转卡片"},
            "app_jump_popup": {"title": "应用跳转弹窗"},
            "app_redirect_card": {"title": "应用重定向卡片"},
            "app_launch_card": {"title": "应用启动卡片"},
            "deep_link_guide": {"title": "深链引导"},
            "deep_link_entry": {"title": "深链入口"},
            "deeplink_guide": {"title": "深链引导二"},
            "scheme_guide": {"title": "Scheme 引导"},
            "scheme_entry": {"title": "Scheme 入口"},
            "scheme_card": {"title": "Scheme 卡片"},
            "mini_program_card": {"title": "小程序卡片"},
            "mini_program_popup": {"title": "小程序弹窗"},
            "miniprogram_card": {"title": "小程序卡片二"},
            "app_open_guide": {"title": "打开应用引导"},
            "app_open_tab": {"title": "打开应用标签"},
            "ad_click_time": "100",
            "ad_close_time": "120",
            "ad_show_timestamp": "1700000000",
            "ad_expose_time": "110",
            "ad_expose_count": "2",
            "ad_click_count": "3",
            "ad_show_interval": "30",
            "ad_load_failed": True,
            "ad_fail_count": "1",
            "ad_ecpm": "12.5",
            "ad_cpm": "15",
            "ad_bid_price": "2.5",
            "ad_bidfloor": "2",
            "ad_bid_floor": "2.1",
            "ad_request_time": "50",
            "ad_response_time": "80",
            "drama_pendant": {"title": "短剧挂件"},
            "drama_sticker": {"title": "短剧贴纸"},
            "drama_orb": {"title": "短剧浮球"},
            "drama_drawer": {"title": "短剧抽屉"},
            "drama_sheet": {"title": "短剧面板"},
            "drama_task": {"title": "短剧任务"},
            "drama_mission": {"title": "短剧任务二"},
            "drama_invite": {"title": "短剧邀请"},
            "drama_redpacket": {"title": "短剧红包"},
            "short_drama_tab": {"title": "短剧标签"},
            "short_drama_nav": {"title": "短剧导航"},
            "short_drama_mask": {"title": "短剧蒙层"},
            "short_drama_entry": {"title": "短剧入口"},
            "short_play_tab": {"title": "短剧播放标签"},
            "short_play_nav": {"title": "短剧播放导航"},
            "short_play_entry": {"title": "短剧播放入口"},
            "mini_drama_tab": {"title": "微短剧标签"},
            "video_drama_card": {"title": "视频短剧卡片"},
            "manju_pendant": {"title": "漫剧挂件"},
            "manju_sticker": {"title": "漫剧贴纸"},
            "manju_invite": {"title": "漫剧邀请"},
        }
        preserved = {
            "brand_name": "作者品牌",
            "brand_id": "brand-1",
            "brand_info": {"name": "作者品牌"},
            "brand_data": {"id": "brand-2"},
            "brand_logo": "https://example.com/logo.png",
            "commerce_order": {"id": "order-1"},
            "commerce_card": {"id": "card-1"},
            "commerce_order_card": {"id": "card-2"},
            "guide_id": "guide-1",
            "guide_name": "阅读引导",
            "download_url": "https://example.com/book.epub",
            "app_open_time": "12:00",
            "short_drama_id": "sd-1",
            "short_drama_name": "普通短剧",
            "short_drama_type": "normal",
            "short_play_id": "sp-1",
            "mini_program_id": "mp-1",
            "chapter_content": "正常正文",
            "book_name": "书名",
            "book_promo": {"book_id": "book-1"},
            "book_promo_id": "bp-1",
            "manhua_card": {"id": "mh-1"},
            "ai_tool_card": {"id": "tool-1"},
            "ai_tool_fab": {"id": "fab-1"},
            "ai_tool_pip": {"id": "pip-1"},
            "ai_drama_player": {"id": "player-1"},
            "ai_drama_close": {"id": "close-1"},
            "drama_id": "drama-1",
            "drama_name": "普通短剧",
            "drama_type": "normal",
            "ad_count": "8",
            "pageAdShowCount": "9",
            "pageAdExposureCount": "10",
            "downloadCardCount": "11",
            "openScreenTime": "12",
            "short_video_banner_count": 2,
        }
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "guide_bar_show": True,
            "bottom_guide_enable": True,
            "brand_tab_enable": True,
            "brand_splash_show": True,
            "commerce_welfare_switch": True,
            "commerce_nav_show": True,
            "short_drama_tab_show": True,
            "short_play_nav_enable": True,
            "infoflow_enable": True,
            "information_flow_show": True,
            "app_download_bar_show": True,
            "mini_program_card_enable": True,
            "ecommerce_popup_show": True,
            "guideConfig": {"step": 2},
            **removed,
            **preserved,
        }
        body["elements"] = [
            {"type": "paragraph", "text": "正文一"},
            {"type": "guide_bar", "title": "引导条"},
            {"type": "bottom_guide", "title": "底部引导"},
            {"type": "download_entry", "title": "下载入口"},
            {"type": "app_download_bar", "title": "应用下载条"},
            {"type": "open_app_tab", "title": "打开 App 标签"},
            {"type": "mini_program_card", "title": "小程序卡片"},
            {"type": "ecommerce_popup", "title": "电商弹窗"},
            {"type": "brand_tab", "title": "品牌标签"},
            {"type": "native_entry", "title": "原生入口"},
            {"type": "union_card", "title": "联盟卡片"},
            {"type": "short_drama_tab", "title": "短剧标签"},
            {"type": "short_play_entry", "title": "短剧播放入口"},
            {"type": "drama_pendant", "title": "短剧挂件"},
            {"type": "guide_config", "title": "普通引导配置"},
            {"type": "download", "title": "普通下载元素"},
            {"type": "advice", "title": "普通建议"},
            {"type": "paragraph", "text": "正文二"},
        ]
        login_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "guide_bar": {"title": "登录后查看引导", "need_login": True},
            "brand_tab": {"title": "登录后查看品牌", "login_url": "https://example.com/login"},
            "short_drama_tab": {"title": "登录后观看短剧", "need_login": True},
        }
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(url, body, argument={"clean_api": 1}),
                self._response(
                    url,
                    body,
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                ),
                self._response(url, login_body, argument={"clean_api": 1}),
            ],
        )
        payload = _json_body(_done(results[0]))
        for key in removed:
            self.assertNotIn(key, payload)
        for key, value in preserved.items():
            self.assertEqual(payload[key], value)
        for key in (
            "guide_bar_show",
            "bottom_guide_enable",
            "brand_tab_enable",
            "brand_splash_show",
            "commerce_welfare_switch",
            "commerce_nav_show",
            "short_drama_tab_show",
            "short_play_nav_enable",
            "infoflow_enable",
            "information_flow_show",
            "app_download_bar_show",
            "mini_program_card_enable",
            "ecommerce_popup_show",
        ):
            self.assertFalse(payload[key])
        self.assertEqual(
            payload["elements"],
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "guide_config", "title": "普通引导配置"},
                {"type": "download", "title": "普通下载元素"},
                {"type": "advice", "title": "普通建议"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )
        second = _json_body(_done(results[1]))
        for key in (
            "native_popup",
            "native_dialog",
            "union_popup",
            "pangle_popup",
            "gromore_popup",
            "shop_popup",
            "mall_popup",
            "goods_popup",
            "product_popup",
            "guideConfig",
            "short_drama_tab",
            "drama_pendant",
        ):
            self.assertIn(key, second)
        self.assertEqual(_done(results[2]), {})


    def test_reading_promo_v137_shop_mall_goods_product_and_sdk_paths_return_empty_list(self):
        paths = (
            "shop_banner",
            "mall_ad",
            "goods_welfare",
            "product_red_packet",
            "shop_sticker",
            "mall_splash",
            "goods_task",
            "product_guide",
            "shop_nav",
            "mall_masks",
            "goods_activity",
            "product_dialog",
            "shop_entries",
            "mall_modules",
            "goods_tabs",
            "product_links",
            "shop_btn",
            "mall_urls",
            "goods_tags",
            "product_labels",
            "shop_icons",
            "mall_badges",
            "goods_toasts",
            "product_notices",
        )
        urls = [
            prefix + path + "?x=1"
            for prefix in (
                "https://reading.snssdk.com/reading/reader/",
                "https://reading.snssdk.com/reading/commerceapi/",
            )
            for path in paths
        ] + [
            "https://reading.snssdk.com/reading/reader/page/shop_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/mall_welfare?x=1",
        ]
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": url}} for url in urls]
        )
        for result in results:
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"])

        disabled = run_script(
            "DragonReadPure.js",
            [
                {
                    "request": {"url": urls[index]},
                    "argument": {"empty_ad_sdk": 0},
                }
                for index in (0, len(paths), len(urls) - 1)
            ],
        )
        for result in disabled:
            self.assertEqual(_done(result), {})
            self.assertIsNone(result["error"])

        for url in (
            "https://reading.snssdk.com/reading/reader/shop_card",
            "https://reading.snssdk.com/reading/reader/product_card",
            "https://reading.snssdk.com/reading/reader/mall_card",
            "https://reading.snssdk.com/reading/reader/goods_card",
            "https://reading.snssdk.com/reading/reader/shop_order",
            "https://reading.snssdk.com/reading/reader/product_detail",
            "https://reading.snssdk.com/reading/reader/shop_cart",
            "https://reading.snssdk.com/reading/reader/mall_detail",
            "https://reading.snssdk.com/reading/reader/goods_order",
        ):
            result = run_script("DragonReadPure.js", [{"request": {"url": url}}])[0]
            self.assertEqual(_done(result), {}, url)

        context_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_name": "书名",
                        "content": "正常正文",
                        "brand_name": "作者品牌",
                        "shop_card": {"id": "shop-card"},
                        "product_card": {"id": "product-card"},
                        "shop_banner": {"title": "商城横幅广告"},
                    },
                    argument={"clean_api": 1, "empty_ad_sdk": 0},
                )
                for url in (
                    "https://reading.snssdk.com/reading/reader/shop_welfare",
                    "https://reading.snssdk.com/reading/reader/page/shop_welfare",
                    "https://reading.snssdk.com/reading/reader/bottom/mall_banner",
                )
            ],
        )
        for result in context_results:
            payload = _json_body(_done(result))
            self.assertNotIn("shop_banner", payload)
            self.assertEqual(payload["book_name"], "书名")
            self.assertEqual(payload["content"], "正常正文")
            self.assertEqual(payload["brand_name"], "作者品牌")
            self.assertEqual(payload["shop_card"], {"id": "shop-card"})
            self.assertEqual(payload["product_card"], {"id": "product-card"})

    def test_reader_v137_shop_mall_goods_product_sdk_business_and_tracking_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        removed = {
            key: {"title": "电商推广"}
            for key in (
                "ecommerce_welfare",
                "ecommerce_lottery",
                "ecommerce_activity",
                "ecommerce_recommend",
                "ecommerce_nav",
                "ecommerce_mask",
                "ecommerce_red_packet",
                "ecommerce_task",
                "ecommerce_sign",
                "ecommerce_sticker",
                "ecommerce_capsule",
                "ecommerce_bubble",
                "ecommerce_toast",
                "ecommerce_notice",
                "ecommerce_badge",
                "ecommerce_icon",
                "ecommerce_tag",
                "ecommerce_label",
                "ecommerce_corner",
                "ecommerce_side",
                "ecommerce_button",
                "ecommerce_link",
                "ecommerce_url",
                "ecommerce_popup",
            )
        }
        for prefix in ("shop", "mall", "goods", "product"):
            for suffix in (
                "banner",
                "ad",
                "welfare",
                "task",
                "red_packet",
                "sticker",
                "capsule",
                "bubble",
                "toast",
                "notice",
                "badge",
                "icon",
                "tag",
                "label",
                "guide",
                "float",
                "nav",
                "mask",
                "splash",
                "activity",
                "popup",
            ):
                removed[f"{prefix}_{suffix}"] = {"title": "商城推广"}
        for prefix in ("native", "union", "pangle", "gromore"):
            for suffix in (
                "splash",
                "interstitial",
                "task",
                "mission",
                "sign",
                "checkin",
                "welfare",
                "activity",
                "red_packet",
                "corner",
                "side",
                "bubble",
                "toast",
                "notice",
                "badge",
                "icon",
                "tag",
                "label",
                "button",
                "link",
                "url",
                "sticker",
                "capsule",
                "popup",
            ):
                removed[f"{prefix}_{suffix}"] = {"title": "联盟广告"}
        tracking = (
            "ad_show_duration",
            "ad_play_duration",
            "ad_play_time",
            "ad_close_timestamp",
            "ad_impression_count",
            "ad_impression_time",
            "ad_impression_timestamp",
            "ad_load_count",
            "ad_load_time",
            "ad_load_duration",
            "ad_load_timestamp",
            "ad_request_count",
            "ad_render_time",
            "ad_render_duration",
            "ad_fetch_time",
            "ad_fill_time",
            "ad_timeout",
            "ad_timeout_count",
            "ad_retry_count",
            "ad_retry_time",
            "ad_show_gap",
            "ad_show_position",
            "ad_show_index",
            "ad_click_ratio",
            "ad_show_ratio",
            "ad_refresh_count",
            "ad_refresh_interval",
        )
        for key in tracking:
            removed[key] = "12"
        for key in (
            "infoflow_task",
            "information_flow_activity",
            "business_welfare",
            "business_task",
            "flow_task",
            "flow_activity",
            "stream_welfare",
            "stream_sticker",
            "business_nav",
            "flow_nav",
            "stream_nav",
            "business_splash",
            "flow_capsule",
            "stream_badge",
        ):
            removed[key] = {"title": "信息流推广"}
        preserved = {
            "brand_name": "作者品牌",
            "brand_id": "brand-1",
            "brand_info": {"name": "作者品牌"},
            "brand_data": {"id": "brand-2"},
            "brand_logo": "https://example.com/logo.png",
            "shop_card": {"id": "shop-card"},
            "product_card": {"id": "product-card"},
            "commerce_order": {"id": "order-1"},
            "commerce_card": {"id": "card-1"},
            "commerce_order_card": {"id": "card-2"},
            "guide_id": "guide-1",
            "guide_name": "阅读引导",
            "download_url": "https://example.com/book.epub",
            "app_open_time": "12:00",
            "short_drama_id": "sd-1",
            "short_drama_name": "普通短剧",
            "short_drama_type": "normal",
            "short_play_id": "sp-1",
            "mini_program_id": "mp-1",
            "drama_id": "drama-1",
            "drama_name": "普通短剧",
            "drama_type": "normal",
            "book_promo": {"book_id": "book-1"},
            "book_promo_id": "bp-1",
            "manhua_card": {"id": "mh-1"},
            "ai_tool_card": {"id": "tool-1"},
            "ai_tool_fab": {"id": "fab-1"},
            "ai_tool_pip": {"id": "pip-1"},
            "ai_drama_player": {"id": "player-1"},
            "ai_drama_close": {"id": "close-1"},
            "ad_count": "8",
            "pageAdShowCount": "9",
            "pageAdExposureCount": "10",
            "downloadCardCount": "11",
            "openScreenTime": "12",
            "chapter_content": "正常正文",
            "book_name": "书名",
        }
        switches = {
            "shop_welfare_show": True,
            "native_splash_enable": True,
            "ecommerce_activity_switch": True,
            "business_nav_show": True,
            "pangle_task_show": True,
            "flow_welfare_enable": True,
            "goods_sticker_show": True,
        }
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            **switches,
            **removed,
            **preserved,
        }
        body["elements"] = [
            {"type": "paragraph", "text": "正文一"},
            {"type": "shop_banner", "title": "商城横幅"},
            {"type": "ecommerce_welfare", "title": "电商福利"},
            {"type": "native_welfare", "title": "联盟福利"},
            {"type": "pangle_splash", "title": "穿山甲开屏"},
            {"type": "business_nav", "title": "商业导航"},
            {"type": "infoflow_task", "title": "信息流任务"},
            {"type": "goods_red_packet", "title": "商品红包"},
            {"type": "product_card", "title": "普通商品卡"},
            {"type": "shop_card", "title": "普通商城卡"},
            {"type": "brand_name", "title": "普通作者品牌"},
            {"type": "guide_config", "title": "普通引导配置"},
            {"type": "download", "title": "普通下载元素"},
            {"type": "advice", "title": "普通建议"},
            {"type": "paragraph", "text": "正文二"},
        ]
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(url, body, argument={"clean_api": 1}),
                self._response(
                    url,
                    body,
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                ),
            ],
        )
        payload = _json_body(_done(results[0]))
        for key in removed:
            self.assertNotIn(key, payload)
        for key, value in preserved.items():
            self.assertEqual(payload[key], value)
        for key in switches:
            self.assertFalse(payload[key])
        self.assertEqual(
            payload["elements"],
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "product_card", "title": "普通商品卡"},
                {"type": "shop_card", "title": "普通商城卡"},
                {"type": "brand_name", "title": "普通作者品牌"},
                {"type": "guide_config", "title": "普通引导配置"},
                {"type": "download", "title": "普通下载元素"},
                {"type": "advice", "title": "普通建议"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )
        second = _json_body(_done(results[1]))
        for key in (
            "native_popup",
            "union_popup",
            "pangle_popup",
            "gromore_popup",
            "shop_popup",
            "mall_popup",
            "goods_popup",
            "product_popup",
        ):
            self.assertEqual(second[key], removed[key])
        for key in (
            "ecommerce_popup",
            "shop_banner",
            "native_splash",
            "business_nav",
            "ad_show_duration",
            "infoflow_task",
        ):
            self.assertNotIn(key, second)

        camel_keys = (
            "nativeWelfare",
            "flowSticker",
            "streamBadge",
            "businessTask",
            "unionRedPacket",
            "pangleSplash",
            "gromoreSticker",
        )
        camel_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        key: {"title": "驼峰推广"},
                    },
                    argument={"clean_api": 1},
                )
                for key in camel_keys
            ],
        )
        for key, result in zip(camel_keys, camel_results):
            payload = _json_body(_done(result))
            self.assertNotIn(key, payload)


    def test_reader_v139_task_lottery_red_packet_tooltip_splash_and_widget_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        removed = {
            "tooltip_ad": {"id": "1"},
            "tooltip_banner": {"id": "1"},
            "red_packet_ad": {"id": "1"},
            "red_packet_banner": {"id": "1"},
            "redpacket_banner": {"id": "1"},
            "lottery_ad": {"id": "1"},
            "lottery_banner": {"id": "1"},
            "task_ad": {"id": "1"},
            "task_banner": {"id": "1"},
            "mission_ad": {"id": "1"},
            "mission_banner": {"id": "1"},
            "corner_ad": {"id": "1"},
            "corner_banner": {"id": "1"},
            "side_ad": {"id": "1"},
            "side_banner": {"id": "1"},
            "sticker_ad": {"id": "1"},
            "sticker_banner": {"id": "1"},
            "notice_ad": {"id": "1"},
            "notice_banner": {"id": "1"},
            "badge_ad": {"id": "1"},
            "badge_banner": {"id": "1"},
            "icon_ad": {"id": "1"},
            "icon_banner": {"id": "1"},
            "tag_ad": {"id": "1"},
            "tag_banner": {"id": "1"},
            "label_ad": {"id": "1"},
            "label_banner": {"id": "1"},
            "url_ad": {"id": "1"},
            "link_ad": {"id": "1"},
            "splash_banner": {"id": "1"},
            "launch_ad": {"id": "1"},
            "launch_banner": {"id": "1"},
            "side_ball": {"id": "1"},
            "corner_ball": {"id": "1"},
            "side_badge": {"id": "1"},
            "task_ball": {"id": "1"},
            "red_packet_ball": {"id": "1"},
            "lottery_ball": {"id": "1"},
            "shop_ball": {"id": "1"},
            "task_capsule": {"id": "1"},
            "sign_orb": {"id": "1"},
            "download_ball": {"id": "1"},
            "guide_capsule": {"id": "1"},
            "side_icon": {"id": "1"},
            "corner_sticker": {"id": "1"},
            "task_banner_url": "https://example.com/task",
            "task_banner_id": "1",
            "splash_ad_id": "1",
            "red_packet_ad_url": "https://example.com/red-packet",
            "tooltip_banner_url": "https://example.com/tooltip",
            "mission_banner_image": "https://example.com/mission.png",
            "sticker_banner_link": "https://example.com/sticker",
            "shop_task_banner": {"id": "1"},
        }
        switches = {
            "task_banner_show": True,
            "lottery_banner_show": True,
            "side_ball_show": True,
            "tooltip_banner_enable": True,
        }
        preserved = {
            "brand_name": "作者品牌",
            "brand_logo": "https://example.com/logo.png",
            "shop_card": {"id": "shop"},
            "product_card": {"id": "product"},
            "guide_config": {"id": "guide"},
            "download_url": "https://example.com/book",
            "app_open_time": "12:00",
            "task_id": "t1",
            "task_name": "正常任务",
            "task_progress": 3,
            "task_status": "ok",
            "task_url": "https://example.com/task-detail",
            "mission_title": "正常任务",
            "side_button": {"id": "side-button"},
            "side_config": {"id": "side-config"},
            "lottery_info": {"draw": 1},
            "red_packet_amount": "1.2",
            "reader_bottom_float_button": {"title": "普通悬浮按钮"},
            "reader_bottom_widget": {"title": "普通组件"},
            "reader_bottom_mask": {"title": "普通遮罩"},
            "chapter_content": "正文",
            "book_name": "书名",
        }
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "paragraphs": [{"type": "paragraph", "text": "正文"}],
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "task_banner", "title": "任务横幅"},
                {"type": "red_packet_banner", "title": "红包横幅"},
                {"type": "tooltip_banner", "title": "提示横幅"},
                {"type": "splash_banner", "title": "开屏横幅"},
                {"type": "side_badge", "title": "侧边角标"},
                {"type": "task_card", "title": "普通任务卡"},
                {"type": "side_button", "title": "普通侧边按钮"},
                {"type": "shop_card", "title": "商城卡"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        body.update(removed)
        body.update(switches)
        body.update(preserved)
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in removed:
            self.assertNotIn(key, payload)
        for key in switches:
            self.assertIs(payload.get(key), False)
        for key, value in preserved.items():
            self.assertEqual(payload.get(key), value)
        self.assertEqual(
            payload["elements"],
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "task_card", "title": "普通任务卡"},
                {"type": "side_button", "title": "普通侧边按钮"},
                {"type": "shop_card", "title": "商城卡"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )

        camel_keys = [
            "taskBanner",
            "lotteryBanner",
            "redPacketBanner",
            "tooltipBanner",
            "splashBanner",
            "launchBanner",
            "sideBadge",
            "taskBall",
            "shopBall",
            "sideBall",
            "redPacketBall",
            "taskBannerUrl",
            "taskBannerId",
            "taskBannerShow",
        ]
        camel_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        key: ({"title": "驼峰推广"} if not key.endswith("Show") else True),
                    },
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
                for key in camel_keys
            ],
        )
        for key, result in zip(camel_keys, camel_results):
            payload = _json_body(_done(result))
            if key.endswith("Show"):
                self.assertIs(payload.get(key), False)
            else:
                self.assertNotIn(key, payload)

        popup_camel_keys = ["taskFloat", "taskPopup", "redPacketTaskPopup"]
        popup_camel_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        key: {"title": "弹窗推广"},
                    },
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
                for key in popup_camel_keys
            ],
        )
        for key, result in zip(popup_camel_keys, popup_camel_results):
            self.assertEqual(_done(result), {})

    def test_dynamic_popup_v139_task_lottery_red_packet_tooltip_and_widget_categories(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        popup_keys = [
            "lottery_popup",
            "task_popup",
            "task_float",
            "lottery_dialog",
            "sign_task_popup",
            "corner_popup",
            "side_popup",
            "sticker_popup",
            "capsule_popup",
            "bubble_popup",
            "toast_popup",
            "notice_popup",
            "badge_popup",
            "icon_popup",
            "tag_popup",
            "label_popup",
            "button_popup",
            "tooltip_popup",
            "tip_popup",
            "hint_popup",
            "reminder_popup",
            "red_packet_task_popup",
            "welfare_task_popup",
            "activity_task_popup",
            "shop_task_popup",
            "mall_red_packet_popup",
            "ecommerce_lottery_popup",
            "native_task_popup",
            "drama_task_popup",
            "redPacketTaskPopup",
            "taskFloat",
            "lotteryPopup",
            "tooltipPopup",
            "sidePopup",
            "cornerPopup",
            "stickerPopup",
            "capsulePopup",
            "bubblePopup",
            "toastPopup",
            "noticePopup",
            "badgePopup",
            "iconPopup",
            "tagPopup",
            "labelPopup",
            "buttonPopup",
            "tipPopup",
            "hintPopup",
            "reminderPopup",
            "taskPopupButton",
            "taskFloatBall",
        ]
        body = {key: {"title": "推广弹窗"} for key in popup_keys}
        body.update({"task_float_show": True, "task_popup_show": True})
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in popup_keys:
            self.assertNotIn(key, payload)
        self.assertIs(payload.get("task_float_show"), False)
        self.assertIs(payload.get("task_popup_show"), False)

        preserved_body = {
            "lottery_popup": {"title": "抽奖弹窗"},
            "task_popup": {"title": "任务弹窗"},
            "task_float": {"title": "任务浮球"},
            "corner_popup": {"title": "角标弹窗"},
            "side_popup": {"title": "侧边弹窗"},
            "sticker_popup": {"title": "贴纸弹窗"},
            "tooltip_popup": {"title": "提示弹窗"},
            "redPacketTaskPopup": {"title": "红包任务弹窗"},
            "taskFloat": {"title": "任务浮球"},
            "taskFloatShow": True,
            "native_popup": {"title": "原生弹窗"},
        }
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    preserved_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        self.assertEqual(_done(result), {})


if __name__ == "__main__":
    unittest.main()
