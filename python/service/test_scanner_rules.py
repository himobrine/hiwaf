"""扫描器规则包/授权白名单/候选导入/报表单元测试。"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from . import config, db, scanner_allowlist as allow_mod, scanner_rules, scanner_sources


def _pkg(version="1.0.0", rules=None):
    return {
        "schema": 1,
        "package_id": "scanner-fingerprint-v1",
        "version": version,
        "license": "internal",
        "block_line": 100,
        "observation_groups": [],
        "rules": rules if rules is not None else [
            {"id": "r-strong", "name": "strong", "category": "scanner",
             "match_type": "ua_contains", "pattern": "sqlmap/", "weight": 100,
             "action": "block", "enabled": True, "tags": ["strong"]},
            {"id": "r-weak", "name": "weak", "category": "scanner",
             "match_type": "ua_contains", "pattern": "nuclei", "weight": 40,
             "action": "score", "enabled": True, "tags": ["weak"]},
        ],
    }


class ScannerRulesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        root = Path(self.tmp.name)
        self.patches = [
            mock.patch.object(config, "DB_PATH", root / "console.db"),
            mock.patch.object(config, "LOG_DIR", root / "logs"),
            mock.patch.object(config, "SCANNER_RULES", root / "scanner.json"),
            mock.patch.object(config, "SCANNER_VERSIONS", root / "versions"),
            mock.patch.object(config, "SCANNER_ALLOWLIST", root / "allow.json"),
            mock.patch.object(config, "POLICY_JSON", root / "policy.json"),
        ]
        for p in self.patches:
            p.start()
        db.init()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    def test_validate_rejects_bad_weight_and_duplicate(self):
        bad = _pkg(rules=[
            {"id": "a", "category": "scanner", "match_type": "ua_contains",
             "pattern": "x", "weight": 5, "action": "score"},
            {"id": "b", "category": "scanner", "match_type": "ua_contains",
             "pattern": "y", "weight": 30, "action": "block"},
            {"id": "c", "category": "scanner", "match_type": "ua_contains",
             "pattern": "y", "weight": 40, "action": "score"},
        ])
        errs = scanner_rules.validate_package(bad)
        self.assertTrue(any("weight=5" in e for e in errs))
        self.assertTrue(any("b" in e and "block" in e for e in errs))
        self.assertTrue(any("重复规则" in e for e in errs))
        self.assertEqual(scanner_rules.validate_package(_pkg()), [])

    def test_save_versions_and_rollback(self):
        out = scanner_rules.save_package(_pkg("1.0.0"), "tester")
        self.assertTrue(out["info"]["present"])
        sha1 = out["sha1_16"]
        scanner_rules.save_package(_pkg("1.1.0"), "tester")
        self.assertEqual(scanner_rules.load_current()["version"], "1.1.0")
        versions = scanner_rules.list_versions()
        self.assertGreaterEqual(len(versions), 2)
        target = next(v for v in versions if v["version"] == "1.0.0")
        back = scanner_rules.rollback(target["name"], "tester")
        self.assertEqual(scanner_rules.load_current()["version"], "1.0.0")
        self.assertEqual(back["sha1_16"], sha1)
        # 审计落库
        self.assertGreaterEqual(db.scalar(
            "SELECT COUNT(*) AS n FROM audit WHERE action='scanner_package_rollback'",
            default=0), 1)

    def test_candidate_import_not_enabled_and_license_checked(self):
        scanner_rules.save_package(_pkg(), "tester")
        rules = [
            {"id": "imp-1", "name": "imported", "category": "scanner",
             "match_type": "ua_contains", "pattern": "dirsearch", "weight": 30,
             "action": "score"},
        ]
        out = scanner_rules.import_candidates("bad-user-agents", "GPL-3.0", rules,
                                              "tester")
        self.assertFalse(out["license_ok"])
        self.assertEqual(out["rejected_license"], 1)
        out2 = scanner_rules.import_candidates("projectdiscovery/useragent", "MIT", rules,
                                               "tester", source_url="https://example/x")
        self.assertTrue(out2["license_ok"])
        pending = scanner_rules.list_candidates("pending")
        self.assertEqual(len(pending), 1)
        cid = pending[0]["id"]
        scanner_rules.review_candidates([cid], "approve", "tester")
        applied = scanner_rules.apply_approved_candidates("tester")
        self.assertIn("imp-1", applied["added"])
        cur = scanner_rules.load_current()
        r = next(x for x in cur["rules"] if x["id"] == "imp-1")
        self.assertFalse(r["enabled"], "导入候选不能直接启用")

    def test_allowlist_crud_expiry_and_artifact(self):
        row = allow_mod.add(cidr="10.0.0.0/24", ua_contains="Nuclei",
                            expires_at=db.now_ms() + 3600_000,
                            approver="sec-boss", reason="authorized pentest",
                            actor="tester")
        self.assertTrue(row["active"])
        self.assertEqual(row["approver"], "sec-boss")
        doc = json.loads(Path(config.SCANNER_ALLOWLIST).read_text(encoding="utf-8"))
        self.assertEqual(len(doc["entries"]), 1)
        self.assertEqual(doc["entries"][0]["cidr"], "10.0.0.0/24")
        with self.assertRaises(ValueError):
            allow_mod.add(ip="10.0.0.1", ua_contains="x",
                          expires_at=db.now_ms() - 1, actor="tester")
        allow_mod.delete(row["id"], actor="tester")
        doc = json.loads(Path(config.SCANNER_ALLOWLIST).read_text(encoding="utf-8"))
        self.assertEqual(doc["entries"], [])

    def test_ingest_scanner_hit_and_report(self):
        eid = db.execute(
            "INSERT INTO events(ts, ingest_ts, method, path, action) VALUES(?,?,?,?,?)",
            (db.now_ms(), db.now_ms(), "GET", "/", "block"))
        out = {
            "package_id": "scanner-fingerprint-v1", "package_version": "1.0.0",
            "package_sha1_16": "abc", "score": 100.0, "would_block": True,
            "hits": [{"rule_id": "scanner-ua-sqlmap-01", "rule_name": "sqlmap",
                      "category": "scanner", "match_type": "ua_contains",
                      "matched_field": "ua", "matched_value_masked": "sq***/1",
                      "weight": 100, "action": "block", "effective_action": "block",
                      "observed": False, "window_stats": {"requests": 1}}],
        }
        conn = db.connect()
        n = scanner_rules.ingest_scanner_hit(conn, eid, db.now_ms(), out)
        conn.commit()
        conn.close()
        self.assertEqual(n, 1)
        hits = scanner_rules.hits_for_event(eid)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["rule_id"], "scanner-ua-sqlmap-01")
        rep = scanner_rules.reports_summary(days=7)
        self.assertEqual(rep["total_hits"], 1)
        self.assertEqual(rep["blocked_events"], 1)
        self.assertEqual(len(rep["by_rule"]), 1)
        self.assertEqual(len(rep["by_day"]), 1)
        # 可解释性检索
        found = scanner_rules.search_hits(rule="sqlmap", action="block")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["rule_id"], "scanner-ua-sqlmap-01")
        self.assertEqual(scanner_rules.search_hits(rule="not-exist"), [])
        # 日报/周报导出
        csv_text, media, fname = scanner_rules.report_export(days=1, fmt="csv")
        self.assertIn("text/csv", media)
        self.assertIn("scanner_report_daily_", fname)
        self.assertIn("scanner-ua-sqlmap-01", csv_text)
        js_text, media2, fname2 = scanner_rules.report_export(days=7, fmt="json")
        self.assertIn("application/json", media2)
        self.assertIn("scanner_report_weekly_", fname2)
        self.assertEqual(json.loads(js_text)["window_days"], 7)

    def test_public_source_parsers(self):
        # JSON 数组 / 对象 / 文本行 / Suricata content+pcre
        r1 = scanner_sources.parse_candidate_text(
            json.dumps(["Nmap Scripting Engine", {"pattern": "masscan/1.0"}]),
            source="bad-user-agents", license_name="MIT")
        self.assertEqual(len(r1), 2)
        self.assertTrue(all(x["enabled"] is False and x["action"] == "score" for x in r1))
        self.assertEqual({x["match_type"] for x in r1}, {"ua_contains"})
        r2 = scanner_sources.parse_candidate_text(
            "\n".join([
                "Zmap/1.0",
                "alert http any any -> any any (msg:\"Hacktool\"; flow:to_server,established; "
                "http.user_agent; content:\"sqlmap/\"; nocase; sid:1;)",
                "alert http any any -> any any (msg:\"PCRE\"; http.user_agent; "
                "pcre:\"/dirsearch\\/[0-9.]+/i\"; sid:2;)",
            ]),
            source="suricata-hacktool", license_name="GPL-2.0")
        self.assertEqual(len(r2), 3)
        self.assertTrue(any(x["match_type"] == "ua_regex" for x in r2))
        self.assertTrue(any(x["pattern"] == "sqlmap/" for x in r2))
        # 句柄去重 id 稳定
        self.assertEqual(r2[0]["id"], scanner_sources.parse_candidate_text(
            "Zmap/1.0", source="suricata-hacktool", license_name="GPL-2.0")[0]["id"])


if __name__ == "__main__":
    unittest.main()
