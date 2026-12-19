"""`arbiter_data` / `calibrate_arbiter` / `grokking_probe` 的方法学回归测试。

钉死四件事——任何一条破了，仲裁器的结论就不可信：

1. 指纹口径与 `realdata_waf` / `thresholds` **逐字一致**（否则污染检查静默失效）；
2. 三分切分**确定性**且能覆盖 train/calib/test（否则同一条请求可能跨侧）；
3. 共形阈值在样本量不足时返回 `-inf`（不是"随便放行"）；
4. Grokking 判据能区分"突跳"与"缓慢漂移"、"同步泛化"（否则会把过拟合误判成相变）。

用法：
    py -3.10 -m unittest test_arbiter -v
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import numpy as np

import arbiter_data as ad
from calibrate_arbiter import conformal_q, rates_at_leak, wilson_interval
from grokking_probe import jump_report
from realdata_waf import req_key as waf_req_key
from realdata_waf import req_key_sha1 as waf_req_key_sha1


class TestFingerprint(unittest.TestCase):
    def test_key_matches_realdata_waf(self):
        row = {"method": "POST", "path": "/login", "query": "a=1", "body": "u=2"}
        self.assertEqual(ad.req_key(row), waf_req_key(row))
        self.assertEqual(ad.req_key_sha1(row), waf_req_key_sha1(row))

    def test_key_matches_thresholds(self):
        import thresholds
        row = {"method": "GET", "path": "/x", "query": "", "body": ""}
        self.assertEqual(ad.req_key(row), thresholds.req_key(row))

    def test_missing_fields_are_empty_not_none(self):
        self.assertEqual(ad.req_key({"path": "/a"}),
                         "\x1f/a\x1f\x1f")


class TestSplit(unittest.TestCase):
    def test_deterministic(self):
        row = {"family": "f", "sha1": "a" * 40}
        self.assertEqual(ad.split_of(row), ad.split_of(dict(row)))

    def test_covers_all_splits(self):
        seen = set()
        for i in range(300):
            seen.add(ad.split_of({"family": "f", "sha1": f"{i:040x}"}))
        self.assertEqual(seen, {"train", "calib", "test"})

    def test_salt_changes_assignment(self):
        row = {"family": "f", "sha1": "b" * 40}
        a = [ad.split_of(row, salt=f"s{i}") for i in range(20)]
        self.assertTrue(len(set(a)) >= 2, "切分盐没有生效，三分可能按顺序切")

    def test_family_scoped(self):
        """同一 sha1 在不同家族里应各自独立切分（按家族分层）。"""
        a = ad.split_of({"family": "x", "sha1": "c" * 40})
        b = ad.split_of({"family": "y", "sha1": "c" * 40})
        self.assertIsInstance(a, str)
        self.assertIsInstance(b, str)


class TestConformal(unittest.TestCase):
    def test_small_sample_yields_no_release(self):
        self.assertEqual(conformal_q(np.array([0.1, 0.2, 0.3]), 0.001),
                         float("-inf"))

    def test_quantile_is_monotone_in_delta(self):
        rng = np.random.default_rng(0)
        s = rng.random(5000)
        q1 = conformal_q(s, 0.001)
        q2 = conformal_q(s, 0.01)
        q3 = conformal_q(s, 0.05)
        self.assertLessEqual(q1, q2)
        self.assertLessEqual(q2, q3)

    def test_coverage_holds_on_heldout(self):
        rng = np.random.default_rng(1)
        cal = rng.random(2000)
        test = rng.random(20000)
        q = conformal_q(cal, 0.01)
        leak = float((test <= q).mean())
        self.assertLess(leak, 0.012)
        self.assertGreater(leak, 0.005)


class TestRatesAtLeak(unittest.TestCase):
    def test_respects_leak_budget(self):
        ben = np.array([0.01, 0.02, 0.03, 0.04])
        atk = np.array([0.5, 0.6, 0.7, 0.8])
        n_ben, n_atk = 10, 10
        for delta in (0.001, 0.01, 0.1):
            r = rates_at_leak(ben, atk, n_ben, n_atk, delta)
            self.assertLessEqual(r["leaked_attack"], max(delta * n_atk, 1e-9))
            self.assertLessEqual(r["released_benign"], len(ben))
            self.assertGreaterEqual(r["k"], 0)

    def test_perfect_separation_recovers_all(self):
        ben = np.array([0.0, 0.01])
        atk = np.array([0.9, 0.95])
        r = rates_at_leak(ben, atk, 2, 2, 0.01)
        self.assertEqual(r["released_benign"], 2)
        self.assertEqual(r["leaked_attack"], 0)

    def test_empty_inputs(self):
        r = rates_at_leak(np.array([]), np.array([0.9]), 10, 10, 0.01)
        self.assertEqual(r["released_benign"], 0)

    def test_wilson_interval_bounds(self):
        lo, hi = wilson_interval(39, 50)
        self.assertTrue(0 <= lo < 0.78 < hi <= 1)
        self.assertEqual(wilson_interval(0, 0), (0.0, 1.0))


def _curve(train_pts, val_pts):
    return {"train_acc": {"x": [p[0] for p in train_pts],
                          "y": [p[1] for p in train_pts]},
            "val_acc": {"x": [p[0] for p in val_pts],
                        "y": [p[1] for p in val_pts]}}


class TestJumpReport(unittest.TestCase):
    def test_grokking_step_detected(self):
        # train 很快 100%；val 先平台、再突跳 —— 教科书式 grokking
        s = _curve([(1, 0.5), (100, 1.0), (200, 1.0), (300, 1.0)],
                   [(1, 0.5), (100, 0.51), (200, 0.52), (300, 1.0)])
        r = jump_report(s, "val_acc")
        self.assertEqual(r["verdict"], "grokking_step")
        self.assertTrue(r["jump"])

    def test_gradual_drift_is_not_grokking(self):
        s = _curve([(1, 0.5), (100, 1.0), (200, 1.0), (300, 1.0)],
                   [(1, 0.5), (100, 0.55), (200, 0.60), (300, 0.65)])
        self.assertEqual(jump_report(s, "val_acc")["verdict"], "gradual")

    def test_synchronous_fit_is_not_grokking(self):
        s = _curve([(1, 0.9), (100, 1.0), (200, 1.0)],
                   [(1, 0.9), (100, 0.99), (200, 0.99)])
        self.assertEqual(jump_report(s, "val_acc")["verdict"], "synchronous")

    def test_unfitted_model_is_not_grokking(self):
        s = _curve([(1, 0.5), (100, 0.5), (200, 0.5)],
                   [(1, 0.5), (100, 0.5), (200, 0.5)])
        self.assertEqual(jump_report(s, "val_acc")["verdict"], "not_fitted")

    def test_degradation_is_not_grokking(self):
        # 真数据跨分布的实测形状：68% -> 27% -> 62%，从未超过起点
        s = _curve([(1, 0.9), (50, 1.0), (1000, 1.0)],
                   [(1, 0.7), (50, 0.68), (1000, 0.27), (2000, 0.62)])
        self.assertEqual(jump_report(s, "val_acc")["verdict"], "no_jump")


class TestRulesPatch(unittest.TestCase):
    """`fix_dom_sink_rules.py` 的护栏。

    现役规则集可能处于两种状态：**未打补丁**（正则 = EXPECT_OLD）或**已打补丁**
    （正则 = EDITS 里的新值）。两者都算合法；只有"第三种"才说明有人手工改过，
    补丁脚本必须**拒绝执行**而不是静默覆盖到别的地方。
    """

    def test_live_regex_is_old_or_patched(self):
        import fix_dom_sink_rules as fx
        path = os.path.join(HERE, "artifacts", "rules_authoritative.json")
        if not os.path.exists(path):
            self.skipTest("现役规则集不存在")
        with open(path, "r", encoding="utf-8") as f:
            doc = json.load(f)
        rules = {r.get("id"): r for r in doc.get("rules") or []}
        for rid in fx.EXPECT_OLD:
            self.assertIn(rid, rules, f"现役规则集缺少 {rid}")
            cur = rules[rid].get("regex")
            self.assertIn(cur, (fx.EXPECT_OLD[rid], fx.EDITS[rid][0]),
                          f"{rid} 的现役正则既不是补丁前也不是补丁后：{cur!r}")

    def test_candidate_only_touches_selected_rules(self):
        import fix_dom_sink_rules as fx
        # 用合成规则集测机制，不依赖现役文件当前处于哪个状态
        live = {"schema": 1, "ruleset_id": "t", "min_weight_to_block": 1.0,
                "rules": [{"id": rid, "regex": old, "action": "block", "weight": 1.0,
                           "scopes": ["full"]}
                          for rid, old in fx.EXPECT_OLD.items()]}
        live["rules"].append({"id": "unrelated", "regex": "(?i)zzz",
                              "action": "alert", "weight": 1.0, "scopes": ["full"]})
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "live.json")
            out = os.path.join(td, "cand.json")
            with open(src, "w", encoding="utf-8") as f:
                json.dump(live, f, ensure_ascii=False)
            fx.build_candidate(src, out, list(fx.EDITS))
            with open(out, "r", encoding="utf-8") as f:
                cand = json.load(f)
        live_rules = {r["id"]: r for r in live["rules"]}
        cand_rules = {r["id"]: r for r in cand["rules"]}
        self.assertEqual(set(live_rules), set(cand_rules))
        for rid, r in cand_rules.items():
            if rid in fx.EDITS:
                self.assertEqual(r["regex"], fx.EDITS[rid][0])
                self.assertIn("fp_patch", r.get("provenance") or {})
            else:
                self.assertEqual(r["regex"], live_rules[rid]["regex"])

    def test_drift_is_rejected(self):
        """手工改过的正则必须让补丁脚本拒绝执行。"""
        import fix_dom_sink_rules as fx
        live = {"schema": 1, "ruleset_id": "t", "rules": []}
        for rid, old in fx.EXPECT_OLD.items():
            regex = old if rid != "custom_waf_sqli_009" else old + "x"
            live["rules"].append({"id": rid, "regex": regex, "action": "block",
                                  "weight": 1.0, "scopes": ["full"]})
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "live.json")
            with open(src, "w", encoding="utf-8") as f:
                json.dump(live, f, ensure_ascii=False)
            with self.assertRaises(SystemExit):
                fx.build_candidate(src, os.path.join(td, "cand.json"))


if __name__ == "__main__":
    unittest.main()