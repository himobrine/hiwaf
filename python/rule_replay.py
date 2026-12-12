# -*- coding: utf-8 -*-
"""规则通道回放（Rust 权威实现）——评估脚本共用。

给一批 row（method/path/query/body/ua/referer/cookie/headers/upload），
返回每行是否达到规则阻断线。仅用于评估/回归，不参与运行时判定。
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile

ROOT = os.path.dirname(os.path.abspath(__file__))
DEFAULT_BIN = r"E:\waf-target\release\waf-ai-proto.exe"
DEFAULT_RULES = os.path.join(ROOT, "artifacts", "rules_authoritative.json")

KEYS = ("method", "path", "query", "body", "ua", "referer", "cookie",
        "headers_text", "upload")


def rule_blocks(rows, rules_path: str = DEFAULT_RULES,
                bin_path: str = DEFAULT_BIN, timeout: int = 1800):
    if not rows:
        return []
    with tempfile.TemporaryDirectory(prefix="rulereplay_") as td:
        inp, outp = os.path.join(td, "in.jsonl"), os.path.join(td, "out.jsonl")
        with open(inp, "w", encoding="utf-8") as f:
            for i, r in enumerate(rows):
                rec = {}
                for k in KEYS:
                    if k == "headers_text":
                        rec[k] = r.get("headers_text") or r.get("headers") or ""
                    else:
                        rec[k] = r.get(k) or ""
                rec["id"] = f"r{i}"
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        p = subprocess.run([bin_path, "rules", "replay", "--rules", rules_path,
                            "--in", inp, "--out", outp],
                           capture_output=True, text=True, errors="replace",
                           timeout=timeout)
        if p.returncode != 0:
            raise RuntimeError(f"rules replay 失败：{p.returncode} {(p.stderr or '')[-800:]}")
        out = {}
        for line in open(outp, encoding="utf-8"):
            o = json.loads(line)
            out[o["id"]] = bool(o.get("block"))
        return [out[f"r{i}"] for i in range(len(rows))]