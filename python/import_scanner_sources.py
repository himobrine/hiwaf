"""从公开特征源导入扫描器候选规则（PRD FR-10）。

流程只到「候选池 pending」：
  拉取/读取 -> 解析 -> 去重入库 -> 人工审核 -> 灰度观察 -> 人工启用
本脚本不会直接修改现役规则包，也不会启用任何候选。

示例：
  py -3.10 python/import_scanner_sources.py --source bad-user-agents ^
      --license MIT --url https://example/bad-user-agents.json --actor admin
  py -3.10 python/import_scanner_sources.py --source suricata-hacktool ^
      --license GPL-2.0 --file hacktool.rules --actor admin
"""
from __future__ import annotations

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from service import config, db, scanner_rules, scanner_sources  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", required=True, help="来源名，如 projectdiscovery/useragent")
    ap.add_argument("--license", required=True, help="许可证（必须在允许清单内才会 pending）")
    ap.add_argument("--url", help="公开源 URL（http/https）")
    ap.add_argument("--file", help="本地源文件（离线场景）")
    ap.add_argument("--source-url", default="", help="记录到审计/候选表的来源 URL")
    ap.add_argument("--actor", default="cli", help="操作人（写审计）")
    ap.add_argument("--dry-run", action="store_true", help="只解析并打印候选数，不写库")
    args = ap.parse_args()
    if not args.url and not args.file:
        ap.error("需要 --url 或 --file 之一")

    if args.file:
        with open(args.file, "r", encoding="utf-8-sig", errors="replace") as f:
            text = f.read()
    else:
        text = scanner_sources.fetch_url(args.url)
    rules = scanner_sources.parse_candidate_text(
        text, source=args.source, license_name=args.license)
    print(f"[scanner-import] 解析候选 {len(rules)} 条（source={args.source}, license={args.license}）")
    if args.dry_run:
        for r in rules[:10]:
            print(f"  - {r['id']} {r['match_type']} {r['pattern'][:80]!r}")
        return 0
    db.init()
    out = scanner_rules.import_candidates(
        args.source, args.license, rules, args.actor,
        source_url=args.source_url or args.url or args.file or "")
    print(
        f"[scanner-import] 新增 {out['added']} / 跳过 {out['skipped']} / "
        f"许可证未通过 {out['rejected_license']}（候选池 pending，不自动启用）"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
