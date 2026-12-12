"""导出特征名，供 Python / Rust / 前端三处共用（**单一来源**）。

为什么需要它
------------
控制台的「请求取证详情」页要把 TreeSHAP 的 Top-K 贡献显示成**可读特征名**，而
特征顺序的唯一事实来源是 `features.py::FeatureExtractor._base_names()`。把名字固化成
JSON 后：

  * Rust `engine.rs` 加载它，按 `features.rs` 的 `push!` 顺序给贡献项贴名，
    并在启动期断言 `len(names) == FEATURE_DIM`（错位即失败，**不会静默算歪**）；
  * 前端只读这一份，不再自己写死字段名。

版本：默认 **v3**（96 维，现役数据面）；`--v4` 输出 112 维，`--v5` 输出 120 维，
`--v6` 输出 **128 维**（opaque token 上下文）。

用法：
    py -3.10 export_feature_names.py            # -> feature_names_v3.json（现役）
    py -3.10 export_feature_names.py --v4       # -> feature_names_v4.json
    py -3.10 export_feature_names.py --v5       # -> feature_names_v5.json
    py -3.10 export_feature_names.py --v6       # -> feature_names_v6.json
"""
from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ART = os.path.join(HERE, "artifacts")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--v4", action="store_true", help="导出 112 维 feature_names_v4.json")
    ap.add_argument("--v5", action="store_true", help="导出 120 维 feature_names_v5.json")
    ap.add_argument("--v6", action="store_true", help="导出 128 维 feature_names_v6.json")
    args = ap.parse_args()
    if sum([args.v4, args.v5, args.v6]) > 1:
        raise SystemExit("--v4 / --v5 / --v6 只能三选一")
    sys.path.insert(0, HERE)
    from features import FeatureExtractor  # noqa: E402

    version = ("v6" if args.v6 else "v5" if args.v5
               else "v4" if args.v4 else "v3")
    out = os.path.join(ART, f"feature_names_{version}.json")
    expect_dim = {"v6": 128, "v5": 120, "v4": 112, "v3": 96}[version]

    fx = FeatureExtractor(version=version)
    names = list(fx.names)
    if len(names) != expect_dim:
        raise SystemExit(
            f"[names] 维度不符：{len(names)} != {expect_dim}（{version}）。"
            f"特征契约变了就必须同步 rust/src/features.rs 的 push! 顺序与 FEATURE_DIM。"
        )
    if len(set(names)) != len(names):
        dup = sorted({n for n in names if names.count(n) > 1})
        raise SystemExit(f"[names] 存在重名特征：{dup}")

    doc = {
        "version": version,
        "dim": len(names),
        "source": "python/features.py::FeatureExtractor._base_names()",
        "note": "Rust rust/src/features.rs 的 push! 顺序必须与此一致（启动期断言 dim）。",
        "names": names,
    }
    os.makedirs(ART, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=2)
    print(f"[names] {len(names)} 维 -> {os.path.relpath(out, HERE)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
