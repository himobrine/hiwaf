"""仲裁器（放行/误报复议）训练数据：候选池加载 + 污染剔除 + 确定性切分。

设计见 `C:\\Users\\lenovo\\.opencode\\plan\\arbiter-training-plan.md`（S1/S2）。
本模块只做**数据**，不训练、不读现役策略以外的产物。

三条硬约束（违反任意一条，实验结论就不可信）：

1. `calibration_pool.jsonl` 是监督/零日两条通道阈值的唯一标定依据，**只读**，
   任何进了它的请求都不许再进仲裁器训练集。
2. `training_keys.txt` 是现役模型训练指纹，命中的样本模型已经"背过"，
   不能拿它当"模型误拦的良性"证据。
3. 训练 / 标定 / 测试三份按请求指纹**确定性**切分，且同一条请求不跨侧。
   切分键 = sha1(请求指纹 + 家族 + 盐)，与文件顺序无关（避免有偏子集）。

良性与攻击都按**家族**（来源目录/数据集）分层，便于分族漏放统计。
"""
from __future__ import annotations

import glob
import hashlib
import json
import os
from typing import Dict, Iterable, List, Optional, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
ART = os.path.join(HERE, "artifacts")
TRAINDATA = os.path.abspath(os.path.join(HERE, "..", "traindata"))

REQ_KEYS = ("method", "path", "query", "body")
SPLITS = ("train", "calib", "test")


# ---------------------------------------------------------------------------
# 指纹与污染剔除
# ---------------------------------------------------------------------------
def req_key(s: Dict) -> str:
    """与 `realdata_waf.req_key` / `thresholds.req_key` 逐字相同的口径。

    这三处必须完全一致，否则 `training_keys.txt` / 校准池对不上，
    污染检查会静默失效（历史上这是"阈值偏乐观 8 倍"的来源）。
    """
    return "\x1f".join(str(s.get(k) or "") for k in REQ_KEYS)


def req_key_sha1(s: Dict) -> str:
    return hashlib.sha1(req_key(s).encode("utf-8", "replace")).hexdigest()


def load_fingerprints(art_dir: str = ART) -> Dict[str, set]:
    """返回 {'train': set, 'calib': set, 'testvec': set}。缺文件按空集处理并告警。"""
    out: Dict[str, set] = {"train": set(), "calib": set(), "testvec": set()}

    p = os.path.join(art_dir, "training_keys.txt")
    if os.path.exists(p):
        with open(p, "r", encoding="utf-8") as f:
            out["train"] = {line.strip() for line in f if line.strip()}
    else:
        print(f"[fp] 警告：缺少 {p}，无法做训练指纹剔除")

    p = os.path.join(art_dir, "calibration_pool.jsonl")
    if os.path.exists(p):
        with open(p, "r", encoding="utf-8") as f:
            out["calib"] = {req_key_sha1(json.loads(line)) for line in f if line.strip()}
    else:
        print(f"[fp] 警告：缺少 {p}，无法做校准池剔除")

    p = os.path.join(art_dir, "testvec.json")
    if os.path.exists(p):
        try:
            with open(p, "r", encoding="utf-8") as f:
                tv = json.load(f)
            out["testvec"] = {req_key_sha1(r) for r in (tv.get("requests") or [])}
        except (OSError, ValueError):
            print(f"[fp] 警告：{p} 解析失败，跳过 testvec 剔除")
    return out


# ---------------------------------------------------------------------------
# jsonl / 请求工具（不依赖 pandas）
# ---------------------------------------------------------------------------
def read_jsonl(path: str) -> List[Dict]:
    rows: List[Dict] = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def write_jsonl(path: str, rows: Iterable[Dict]) -> int:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    n = 0
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
            n += 1
    return n


def _slim(r: Dict, *, label: int, family: str, source: str) -> Dict:
    """只保留特征抽取真正会读的字段，避免把整条审计记录写进快照。"""
    out = {k: r.get(k) or "" for k in REQ_KEYS}
    for k in ("cookie", "ua", "referer", "headers"):
        v = r.get(k)
        if v:
            out[k] = v
    out.update({"label": int(label), "family": family, "source": source,
                "sha1": req_key_sha1(r)})
    return out


# ---------------------------------------------------------------------------
# 良性候选池
# ---------------------------------------------------------------------------
def benign_sources(traindata: str = TRAINDATA) -> List[Tuple[str, str]]:
    """(家族名, 路径) 列表，只收**良性**文件；parquet / FUR 另行处理。

    刻意**不含** `artifacts/calibration_pool.jsonl` 与其来源桶切片——
    那部分由调用方在指纹剔除后从 parquet 留出桶里取剩余的。
    """
    pats = [
        ("opaque", "opaque_token_v6/*benign*.jsonl"),
        ("richtext", "richtext_benign/*benign*.jsonl"),
        ("dvwa_login", "dvwa_login_v5/*benign*.jsonl"),
        ("csp_benign", "csp_bypass_v5/*benign*.jsonl"),
        ("domxss_benign", "domxss_v4/*benign*.jsonl"),
        ("sqli_benign", "sqli_bypass_v3/*benign*.jsonl"),
        ("xss_event_benign", "xss_event_v4e/*benign*.jsonl"),
    ]
    out: List[Tuple[str, str]] = []
    for fam, pat in pats:
        for p in sorted(glob.glob(os.path.join(traindata, pat))):
            out.append((fam, p))
    return out


def load_parquet_holdout(traindata: str = TRAINDATA,
                         exclude: Optional[set] = None) -> Tuple[List[Dict], Dict]:
    """`WAF Data v2` train 的**留出桶**（与训练桶互斥），再去掉校准池。

    留出桶规则与 `realdata_waf.build_dataset` 一致：
    `_bucket(req_text) >= BENIGN_TRAIN_PERMILLE`。校准池就是从这个桶里按
    `req_key_sha1` 排序取的前 12,000 条；这里把 12,000 条整段排除，
    剩下的才是"模型没见过、也没参与阈值标定"的良性。
    """
    from realdata_waf import (BENIGN_HOLDOUT_PERMILLE, BENIGN_TRAIN_PERMILLE,
                              _bucket, load_parquet, req_key_sha1, req_text)

    permille = BENIGN_TRAIN_PERMILLE + BENIGN_HOLDOUT_PERMILLE
    rows, stats = load_parquet("train", mode="benign", permille=permille, verbose=False)
    hold = [r for r in rows if _bucket(req_text(r)) >= BENIGN_TRAIN_PERMILLE]

    exclude = exclude or set()
    seen: set = set()
    keep: List[Dict] = []
    dropped_calib = 0
    for r in hold:
        k = req_key_sha1(r)
        if k in seen:
            continue
        seen.add(k)
        if k in exclude:
            dropped_calib += 1
            continue
        keep.append(r)

    info = {"rows_sampled": len(rows), "holdout_rows": len(hold), "unique": len(seen),
            "dropped_calibration_or_train": dropped_calib, "kept": len(keep),
            "parquet_stats": {k: stats.get(k) for k in
                              ("rows", "label_normal", "benign_suspect_dropped", "duplicates")}}
    return keep, info


def load_fur_test(traindata: str = TRAINDATA
                  ) -> Tuple[List[Dict], List[Dict], Dict]:
    """FUR-API `test.csv` -> (normal, anomaly, info)。

    正常段是**评估专用**（`realdata_waf.EXCLUDED` 明令不进黑基线训练）。
    anomaly 是**业务异常**、不是攻击子类，`load_fur_api` 会直接丢；但仲裁器
    未来要面对的恰恰是这类"看起来像攻击的正常业务"，所以单独返回，
    由调用方决定是否纳入（默认纳入，按 family 单列）。
    """
    import csv
    import io

    path = os.path.join(traindata, "FUR-API", "test.csv")
    if not os.path.exists(path):
        return [], [], {"missing": path}
    from realdata_waf import FUR_BODY_MISSING, _mk

    with open(path, "r", encoding="utf-8", errors="replace") as f:
        text = f.read()
    reader = csv.DictReader(io.StringIO(text))
    normal, anomaly = [], []
    for rec in reader:
        url = str(rec.get("request_url") or "").strip()
        if not url:
            continue
        body = str(rec.get("request_body") or "").strip()
        if body.lower() in FUR_BODY_MISSING:
            body = ""
        method = str(rec.get("method") or "GET").strip().upper()
        typ = str(rec.get("type") or "").strip().lower()
        row = _mk(method, url, body, 0, "fur-test")
        if typ == "normal":
            normal.append(row)
        elif typ == "anomaly":
            row["label"] = None           # 业务异常：不是攻击子类
            anomaly.append(row)
    return normal, anomaly, {"normal": len(normal), "anomaly": len(anomaly)}


# ---------------------------------------------------------------------------
# 攻击候选池
# ---------------------------------------------------------------------------
def attack_sources(traindata: str = TRAINDATA) -> List[Tuple[str, str]]:
    pats = [
        ("bypass_sqli", "sqli_bypass_v3/*attack*.jsonl"),
        ("bypass_domxss", "domxss_v4/*attack*.jsonl"),
        ("bypass_csp", "csp_bypass_v5/*attack*.jsonl"),
        ("opaque_atk", "opaque_token_v6/*attack*.jsonl"),
        ("xss_event_atk", "xss_event_v4e/*attack*.jsonl"),
    ]
    out: List[Tuple[str, str]] = []
    for fam, pat in pats:
        for p in sorted(glob.glob(os.path.join(traindata, pat))):
            out.append((fam, p))
    return out


# ---------------------------------------------------------------------------
# 切分
# ---------------------------------------------------------------------------
def split_of(row: Dict, ratios: Tuple[float, float, float] = (0.5, 0.2, 0.3),
             salt: str = "arbiter_v1") -> str:
    """确定性、按家族独立的三分切分（与文件顺序、池子大小无关）。

    用 `sha1(family|sha1|salt)` 的整数值取 [0,1000) 的桶，再按 ratios 映射。
    这样同一个家族内是随机均匀的；同一家族的 train/calib/test 规模
    不会因为某家族只有十几条而整体塌向一侧。
    """
    h = hashlib.sha1(f"{row.get('family')}|{row.get('sha1')}|{salt}"
                     .encode("utf-8", "replace")).hexdigest()
    b = int(h[:8], 16) % 1000
    t = ratios[0] * 1000
    c = (ratios[0] + ratios[1]) * 1000
    if b < t:
        return "train"
    if b < c:
        return "calib"
    return "test"


def hash_split_report(rows: List[Dict]) -> Dict:
    from collections import Counter
    c = Counter((r["family"], r["split"]) for r in rows)
    fams = sorted({f for f, _ in c})
    return {f: {s: int(c.get((f, s), 0)) for s in SPLITS} for f in fams}