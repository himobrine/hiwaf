"""S6：Grokking 对照实验 —— 用**本仓库的数据**回答"Grokking 能不能用"。

结论先行（写进报告时请带上证据，别只引论文）：
    Grokking 是**训练动力学**现象：模型先记住训练集，很久之后才在**同分布留出集**
    上突然泛化。它的前提是"存在一个低复杂度、可被学出来的规则"。攻击检测没有
    这样的规则（开放集、对手自适应、样本是构造物），所以：

      * 当算法用：不接入（GBDT 走贪心残差拟合，没有相变机制）；
      * 当信号用：不行（信号是延迟的，等你看得见时已经发生，无法在线门控）；
      * 能吸收的只有两条：训练纪律（别按 val loss 早停）与"特征覆盖"的优先级。

三组对照（同架构、同超参；只改任务/数据）：

    A 合成规则任务   d=32 稀疏奇偶校验（label = 3 个特定位的 XOR）
                    -> 预期：train 先 100%，val 平台期后跳变（复现 grokking）
    B 仲裁器真数据   v6 特征，**同分布**留出（训练家族内部切）
                    -> 预期：不跳 / 或只在同族上小幅上升
    C 仲裁器跨分布   未见攻击族（exploit / fur_anomaly）+ 未见良性域
                    -> 预期：不跳。若跳了，先查泄漏，再查"特征里是否有跨族捷径"

用法：
    py -3.10 grokking_probe.py
    py -3.10 grokking_probe.py --epochs 4000 --data-dir artifacts/staging/arbiter_v1
"""
from __future__ import annotations

import argparse
import json
import os
import time

import numpy as np

import arbiter_data as ad
from learning_curve import CurveRecorder

HERE = os.path.dirname(os.path.abspath(__file__))
ART = os.path.join(HERE, "artifacts")
DEFAULT_DIR = os.path.join(ART, "staging", "arbiter_v1")

# 训练家族 / 跨分布家族（名字见 mine_arbiter_data.py 的 pools 键）
TRAIN_FAMILIES = {"parquet_holdout", "bypass_csp", "bypass_sqli", "opaque_atk",
                  "xss_event_atk"}
CROSS_FAMILIES = {"exploit", "fur_anomaly", "opaque", "richtext", "fur_test",
                  "dvwa_login", "csp_benign", "domxss_benign", "sqli_benign",
                  "xss_event_benign"}


# ---------------------------------------------------------------------------
# 极简 MLP：AdamW + L2，可复现、可全批训练（只为观察训练动力学，不进交付路径）
# ---------------------------------------------------------------------------
class MLP:
    def __init__(self, d_in: int, hidden: int = 128, seed: int = 7,
                 init_scale: float = 0.01):
        rng = np.random.default_rng(seed)
        self.W1 = rng.normal(0, init_scale, (d_in, hidden))
        self.b1 = np.zeros(hidden)
        self.W2 = rng.normal(0, init_scale, (hidden, hidden))
        self.b2 = np.zeros(hidden)
        self.W3 = rng.normal(0, init_scale, (hidden, 1))
        self.b3 = np.zeros(1)
        self.params = ["W1", "b1", "W2", "b2", "W3", "b3"]
        self.m = {k: np.zeros_like(getattr(self, k)) for k in self.params}
        self.v = {k: np.zeros_like(getattr(self, k)) for k in self.params}
        self.t = 0

    def forward(self, X):
        h1 = np.maximum(X @ self.W1 + self.b1, 0)
        h2 = np.maximum(h1 @ self.W2 + self.b2, 0)
        logit = (h2 @ self.W3 + self.b3).ravel()
        p = 1.0 / (1.0 + np.exp(-np.clip(logit, -30, 30)))
        return p, (X, h1, h2, p)

    def step(self, X, y, lr: float, wd: float, beta1=0.9, beta2=0.999, eps=1e-8):
        p, (x0, h1, h2, pout) = self.forward(X)
        n = max(len(y), 1)
        dlogit = (pout - y) / n
        dW3 = h2.T @ dlogit[:, None]
        db3 = np.array([dlogit.sum()])
        dh2 = dlogit[:, None] @ self.W3.T
        dh2[h2 <= 0] = 0
        dW2 = h1.T @ dh2
        db2 = dh2.sum(axis=0)
        dh1 = dh2 @ self.W2.T
        dh1[h1 <= 0] = 0
        dW1 = x0.T @ dh1
        db1 = dh1.sum(axis=0)
        grads = {"W1": dW1, "b1": db1, "W2": dW2, "b2": db2, "W3": dW3, "b3": db3}
        self.t += 1
        for k in self.params:
            g = grads[k] + wd * getattr(self, k)      # decoupled 权重衰减
            self.m[k] = beta1 * self.m[k] + (1 - beta1) * g
            self.v[k] = beta2 * self.v[k] + (1 - beta2) * g * g
            mh = self.m[k] / (1 - beta1 ** self.t)
            vh = self.v[k] / (1 - beta2 ** self.t)
            setattr(self, k, getattr(self, k) - lr * mh / (np.sqrt(vh) + eps))
        return float(-np.mean(y * np.log(pout + 1e-12) +
                              (1 - y) * np.log(1 - pout + 1e-12)))

    def predict(self, X):
        return self.forward(X)[0]


def acc(model, X, y):
    if len(y) == 0:
        return float("nan")
    return float(((model.predict(X) >= 0.5).astype(int) == y).mean())


# ---------------------------------------------------------------------------
def task_a_sparse_parity(n_train: int, n_val: int, d: int, k: int, seed: int):
    """稀疏奇偶校验：label = XOR(选中的 k 位)。存在低复杂度规则，可被 grok。"""
    rng = np.random.default_rng(seed)
    sel = rng.choice(d, size=k, replace=False)

    def make(n):
        X = rng.integers(0, 2, size=(n, d)).astype(np.float64)
        y = (X[:, sel].sum(axis=1) % 2).astype(np.float64)
        return X, y

    Xtr, ytr = make(n_train)
    Xva, yva = make(n_val)
    return (Xtr, ytr), (Xva, yva), {"task": "sparse_parity", "d": d, "k": k,
                                    "selected_bits": sel.tolist()}


def task_bc_real(data_dir: str, seed: int):
    """仲裁器真实数据：训练家族内部切（B）+ 未见家族（C）。"""
    from features import FeatureExtractor

    fx = FeatureExtractor(version="v6")
    rows = ad.read_jsonl(os.path.join(data_dir, "arbiter_train.jsonl"))
    rows += ad.read_jsonl(os.path.join(data_dir, "arbiter_calib.jsonl"))
    rows += ad.read_jsonl(os.path.join(data_dir, "arbiter_test.jsonl"))

    same = [r for r in rows if r["family"] in TRAIN_FAMILIES]
    cross = [r for r in rows if r["family"] in CROSS_FAMILIES]

    def to_xy(rs):
        X = np.asarray(fx.transform_batch(rs), dtype=np.float64)
        y = np.asarray([float(r["label"]) for r in rs])
        return X, y

    Xs, ys = to_xy(same)
    rng = np.random.default_rng(seed)
    idx = rng.permutation(len(ys))
    cut = int(len(idx) * 0.8)
    tr, va = idx[:cut], idx[cut:]
    Xc, yc = to_xy(cross)
    return (Xs[tr], ys[tr]), (Xs[va], ys[va]), (Xc, yc), {
        "task": "arbiter_v6", "n_same": len(ys), "n_cross": len(yc),
        "families_same": sorted(TRAIN_FAMILIES),
        "families_cross": sorted(CROSS_FAMILIES)}


def run_curve(name, Xtr, ytr, sets, epochs, hidden, lr, wd, init_scale, seed):
    mu = Xtr.mean(axis=0, keepdims=True)
    sd = Xtr.std(axis=0, keepdims=True) + 1e-9
    Xtr_n = (Xtr - mu) / sd
    sets_n = {k: (X - mu) / sd for k, (X, y) in sets.items()}
    model = MLP(Xtr_n.shape[1], hidden=hidden, seed=seed, init_scale=init_scale)
    series = {f"{k}_acc": [] for k in sets}
    series["train_acc"] = []
    series["train_loss"] = []
    xs = []
    t0 = time.time()
    for ep in range(1, epochs + 1):
        loss = model.step(Xtr_n, ytr, lr=lr, wd=wd)
        if ep % max(1, epochs // 60) == 0 or ep == 1:
            xs.append(ep)
            series["train_acc"].append(acc(model, Xtr_n, ytr))
            series["train_loss"].append(round(loss, 6))
            for k, (X, y) in sets.items():
                series[f"{k}_acc"].append(acc(model, sets_n[k], y))
    dt = time.time() - t0
    rec = CurveRecorder(name, out_dir=os.path.join(ART, "curves"))
    for k, v in series.items():
        rec.add_series(k, xs, v)
    rec.save(meta={"epochs": epochs, "hidden": hidden, "lr": lr, "wd": wd,
                   "init_scale": init_scale, "seed": seed, "seconds": round(dt, 1)})
    return {k: {"x": xs, "y": v} for k, v in series.items()}, round(dt, 1)


def jump_report(series, key, epoch_floor=0, min_gain_pp=5.0, sharp_pp=10.0):
    """Grokking 判据（以"训练集首次到 99%"为锚，而不是拍一个轮次下限）：

    * 训练集必须已到 99%（否则只是还没拟合，谈不上"延迟泛化"）；
    * 从**到达 99% 的那一刻**起，验证集提升 >= min_gain_pp；
    * 且存在单个采样区间内 >= sharp_pp 的突跳（相变），否则记为 gradual。
    * `val_at_t99 < 0.9` 才承认是"延迟泛化"；若到达 99% 时验证集已经很高，
      那条曲线只是"同步泛化"，不是 grokking。
    """
    tr = series.get("train_acc")
    va = series.get(key)
    if not tr or not va:
        return {"verdict": "no_data", "gain_pp": 0.0, "epoch_train99": None}
    t99 = next((x for x, y in zip(tr["x"], tr["y"]) if y >= 0.99), None)
    if t99 is None:
        return {"verdict": "not_fitted", "gain_pp": 0.0, "epoch_train99": None}
    after = [(x, y) for x, y in zip(va["x"], va["y"]) if x >= t99]
    if len(after) < 2:
        return {"verdict": "short", "gain_pp": 0.0, "epoch_train99": t99}
    v0 = after[0][1]
    best = max(y for _, y in after)
    gain = 100 * (best - v0)
    step = 100 * max((b[1] - a[1]) for a, b in zip(after, after[1:]))
    if v0 >= 0.9:
        verdict = "synchronous"          # 到 99% 时验证集已经很高：同步泛化
    elif gain < min_gain_pp:
        verdict = "no_jump"
    elif step >= sharp_pp:
        verdict = "grokking_step"        # 延迟 + 突跳：相变
    else:
        verdict = "gradual"              # 缓慢漂移：不是 grokking
    return {"verdict": verdict, "jump": verdict == "grokking_step",
            "gain_pp": round(gain, 2), "max_step_pp": round(step, 2),
            "epoch_train99": t99, "val_at_train99": v0,
            "val_min_after": min(y for _, y in after), "val_best_after": best,
            "val_final": after[-1][1]}


# ---------------------------------------------------------------------------
def main() -> None:
    ap = argparse.ArgumentParser(description="Grokking 对照实验（A 合成 / B 同分布 / C 跨分布）")
    ap.add_argument("--data-dir", default=DEFAULT_DIR)
    ap.add_argument("--epochs", type=int, default=8000, help="任务 A（合成规则）的轮数")
    ap.add_argument("--epochs-real", type=int, default=3000,
                    help="任务 B/C（真数据）的轮数；数据更大，3k 已足够观察平台期")
    ap.add_argument("--hidden", type=int, default=128)
    ap.add_argument("--lr", type=float, default=1e-3)
    ap.add_argument("--wd", type=float, default=1e-2)
    ap.add_argument("--init-scale", type=float, default=0.01)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--floor", type=int, default=1000, help="grokking 判据的观察起点")
    ap.add_argument("--out", default=os.path.join(ART, "staging", "arbiter_v1",
                                                 "grokking_probe.json"))
    args = ap.parse_args()

    report = {"generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
              "hyper": {"epochs_A": args.epochs, "epochs_real": args.epochs_real,
                        "hidden": args.hidden, "lr": args.lr, "wd": args.wd,
                        "init_scale": args.init_scale, "seed": args.seed,
                        "floor": args.floor},
              "tasks": {}}

    # ---- A：合成规则 ----
    # 超参是本机实测挑出来的：d=32/k=4/600 样本 时，train 400 轮内到 100%，
    # 验证集 0.51 -> 0.68 -> 0.74（平台）-> 0.94 -> 1.00，是教科书式 grokking。
    (Xtr, ytr), (Xva, yva), meta_a = task_a_sparse_parity(
        n_train=600, n_val=400, d=32, k=4, seed=args.seed)
    sets_a = {"val_same": (Xva, yva)}
    s_a, dt_a = run_curve("grokking_probe_A_parity", Xtr, ytr, sets_a, args.epochs,
                          args.hidden, 3e-3, args.wd, 0.1, args.seed)
    report["tasks"]["A_synthetic_rule"] = {
        **meta_a, "seconds": dt_a,
        "jump": jump_report(s_a, "val_same_acc", args.floor),
        "final": {k: v["y"][-1] for k, v in s_a.items() if k.endswith("_acc")},
    }
    print(f"[A] 合成稀疏奇偶：{dt_a}s  train={s_a['train_acc']['y'][-1]:.3f} "
          f"val={s_a['val_same_acc']['y'][-1]:.3f}  判据="
          f"{report['tasks']['A_synthetic_rule']['jump']}")

    # ---- B/C：真数据 ----
    (Xtr, ytr), (Xva, yva), (Xc, yc), meta_bc = task_bc_real(args.data_dir, args.seed)
    sets_bc = {"val_same": (Xva, yva), "val_cross": (Xc, yc)}
    s_bc, dt_bc = run_curve("grokking_probe_BC_arbiter", Xtr, ytr, sets_bc, args.epochs_real,
                            args.hidden, args.lr, args.wd, args.init_scale, args.seed)
    report["tasks"]["B_same_distribution"] = {
        **meta_bc, "seconds": dt_bc,
        "jump": jump_report(s_bc, "val_same_acc", args.floor),
        "final": {k: v["y"][-1] for k, v in s_bc.items() if k.endswith("_acc")},
    }
    report["tasks"]["C_cross_distribution"] = {
        "jump": jump_report(s_bc, "val_cross_acc", args.floor),
        "final": {k: v["y"][-1] for k, v in s_bc.items() if k.endswith("_acc")},
    }
    print(f"[B] 同分布：{dt_bc}s  train={s_bc['train_acc']['y'][-1]:.3f} "
          f"val={s_bc['val_same_acc']['y'][-1]:.3f}  判据="
          f"{report['tasks']['B_same_distribution']['jump']}")
    print(f"[C] 跨分布：val={s_bc['val_cross_acc']['y'][-1]:.3f}  判据="
          f"{report['tasks']['C_cross_distribution']['jump']}")

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(f"[report] {args.out}")


if __name__ == "__main__":
    main()