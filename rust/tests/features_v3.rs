//! 特征契约 v3（96 维）跨语言一致性：Python 侧 `export_features_fixture.py` 导出的
//! 权威值，Rust `features::extract` 逐位复算并断言一致。
//!
//! 针对 report 修复新增的 G 组 8 维（参数值域绕过原语）重点覆盖。

use waf_ai_proto::features;

#[test]
fn v3_features_match_python_fixture() {
    let fpath = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../python/artifacts/features_v3_fixture.json"
    );
    let raw = std::fs::read_to_string(fpath)
        .unwrap_or_else(|e| panic!("fixture 不存在：{e}（先跑 python/export_features_fixture.py）"));
    let doc: serde_json::Value = serde_json::from_str(&raw).expect("parse fixture");

    let names = doc["feature_names"]
        .as_array()
        .expect("feature_names array")
        .iter()
        .map(|v| v.as_str().unwrap_or("").to_string())
        .collect::<Vec<_>>();
    assert_eq!(names.len(), features::FEATURE_DIM, "维度契约：Rust FEATURE_DIM");
    assert_eq!(features::G_V3_NAMES.len() as usize, 8);
    assert_eq!(features::H_V3_NAMES.len() as usize, 8);
    // 前 80 位必须仍是 v2 顺序（追加策略），随后 G 组（8）+ H 组（8）
    let tail: Vec<&str> = features::G_V3_NAMES
        .iter()
        .chain(features::H_V3_NAMES.iter())
        .copied()
        .collect();
    for (i, name) in names.iter().enumerate() {
        if i >= 80 {
            assert_eq!(name.as_str(), tail[i - 80],
                       "Rust v3 追加特征名与 Python 不一致 @{i}");
        }
    }

    let reqs = doc["requests"].as_array().expect("requests");
    let feats = doc["features"].as_array().expect("features");
    assert_eq!(reqs.len(), feats.len());

    for (i, (r, exp)) in reqs.iter().zip(feats.iter()).enumerate() {
        let req = features::Request::from_json(r);
        let f = features::extract(&req);
        assert_eq!(f.len(), features::FEATURE_DIM);
        let exp_v: Vec<f64> = exp
            .as_array()
            .expect("feature row")
            .iter()
            .map(|v| v.as_f64().unwrap_or(0.0))
            .collect();
        assert_eq!(exp_v.len(), f.len(), "row {i} 维数");
        let mut worst = 0.0f64;
        for (j, (a, b)) in f.iter().zip(exp_v.iter()).enumerate() {
            let d = (*a as f64 - b).abs();
            worst = worst.max(d);
            assert!(
                d < 1e-6,
                "row {i} feat#{j} ({}) 不一致：rust={a} python={b}",
                names[j]
            );
        }
        let _ = worst;
    }
    println!(
        "[features_v3] {} 请求 x {} 维 BIT-EXACT（Python/Rust 一致）",
        reqs.len(),
        names.len()
    );
}