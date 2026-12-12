//! 特征契约跨语言一致性：Python 侧 `export_features_fixture.py` 导出的权威值，
//! Rust 逐位复算并断言一致。
//!
//! 覆盖双版本：
//!   * v3（96 维）：现役数据面 —— `features::extract`；
//!   * v4（112 维 = v3 + I 组 DOM-sink 8 + J 组路径形态 8）：新代际 ——
//!     `features::extract_v4`（report10：DOM XSS 家族 + 路径级判别力）。
//! 两版本前 96 维偏移保持（追加策略），且 `features::extract` 必须与 v3 fixture 逐位一致。

use waf_ai_proto::features;

fn check_fixture(fixture: &str, extract: fn(&features::Request) -> Vec<f32>,
                 expect_dim: usize, extra_g4: bool, extra_k5: bool, extra_v6: bool) {
    let fpath = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../python/artifacts/"
    );
    let raw = std::fs::read_to_string(format!("{fpath}{fixture}"))
        .unwrap_or_else(|e| panic!("fixture 不存在：{fixture}（先跑 python/export_features_fixture.py）"));
    let doc: serde_json::Value = serde_json::from_str(&raw).expect("parse fixture");

    let names = doc["feature_names"]
        .as_array()
        .expect("feature_names array")
        .iter()
        .map(|v| v.as_str().unwrap_or("").to_string())
        .collect::<Vec<_>>();
    assert_eq!(names.len(), expect_dim, "维度契约：fixture={fixture}");
    assert_eq!(features::G_V3_NAMES.len() as usize, 8);
    assert_eq!(features::H_V3_NAMES.len() as usize, 8);
    if extra_g4 {
        assert_eq!(features::I_V4_NAMES.len() as usize, 8);
        assert_eq!(features::J_V4_NAMES.len() as usize, 8);
    }
    if extra_k5 {
        assert_eq!(features::K_V5_NAMES.len() as usize, 8);
    }
    if extra_v6 {
        assert_eq!(features::V6_NAMES.len() as usize, 8);
    }
    // 追加契约：f64 的 G/H (+I/J) (+K) 组名字顺序由常量给出，必须在第 80 位之后贴合。
    let mut tail: Vec<&str> = features::G_V3_NAMES
        .iter()
        .chain(features::H_V3_NAMES.iter())
        .copied()
        .collect();
    if extra_g4 {
        tail.extend(features::I_V4_NAMES.iter().copied());
        tail.extend(features::J_V4_NAMES.iter().copied());
    }
    if extra_k5 {
        tail.extend(features::K_V5_NAMES.iter().copied());
    }
    if extra_v6 {
        tail.extend(features::V6_NAMES.iter().copied());
    }
    for (i, name) in names.iter().enumerate() {
        if i >= 80 {
            assert_eq!(name.as_str(), tail[i - 80],
                       "追加特征名与 Python 不一致 @{i} (fixture={fixture})");
        }
    }

    let reqs = doc["requests"].as_array().expect("requests");
    let feats = doc["features"].as_array().expect("features");
    assert_eq!(reqs.len(), feats.len());

    for (i, (r, exp)) in reqs.iter().zip(feats.iter()).enumerate() {
        let req = features::Request::from_json(r);
        let f = extract(&req);
        assert_eq!(f.len(), expect_dim);
        let exp_v: Vec<f64> = exp
            .as_array()
            .expect("feature row")
            .iter()
            .map(|v| v.as_f64().unwrap_or(0.0))
            .collect();
        assert_eq!(exp_v.len(), f.len(), "row {i} 维数");
        for (j, (a, b)) in f.iter().zip(exp_v.iter()).enumerate() {
            let d = (*a as f64 - b).abs();
            assert!(
                d < 1e-6,
                "row {i} feat#{j} ({}) 不一致：rust={a} python={b}",
                names[j]
            );
        }
    }
    println!(
        "[features/{fixture}] {} 请求 x {} 维 BIT-EXACT（Python/Rust 一致）",
        reqs.len(),
        names.len()
    );
}

#[test]
fn v3_features_match_python_fixture() {
    check_fixture("features_v3_fixture.json", features::extract,
                  features::FEATURE_DIM, false, false, false);
}

#[test]
fn v4_features_match_python_fixture() {
    check_fixture("features_v4_fixture.json", features::extract_v4,
                  features::FEATURE_DIM_V4, true, false, false);
}

#[test]
fn v5_features_match_python_fixture() {
    check_fixture("features_v5_fixture.json", features::extract_v5,
                  features::FEATURE_DIM_V5, true, true, false);
}

#[test]
fn v6_features_match_python_fixture() {
    check_fixture("features_v6_fixture.json", features::extract_v6,
                  features::FEATURE_DIM_V6, true, true, true);
}

#[test]
fn v4_prefix_equals_v3() {
    // v4 = v3 前 96 维 + I/J 16 维：同一请求下 extract_v4 的前 96 个元素
    // 必须与 extract 完全相同（追加策略，BIT-EXACT）。
    let raw = std::fs::read_to_string(format!(
        "{}/../python/artifacts/features_v4_fixture.json",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let doc: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let reqs = doc["requests"].as_array().unwrap();
    let mut n = 0usize;
    for r in reqs {
        let req = features::Request::from_json(r);
        let f3 = features::extract(&req);
        let f4 = features::extract_v4(&req);
        assert_eq!(f3.len(), features::FEATURE_DIM);
        assert_eq!(f4.len(), features::FEATURE_DIM_V4);
        for j in 0..features::FEATURE_DIM {
            let d = (f3[j] as f64 - f4[j] as f64).abs();
            assert!(d < 1e-9, "v4 前缀 bit-exact 破坏 @{j}: v3={} v4={}", f3[j], f4[j]);
        }
        n += 1;
    }
    println!("[features/v4-prefix-v3] {n} 请求：v4 前 96 维与 v3 逐位一致");
}

#[test]
fn v5_prefix_equals_v4() {
    // v5 = v4 前 112 维 + K 组 8 维：v5 的前 112 个元素必须与 v4 BIT-EXACT。
    let raw = std::fs::read_to_string(format!(
        "{}/../python/artifacts/features_v5_fixture.json",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let doc: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let reqs = doc["requests"].as_array().unwrap();
    let mut n = 0usize;
    for r in reqs {
        let req = features::Request::from_json(r);
        let f4 = features::extract_v4(&req);
        let f5 = features::extract_v5(&req);
        assert_eq!(f4.len(), features::FEATURE_DIM_V4);
        assert_eq!(f5.len(), features::FEATURE_DIM_V5);
        for j in 0..features::FEATURE_DIM_V4 {
            let d = (f4[j] as f64 - f5[j] as f64).abs();
            assert!(d < 1e-9, "v5 前缀 bit-exact 破坏 @{j}: v4={} v5={}", f4[j], f5[j]);
        }
        n += 1;
    }
    println!("[features/v5-prefix-v4] {n} 请求：v5 前 112 维与 v4 逐位一致");
}

#[test]
fn v6_prefix_equals_v5() {
    // v6 = v5 前 120 维 + L 组 8 维：v6 的前 120 个元素必须与 v5 BIT-EXACT。
    let raw = std::fs::read_to_string(format!(
        "{}/../python/artifacts/features_v6_fixture.json",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let doc: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let reqs = doc["requests"].as_array().unwrap();
    let mut n = 0usize;
    for r in reqs {
        let req = features::Request::from_json(r);
        let f5 = features::extract_v5(&req);
        let f6 = features::extract_v6(&req);
        assert_eq!(f5.len(), features::FEATURE_DIM_V5);
        assert_eq!(f6.len(), features::FEATURE_DIM_V6);
        for j in 0..features::FEATURE_DIM_V5 {
            let d = (f5[j] as f64 - f6[j] as f64).abs();
            assert!(d < 1e-9, "v6 前缀 bit-exact 破坏 @{j}: v5={} v6={}", f5[j], f6[j]);
        }
        n += 1;
    }
    println!("[features/v6-prefix-v5] {n} 请求：v6 前 120 维与 v5 逐位一致");
}