//! Focused rules; `parity report-diff` compares whole outputs with Go.

use ad_model::{Changes, FeatureResult, File, Finding, Junk, Report, Timestamp};
use serde_json::Value;

use super::{csv::cell, render, text};

fn synthetic() -> Report {
    let stamp = Timestamp::parse("2026-01-01T00:00:00Z").unwrap_or_default();
    let finding = Finding {
        id: "J-000001".into(),
        feature: "junk".into(),
        title: "=HYPERLINK(\"https://invalid.test\")\n\u{1b}[31m<script>[x](bad)".into(),
        paths: vec!["/synthetic/\u{202e}file\u{e0001}.tmp".to_owned()].into(),
        risk: "MODERATE".into(),
        junk: Some(Junk {
            file: File {
                path: "/synthetic/file.tmp".into(),
                size: 9_007_199_254_740_993,
                modified: stamp,
                ..File::default()
            },
            owning_app: Some("private-owner".into()),
            ..Junk::default()
        }),
        ..Finding::default()
    };
    Report {
        schema_version: "1.0".into(),
        version: "0.3.0-rust".into(),
        scan_id: "synthetic-scan-001".into(),
        timestamp: stamp,
        results: vec![FeatureResult {
            feature: "junk".into(),
            findings: vec![finding].into(),
            ..FeatureResult::default()
        }]
        .into(),
        actual_changes: Changes::default(),
        ..Report::default()
    }
}

fn out(format: &str, feature: &str, share: bool) -> String {
    render(&synthetic(), format, feature, share).unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn untrusted_text_cannot_act_in_any_format() {
    for format in ["json", "markdown", "csv"] {
        let s = out(format, "junk", false);
        assert!(!s.contains(['\u{1b}', '\u{202e}', '\u{e0001}']), "{format}");
        assert!(s.contains("9007199254740993"), "{format} keeps exact sizes");
    }
    assert!(!out("markdown", "", false).contains("<script>"));
    assert!(out("csv", "junk", false).contains("\"'=HYPERLINK("));
    for s in [
        "=1+1",
        "+SUM(A1)",
        "-2",
        "@call()",
        "\t=cmd()",
        "\r@cmd()",
        " \t+cmd()",
        "\u{202e}=cmd()",
    ] {
        assert!(cell(s).starts_with('\''), "{s:?}");
    }
    assert_eq!(cell("ordinary, 資料"), "ordinary, 資料");
    assert_eq!(text("a\u{7}\u{200b}"), "a\\u{0007}\\u{200b}");
}

#[test]
fn json_keeps_the_exact_decoded_values() {
    let back: Report =
        serde_json::from_str(&out("json", "", false)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(back, synthetic());
}

#[test]
fn share_safe_keeps_enumerations_and_this_build_only() {
    for format in ["json", "markdown", "csv"] {
        let s = out(format, "junk", true);
        for secret in [
            "/synthetic",
            "file.tmp",
            "private-owner",
            "scan-001",
            "HYPER",
        ] {
            assert!(!s.contains(secret), "{format} leaked {secret}");
        }
        assert!(
            s.contains("0.3.0-rust") && s.contains("J-000001"),
            "{format}"
        );
    }
    let v: Value = serde_json::from_str(&out("json", "", true)).unwrap_or_default();
    assert_eq!(v["scan_id"], "redacted-scan");
    assert_eq!(v["results"][0]["findings"][0]["risk"], "MODERATE");
}

#[test]
fn refuses_unknown_choices_with_go_messages() {
    let refuse = |format, feature| {
        render(&synthetic(), format, feature, false)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default()
    };
    assert_eq!(refuse("json", "x\ny"), r#"unknown feature "x\\u{000a}y""#);
    assert_eq!(refuse("html", ""), "format must be markdown, json, or csv");
    assert!(refuse("csv", "").starts_with("CSV requires --feature"));
}
