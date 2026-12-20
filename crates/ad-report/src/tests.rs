//! Focused rules; the `parity` records compare whole outputs.

use ad_model::{Changes, FeatureResult, File, Finding, Junk, Report, Timestamp};
use serde_json::Value;

use ad_lang::Lang;

use super::{csv::cell, render, render_in, text};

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
        version: env!("CARGO_PKG_VERSION").into(),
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
            s.contains(env!("CARGO_PKG_VERSION")) && s.contains("J-000001"),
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

fn example(name: &str) -> String {
    let path = format!("{}/../../examples/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn sample() -> Report {
    serde_json::from_str(&example("sample-findings.json")).unwrap_or_else(|e| panic!("{e}"))
}

fn written(lang: Lang, report: &Report, format: &str, feature: &str, share: bool) -> String {
    render_in(lang, report, format, feature, share).unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn indonesian_markdown_has_the_same_shape_as_english() {
    let report = sample();
    let en = written(Lang::En, &report, "markdown", "", false);
    let id = written(Lang::Id, &report, "markdown", "", false);
    assert!(id.starts_with("# Agent Doctor For Your Devices — Laporan tinjauan\n"));
    assert_eq!(
        en,
        render(&report, "markdown", "", false).unwrap_or_default()
    );
    let shape = |text: &str| {
        text.lines()
            .map(|line| {
                let start: String = line.chars().take_while(|c| "#|-* ".contains(*c)).collect();
                (start, line.matches('|').count())
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(shape(&en), shape(&id));
    // What was recorded is in both: IDs and paths.
    for finding in report.results.iter().flat_map(|r| r.findings.iter()) {
        assert!(id.contains(&finding.id) && en.contains(&finding.id));
    }
    // JSON and CSV are data and stay the same.
    for (format, feature) in [("json", ""), ("csv", "junk"), ("csv", "applications")] {
        assert_eq!(
            written(Lang::Id, &report, format, feature, true),
            written(Lang::En, &report, format, feature, true)
        );
    }
}

#[test]
fn indonesian_markdown_leaves_no_english_sentence() {
    let id = written(Lang::Id, &sample(), "markdown", "", false);
    let words = [
        " the ", " is ", " are ", " and ", " not ", " of ", " before ", " unknown", "UNKNOWN",
        "NEEDS", "Yes", "PARTIAL",
    ];
    // Sentences invented for the sample, so not in the catalog.
    let made_up = [
        "Synthetic category and age",
        "Loss of wanted data",
        "Use the OS interface",
        "Illustrative open metadata",
        "SYNTHETIC: not actual",
    ];
    let left: Vec<&str> = id
        .lines()
        .filter(|line| words.iter().any(|word| line.contains(word)))
        .filter(|line| !made_up.iter().any(|text| line.contains(text)))
        .collect();
    assert!(left.is_empty(), "{}", left.join("\n"));
}

#[test]
fn names_that_look_like_codes_are_not_translated() {
    let mut report = sample();
    for result in report.results.iter_mut() {
        for finding in result.findings.iter_mut() {
            if let Some(application) = finding.application.as_mut() {
                finding.title = "Exact content group".into();
                application.name = "UNKNOWN".into();
                application.version = Some("PARTIAL".into());
            }
            finding.paths = vec!["protected path".to_owned()].into();
        }
    }
    let id = written(Lang::Id, &report, "markdown", "applications", false);
    for name in [
        "— Exact content group",
        "| UNKNOWN |",
        "| PARTIAL |",
        "- protected path",
    ] {
        assert!(id.contains(name), "{name}");
    }
}

#[test]
fn every_recorded_field_has_an_indonesian_name() {
    fn keys(value: &Value, out: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                for (key, value) in map {
                    out.push(key.replace('_', " "));
                    keys(value, out);
                }
            }
            Value::Array(list) => list.iter().for_each(|value| keys(value, out)),
            _ => {}
        }
    }
    let report = sample();
    let mut all = Vec::new();
    keys(&serde_json::to_value(&report).unwrap_or_default(), &mut all);
    let id = written(Lang::Id, &report, "markdown", "", false);
    // Labels of nested fields are joined with " / ".
    let shown: Vec<&str> = id
        .lines()
        .filter_map(|line| line.strip_prefix("| ")?.split(" | ").next())
        .flat_map(|label| label.split(" / "))
        .collect();
    let left: Vec<&String> = all
        .iter()
        .filter(|key| key.contains(' ') && shown.contains(&key.as_str()))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    assert!(!id.contains("| false |") && !id.contains("| true |"));
}

/// The published examples are what this build writes for the sample report. After an
/// intended change: `UPDATE_EXAMPLES=1 cargo test -p ad-report published_examples`.
#[test]
fn published_examples_are_current() {
    let report = sample();
    assert_eq!(report.method, "synthetic", "never a device report");
    for (name, format, feature) in [
        ("sample-findings.json", "json", ""),
        ("sample-summary.md", "markdown", ""),
        ("sample-review.csv", "csv", "junk"),
        ("sample-duplicates.csv", "csv", "duplicates"),
    ] {
        let now = render(&report, format, feature, false).unwrap_or_else(|e| panic!("{e}"));
        if std::env::var_os("UPDATE_EXAMPLES").is_some() {
            let path = format!("{}/../../examples/{name}", env!("CARGO_MANIFEST_DIR"));
            assert!(std::fs::write(path, &now).is_ok());
        }
        assert!(now == example(name), "{name} is out of date");
    }
}

#[test]
fn share_safe_hides_every_feature_s_private_text() {
    let secret = "private-customer-secret-987";
    let mut report = sample();
    for result in report.results.iter_mut() {
        result.warnings.push(secret.into());
        for finding in result.findings.iter_mut() {
            finding.title = secret.into();
            if let Some(p) = &mut finding.performance {
                p.owner = Some(secret.into());
            }
            if let Some(a) = &mut finding.application {
                a.dependency_notes = secret.into();
                a.usage_provenance = secret.into();
            }
            for member in finding
                .duplicate
                .iter_mut()
                .flat_map(|d| d.members.iter_mut())
            {
                member.identity = secret.into();
            }
        }
    }
    let mut seen = 0;
    for feature in ad_model::FEATURES {
        for format in ["json", "markdown", "csv"] {
            let show =
                |share| render(&report, format, feature, share).unwrap_or_else(|e| panic!("{e}"));
            assert!(!show(true).contains(secret), "{format} {feature}");
            seen += usize::from(show(false).contains(secret));
        }
    }
    assert_eq!(seen, 12, "the secret was there to hide");
}

#[test]
fn an_unreadable_folder_still_gives_a_csv_row() {
    let mut report = synthetic();
    for result in report.results.iter_mut() {
        result.findings = Vec::new().into();
        result.coverage.status = "PERMISSION_DENIED".into();
    }
    let csv = render(&report, "csv", "junk", false).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(csv.lines().count(), 2, "{csv}");
    assert!(csv.contains("coverage") && csv.contains("PERMISSION_DENIED"));
}
