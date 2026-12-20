//! Ports of `internal/core/decision/decision_test.go`, plus Rust-side checks.

use ad_model::{
    Application, Coverage, Decision, Duplicate, FeatureResult, File, Finding, Junk, List,
    Performance, Timestamp,
};

use super::{annotate, go_fixed3};

fn at() -> Timestamp {
    Timestamp::parse("2026-10-29T00:00:00Z").unwrap_or_default()
}

fn days_before(at: &Timestamp, days: i64) -> Timestamp {
    Timestamp::from_unix(at.unix_seconds() - days * 86_400, 0, 0).unwrap_or_default()
}

fn completed(f: Finding) -> FeatureResult {
    FeatureResult {
        coverage: Coverage {
            status: "COMPLETED".into(),
            ..Coverage::default()
        },
        findings: vec![f].into(),
        ..FeatureResult::default()
    }
}

fn result(f: Finding, at: &Timestamp) -> (Finding, Decision) {
    let annotated = annotate(&completed(f), at);
    let finding = annotated.findings[0].clone();
    let decision = finding.decision.clone().unwrap_or_default();
    (finding, decision)
}

fn contains(items: &List<String>, needle: &str) -> bool {
    items.join(" ").contains(needle)
}

fn app(a: Application) -> Finding {
    Finding {
        feature: "applications".into(),
        application: Some(a),
        ..Finding::default()
    }
}

fn junk(file: File, category: &str) -> Finding {
    Finding {
        feature: "junk".into(),
        junk: Some(Junk {
            file,
            category: category.into(),
            ..Junk::default()
        }),
        ..Finding::default()
    }
}

#[test]
fn application_unknowns_do_not_become_disuse() {
    let (_, d) = result(
        app(Application {
            name: "Editor".into(),
            location: Some("/Applications/Editor.app".into()),
            usage_reason: "Spotlight not indexed".into(),
            size_method: "not measured".into(),
            ..Application::default()
        }),
        &at(),
    );
    assert_eq!(d.state, "NEEDS_REVIEW");
    assert_eq!(d.potential_logical_bytes, None);
    assert!(contains(&d.missing_evidence, "Spotlight not indexed"));
    assert!(d.questions.len() >= 3 && !d.action_blockers.is_empty());
}

#[test]
fn application_measured_evidence_still_requires_user_choice() {
    let at = at();
    let mut a = Application {
        name: "App".into(),
        location: Some("/Applications/App.app".into()),
        install_size_bytes: Some(2048),
        size_status: "COMPLETED".into(),
        size_method: "bounded logical footprint".into(),
        last_usage: Some(days_before(&at, 180)),
        usage_provenance: "Spotlight last-used signal".into(),
        running: Some(true),
        ..Application::default()
    };
    let (_, d) = result(app(a.clone()), &at);
    assert_eq!(d.state, "NEEDS_REVIEW");
    assert_eq!(d.potential_logical_bytes, Some(2048));
    assert!(contains(&d.reasons, "180 days") && contains(&d.action_blockers, "Save work"));

    a.size_status = "PARTIAL".into();
    let (_, d) = result(app(a), &at);
    assert_eq!(d.potential_logical_bytes, None);
    assert!(contains(&d.missing_evidence, "lower bound"));
}

#[test]
fn system_and_component_apps_are_blocked() {
    for a in [
        Application {
            name: "System".into(),
            location: Some("/System/Applications/System.app".into()),
            ..Application::default()
        },
        Application {
            name: "Helper".into(),
            app_role: "HELPER".into(),
            ..Application::default()
        },
        Application {
            name: "Uninstaller".into(),
            app_role: "UNINSTALLER".into(),
            ..Application::default()
        },
    ] {
        let (f, d) = result(app(a), &at());
        assert_eq!(
            (d.state.as_str(), d.suggested_choice.as_str()),
            ("BLOCKED", "KEEP")
        );
        if f.application.as_ref().is_some_and(|a| a.name == "System") {
            assert_eq!(
                (f.risk.as_str(), f.recommendation.as_str()),
                ("PROTECTED", "DO_NOT_TOUCH")
            );
        }
    }
}

#[test]
fn junk_distinguishes_installer_from_installed_app() {
    let at = at();
    let file = File {
        path: "/synthetic/old.dmg".into(),
        size: 123,
        modified: days_before(&at, 90),
        hardlink: Some(false),
        ..File::default()
    };
    let (_, d) = result(junk(file, "installer"), &at);
    assert!(contains(&d.reasons, "would not uninstall") && contains(&d.reasons, "90 days"));
    assert_eq!(d.potential_logical_bytes, Some(123));
    assert_eq!(d.state, "NEEDS_REVIEW");
    assert!(d.questions.len() >= 3);
}

#[test]
fn duplicate_copy_context_and_verification_boundaries() {
    for (path, match_type, blocked) in [
        ("/synthetic/copy", "EXACT_CONTENT", false),
        ("/synthetic/public/uploads/copy", "EXACT_CONTENT", true),
        ("/synthetic/copy", "SIMILAR_IMAGE_REVIEW_ONLY", true),
    ] {
        let member = |p: &str| File {
            path: p.into(),
            hardlink: Some(false),
            ..File::default()
        };
        let f = Finding {
            feature: "duplicates".into(),
            duplicate: Some(Duplicate {
                match_type: match_type.into(),
                hash_algorithm: "SHA-256".into(),
                digest: "a".repeat(64),
                members: vec![member(path), member("/synthetic/second")].into(),
                logical_redundant_bytes: 20,
                ..Duplicate::default()
            }),
            ..Finding::default()
        };
        let (_, d) = result(f, &at());
        assert_eq!(d.state == "BLOCKED", blocked, "{path} {match_type}");
        assert!(d.questions.len() >= 3 && contains(&d.missing_evidence, "Physical storage"));
    }
}

#[test]
fn protected_and_cloud_files_never_become_removal_candidates() {
    for file in [
        File {
            path: "/synthetic/.env".into(),
            ..File::default()
        },
        File {
            path: "/synthetic/synced".into(),
            cloud: true,
            ..File::default()
        },
        File {
            path: "/synthetic/linked".into(),
            symlink: true,
            ..File::default()
        },
    ] {
        let (_, d) = result(junk(file, ""), &at());
        assert_eq!(
            (d.state.as_str(), d.suggested_choice.as_str()),
            ("BLOCKED", "DO_NOT_TOUCH")
        );
    }
}

#[test]
fn performance_needs_context_and_long_enough_sample() {
    let perf = |p: Performance| Finding {
        feature: "performance".into(),
        performance: Some(p),
        ..Finding::default()
    };
    let (_, d) = result(
        perf(Performance {
            pid: Some(1),
            observation_seconds: 0.2,
            ..Performance::default()
        }),
        &at(),
    );
    assert_eq!(
        (d.state.as_str(), d.suggested_choice.as_str()),
        ("OBSERVE", "OBSERVE_LONGER")
    );
    assert!(contains(&d.missing_evidence, "under one second"));
    assert!(contains(&d.reasons, "Process sampled for 0.200 seconds"));

    let (_, d) = result(
        perf(Performance {
            memory_pressure_reason: "No reliable source".into(),
            ..Performance::default()
        }),
        &at(),
    );
    assert!(contains(&d.missing_evidence, "No reliable source"));
    assert!(contains(&d.missing_evidence, "Available memory"));
}

#[test]
fn partial_coverage_and_original_left_unchanged() {
    let original = FeatureResult {
        coverage: Coverage {
            status: "PARTIAL".into(),
            ..Coverage::default()
        },
        findings: vec![junk(File::default(), "")].into(),
        ..FeatureResult::default()
    };
    let enriched = annotate(&original, &at());
    assert!(original.findings[0].decision.is_none());
    let d = enriched.findings[0].decision.clone().unwrap_or_default();
    assert!(contains(&d.missing_evidence, "coverage is PARTIAL"));
}

#[test]
fn every_decision_ends_with_the_no_approval_blocker() {
    let (_, d) = result(Finding::default(), &at());
    assert!(contains(
        &d.missing_evidence,
        "Feature-specific evidence is absent."
    ));
    assert!(
        d.action_blockers
            .last()
            .is_some_and(|b| b.starts_with("This read-only review is not execution approval."))
    );
}

#[test]
fn empty_findings_become_nil_like_go_append() {
    let r = FeatureResult {
        findings: List::empty(),
        ..FeatureResult::default()
    };
    assert!(annotate(&r, &at()).findings.is_nil());
}

#[test]
fn fixed_three_decimals_match_go() {
    // 0.0625 and 2.5625 are exact binary ties: Go rounds them to even.
    assert_eq!(go_fixed3(0.0625), "0.062");
    assert_eq!(go_fixed3(2.5625), "2.562");
    assert_eq!(go_fixed3(0.2), "0.200");
    assert_eq!(go_fixed3(f64::INFINITY), "+Inf");
}
