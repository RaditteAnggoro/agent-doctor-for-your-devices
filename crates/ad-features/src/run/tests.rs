//! Scan command checks and envelope, on synthetic temporary folders.

use std::time::Duration;

use ad_model::{Environment, Report};
use ad_scan::Cancel;

use crate::test_dir::TempDir;

use super::{Checked, Request, check, new_scan_id, scan};

fn native() -> Environment {
    Environment {
        os: "darwin".into(),
        host_os: "darwin".into(),
        kind: "native".into(),
        ..Environment::default()
    }
}

fn request(root: &str) -> Request {
    Request {
        roots: vec![root.to_owned()],
        features: vec!["junk".into(), "duplicates".into()],
        ..Request::default()
    }
}

fn checked(root: &str) -> Checked {
    check(&request(root), &native()).unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn checks_follow_go_order_and_messages() {
    let tmp = TempDir::new("run");
    let mut remote = native();
    remote.remote = true;
    remote.kind = "remote".into();
    let err = check(&request(&tmp.path()), &remote)
        .err()
        .unwrap_or_default();
    assert!(err.starts_with("execution environment remote"), "{err}");

    let mut bad = request(&tmp.path());
    bad.max_files = 0;
    assert!(check(&bad, &native()).is_err_and(|e| e.starts_with("invalid resource limits")));
    bad = request(&tmp.path());
    bad.timeout = Duration::from_secs(601);
    assert!(check(&bad, &native()).is_err_and(|e| e.starts_with("invalid resource limits")));

    bad = request(&tmp.path());
    bad.sample = Duration::from_millis(200);
    assert!(check(&bad, &native()).is_err_and(|e| e.starts_with("sample-duration must be")));
    for unknown in ["browser", ""] {
        bad = request(&tmp.path());
        bad.features = vec![unknown.into()];
        assert_eq!(
            check(&bad, &native()),
            Err("select --feature junk,performance,applications,duplicates or --all".into())
        );
    }

    bad = Request::default();
    assert!(check(&bad, &native()).is_err_and(|e| e.contains("explicit --scope")));

    for root in ["/", "../x"] {
        assert!(check(&request(root), &native()).is_err(), "{root}");
    }

    // Device metadata needs no folder; a confirmed environment is accepted.
    let metadata = Request {
        features: vec!["applications".into(), "performance".into()],
        exclusions: vec![format!("{}/a/../b", tmp.path())],
        confirm_environment: true,
        ..Request::default()
    };
    let ok = check(&metadata, &remote).unwrap_or_else(|e| panic!("{e}"));
    assert!(ok.scope.roots.is_empty());
    assert_eq!(ok.scope.exclusions.as_slice(), [tmp.join("b")]);

    let mut twice = request(&tmp.path());
    twice.features = vec!["duplicates".into(), " junk".into(), "duplicates".into()];
    let ok = check(&twice, &native()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(ok.features, ["duplicates", "junk"]);
    assert_eq!(ok.scope.roots.as_slice(), [tmp.path()]);
    assert_eq!((ok.scope.max_files, ok.scope.max_depth), (10_000, 12));
}

#[test]
fn scan_builds_go_envelope_and_round_trips() {
    let tmp = TempDir::new("run");
    tmp.file("a.txt", "same bytes");
    tmp.file("b.txt", "same bytes");
    let id = new_scan_id().unwrap_or_default();
    assert!(id.starts_with("scan-") && id.len() == 29, "{id}");
    let report = scan(
        &Cancel::new(),
        &checked(&tmp.path()),
        native(),
        "WIB".into(),
        id.clone(),
    );
    assert_eq!(report.scan_id, id);
    assert_eq!(report.schema_version, "1.0");
    assert_eq!(report.method, "read-only-v1");
    assert_eq!(report.display_timezone, "WIB");
    assert_eq!(report.selected_features.as_slice(), ["junk", "duplicates"]);
    let features: Vec<_> = report.results.iter().map(|r| r.feature.as_str()).collect();
    assert_eq!(features, ["junk", "duplicates"]);
    assert_eq!(
        report.results[1].findings.len(),
        1,
        "one exact duplicate group"
    );
    assert!(
        report.results[1].findings[0].decision.is_some(),
        "annotated"
    );
    assert_eq!(report.actual_changes.files_removed, 0);
    // Go writes empty lists here, never null.
    let value = serde_json::to_value(&report).unwrap_or_default();
    assert!(value["scope"]["exclusions"].is_array());

    let json = serde_json::to_string(&report).unwrap_or_else(|e| panic!("{e}"));
    let back: Report = serde_json::from_str(&json).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(back, report);
}

#[test]
fn cancelled_scan_skips_features_like_go() {
    let tmp = TempDir::new("run");
    tmp.file("a.txt", "x");
    let cancel = Cancel::new();
    cancel.cancel();
    let report = scan(
        &cancel,
        &checked(&tmp.path()),
        native(),
        "UTC".into(),
        "scan-c".into(),
    );
    for result in report.results.iter() {
        assert_eq!(result.support, "SKIPPED");
        assert_eq!(result.coverage.status, "CANCELLED");
        assert_eq!(
            result.warnings.as_slice(),
            ["Scan interrupted or time budget reached"]
        );
    }
}
