//! Go-written JSON must load into the model and write back with equal values.
//! The parity harness repeats this on the documents the Go CLI saves during its
//! synthetic session cases.

use ad_model::{Report, ReviewState};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

fn round_trip<T: Serialize + DeserializeOwned>(json: &str) -> Result<T, String> {
    let original: Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let typed: T = serde_json::from_value(original.clone()).map_err(|e| e.to_string())?;
    let back = serde_json::to_value(&typed).map_err(|e| e.to_string())?;
    match first_difference(&original, &back, String::new()) {
        None => Ok(typed),
        Some(at) => Err(format!("value changed at {at}")),
    }
}

fn first_difference(a: &Value, b: &Value, at: String) -> Option<String> {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            x.keys()
                .chain(y.keys())
                .find_map(|k| match (x.get(k), y.get(k)) {
                    (Some(p), Some(q)) => first_difference(p, q, format!("{at}/{k}")),
                    _ => Some(format!("{at}/{k} (present on one side only)")),
                })
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => x
            .iter()
            .zip(y)
            .enumerate()
            .find_map(|(i, (p, q))| first_difference(p, q, format!("{at}/{i}"))),
        _ if a == b => None,
        _ => Some(format!("{at}: {a} became {b}")),
    }
}

#[test]
fn sample_report_round_trips_with_all_four_features() -> Result<(), String> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/sample-findings.json"
    );
    let json = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let report: Report = round_trip(&json)?;
    let findings: Vec<_> = report
        .results
        .iter()
        .flat_map(|r| r.findings.iter())
        .collect();
    assert!(findings.iter().any(|f| f.junk.is_some()));
    assert!(findings.iter().any(|f| f.duplicate.is_some()));
    assert!(findings.iter().any(|f| f.application.is_some()));
    assert!(findings.iter().any(|f| f.performance.is_some()));
    assert!(findings.iter().all(|f| f.decision.is_some()));
    Ok(())
}

#[test]
fn nil_lists_pointers_and_offsets_survive() -> Result<(), String> {
    let json = r#"{
      "schema_version": "1.0", "product": "agent-doctor", "version": "0.3.0",
      "scan_id": "scan-synthetic", "timestamp": "2026-10-29T08:15:30.25+07:00",
      "display_timezone": "Asia/Jakarta",
      "environment": {"os": "linux", "host_os": "linux", "architecture": "x",
        "type": "physical", "remote": false, "os_version": "", "tools": null,
        "limitations": []},
      "scope": {"roots": ["/synthetic"], "exclusions": null, "max_files": 10,
        "max_depth": 2, "max_bytes": 0},
      "selected_features": ["junk"], "method": "m", "elapsed_seconds": 0,
      "permissions": "p", "accuracy_notes": [],
      "results": [{"feature": "junk", "support": "SUPPORTED",
        "coverage": {"status": "COMPLETED", "visited": 1, "inaccessible": 0,
          "skipped": 0, "bytes_read": 0},
        "findings": null, "warnings": null, "errors": [], "observations": null,
        "collection_method": "walk"}],
      "actual_changes": {"files_removed": 0, "apps_uninstalled": 0,
        "processes_stopped": 0}
    }"#;
    let report: Report = round_trip(json)?;
    assert!(report.environment.tools.is_nil());
    assert!(!report.environment.limitations.is_nil());
    assert_eq!(report.timestamp.offset_seconds(), 7 * 3600);
    Ok(())
}

#[test]
fn review_state_round_trips_and_null_map_loads_as_empty() -> Result<(), String> {
    let json = r#"{"schema_version": "1.0", "scan_id": "scan-synthetic",
      "status": "ACTIVE", "decisions": {"D-000001": {"decision": "keep",
      "note": "", "updated_at": "2026-10-29T00:00:00.123Z"}}}"#;
    let state: ReviewState = round_trip(json)?;
    assert_eq!(state.decisions["D-000001"].decision, "keep");

    let nil: ReviewState =
        serde_json::from_str(r#"{"decisions": null}"#).map_err(|e| e.to_string())?;
    assert!(nil.decisions.is_empty());
    Ok(())
}

#[test]
fn missing_fields_take_go_zero_values_and_bad_times_are_refused() {
    let empty: Result<Report, _> = serde_json::from_str("{}");
    assert!(empty.is_ok_and(|r| r.timestamp.is_zero() && r.results.is_nil()));
    let bad: Result<Report, _> = serde_json::from_str(r#"{"timestamp": "yesterday"}"#);
    assert!(bad.is_err());
}
