//! The sample report's decisions came from the Go CLI, which annotated findings with
//! the report timestamp. Strip them, annotate again, and every field must come back
//! identical. The `parity` records repeat this for the reports saved by its cases.

use ad_model::{FeatureResult, Report};

#[test]
fn rust_reproduces_go_decisions_for_the_sample_report() -> Result<(), String> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/sample-findings.json"
    );
    let json = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let report: Report = serde_json::from_str(&json).map_err(|e| e.to_string())?;
    assert_eq!(report.results.len(), 4);
    for result in &report.results {
        let stripped = FeatureResult {
            findings: result
                .findings
                .iter()
                .cloned()
                .map(|mut f| {
                    f.decision = None;
                    f
                })
                .collect(),
            ..result.clone()
        };
        let again = ad_decision::annotate(&stripped, &report.timestamp);
        for (go, rust) in result.findings.iter().zip(&again.findings) {
            assert_eq!(go, rust, "feature {}", result.feature);
        }
        assert_eq!(&again, result, "feature {}", result.feature);
    }
    Ok(())
}
