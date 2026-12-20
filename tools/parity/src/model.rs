//! Model fidelity: every JSON document the CLI saved in the fixture's private
//! session folder must load into `ad-model` types and write back with equal
//! values, match its published schema, and re-annotating each report's findings in Rust must reproduce its
//! decisions.

use std::fs;
use std::path::{Path, PathBuf};

use ad_model::{ActionOutcome, FeatureResult, Plan, Report, ReviewState};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

/// Returns how many documents were checked, or the problems found.
pub fn check_saved_documents(dir: &Path) -> Result<usize, Vec<String>> {
    let mut files = Vec::new();
    collect_json(dir, &mut files).map_err(|e| vec![format!("{}: {e}", dir.display())])?;
    files.sort();
    let mut problems = Vec::new();
    let (mut reports, mut reviews) = (0, 0);
    for path in &files {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        let result = match fs::read_to_string(path) {
            Err(e) => Err(e.to_string()),
            Ok(text) if name.ends_with(".review.json") => {
                reviews += 1;
                round_trip::<ReviewState>(&text, "review-state")
            }
            Ok(text) if name.ends_with(".plan.json") => round_trip::<Plan>(&text, "action-plan"),
            // No case applies a plan, so only the made-up journal may appear.
            Ok(text) if name.strip_suffix(".outcome.json") == Some(crate::cases::JOURNALED) => {
                round_trip::<ActionOutcome>(&text, "action-outcome")
            }
            Ok(_) if name.ends_with(".outcome.json") => Err("unexpected action document".into()),
            Ok(text) => {
                reports += 1;
                round_trip::<Report>(&text, "scan-report").and_then(|()| decisions_match(&text))
            }
        };
        if let Err(problem) = result {
            problems.push(format!("MODEL {name}: {problem}"));
        }
    }
    // The same folder through the Rust session store, with the permissions it has.
    let store = ad_session::SessionStore::new(dir);
    match store.list() {
        Ok(ids) if ids.len() == reports => {
            for id in &ids {
                if let Err(e) = store.load(id).and_then(|_| store.state(id)) {
                    problems.push(format!("MODEL session store {id}: {e}"));
                }
            }
        }
        Ok(ids) => problems.push(format!(
            "MODEL session store listed {} of {reports} reports",
            ids.len()
        )),
        Err(e) => problems.push(format!("MODEL session store: {e}")),
    }
    if reports == 0 || reviews == 0 {
        problems.push(format!(
            "MODEL expected a saved report and review state, found {reports} and {reviews}"
        ));
    }
    if problems.is_empty() {
        Ok(files.len())
    } else {
        Err(problems)
    }
}

fn collect_json(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let path = entry.path();
        if kind.is_dir() {
            collect_json(&path, out)?;
        } else if kind.is_file() && path.extension().is_some_and(|e| e == "json") {
            out.push(path);
        }
    }
    Ok(())
}

/// The CLI annotates findings with the report timestamp as scan time, so Rust
/// must rebuild exactly the same decisions from the stripped findings.
fn decisions_match(json: &str) -> Result<(), String> {
    let report: Report = serde_json::from_str(json).map_err(|e| e.to_string())?;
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
        if ad_decision::annotate(&stripped, &report.timestamp) != *result {
            return Err(format!("decisions differ for feature {}", result.feature));
        }
    }
    Ok(())
}

fn round_trip<T: Serialize + DeserializeOwned>(json: &str, schema: &str) -> Result<(), String> {
    let original: Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    crate::schemas::check(&format!("{schema}.schema.json"), &original)?;
    let typed: T = serde_json::from_value(original.clone()).map_err(|e| e.to_string())?;
    let back = serde_json::to_value(&typed).map_err(|e| e.to_string())?;
    match first_difference(&original, &back, String::new()) {
        None => Ok(()),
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
        // Only the location is reported: values may hold synthetic fixture paths.
        _ if a == b => None,
        _ => Some(at),
    }
}

#[cfg(test)]
mod tests {
    use super::{check_saved_documents, first_difference};
    use serde_json::json;

    #[test]
    fn reports_where_a_value_changed() {
        let a = json!({"x": [1, {"y": null}]});
        let b = json!({"x": [1, {"y": []}]});
        assert_eq!(first_difference(&a, &a, String::new()), None);
        assert_eq!(
            first_difference(&a, &b, String::new()).as_deref(),
            Some("/x/1/y")
        );
    }

    #[test]
    fn an_empty_session_folder_fails_instead_of_passing_silently() {
        let dir = std::env::temp_dir().join(format!("parity-model-{}", std::process::id()));
        let created = std::fs::create_dir(&dir);
        let result = check_saved_documents(&dir);
        let _ = std::fs::remove_dir(&dir);
        assert!(created.is_ok() && result.is_err());
    }
}
