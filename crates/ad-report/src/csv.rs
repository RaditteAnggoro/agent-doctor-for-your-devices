//! One CSV table per feature (Go's `writeCSV`): a row per finding, or per member
//! of a duplicate group, or a single coverage row when nothing was found.

use std::collections::{BTreeMap, BTreeSet};

use ad_model::is_format;
use serde_json::{Map, Value};

use crate::{items, shown, text};

type Row = BTreeMap<String, String>;

/// The members of `map` apart from `key`, as compact JSON.
fn without(map: &Value, key: &str) -> String {
    let rest: Map<String, Value> = map
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, _)| *k != key)
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    shown(&Value::Object(rest))
}

fn flatten(out: &mut Row, prefix: &str, value: &Value) {
    for (k, v) in value.as_object().into_iter().flatten() {
        if v.is_object() {
            flatten(out, &format!("{prefix}{k}."), v);
        } else {
            out.insert(format!("{prefix}{k}"), shown(v));
        }
    }
}

pub(crate) fn render(report: &Value, feature: &str) -> String {
    let mut rows: Vec<Row> = Vec::new();
    let scan_metadata = without(report, "results");
    for result in items(&report["results"]) {
        let findings = items(&result["findings"]);
        let common = [
            ("scan_id", shown(&report["scan_id"])),
            ("scan_metadata", scan_metadata.clone()),
            ("collection_metadata", without(result, "findings")),
            ("coverage", shown(&result["coverage"])),
        ]
        .map(|(k, v)| (k.to_owned(), v));
        if findings.is_empty() {
            let mut row = Row::from(common.clone());
            row.insert("record_type".into(), "coverage".into());
            row.insert("feature".into(), feature.into());
            rows.push(row);
        }
        for finding in findings {
            let mut row = Row::new();
            flatten(&mut row, "", finding);
            row.extend(common.clone());
            row.insert("record_type".into(), "finding".into());
            if feature != "duplicates" {
                rows.push(row);
                continue;
            }
            row.remove("duplicate.members");
            for (i, member) in items(&finding["duplicate"]["members"]).iter().enumerate() {
                let mut row = row.clone();
                row.insert("member_index".into(), (i + 1).to_string());
                flatten(&mut row, "member.", member);
                rows.push(row);
            }
        }
    }
    let mut header: BTreeSet<&str> = ["scan_id", "id", "feature", "coverage"].into();
    header.extend(rows.iter().flat_map(|row| row.keys().map(String::as_str)));
    let mut out = String::new();
    line(&mut out, header.iter().map(|k| (*k).to_owned()));
    for row in &rows {
        line(
            &mut out,
            header
                .iter()
                .map(|k| cell(row.get(*k).map_or("", String::as_str))),
        );
    }
    out
}

/// One record as Go's `encoding/csv` writes it.
fn line(out: &mut String, fields: impl Iterator<Item = String>) {
    for (i, field) in fields.enumerate() {
        if i > 0 {
            out.push(',');
        }
        let quote = field == r"\."
            || field.contains([',', '"', '\r', '\n'])
            || field.starts_with(char::is_whitespace);
        if quote {
            out.push('"');
            out.push_str(&field.replace('"', "\"\""));
            out.push('"');
        } else {
            out.push_str(&field);
        }
    }
    out.push('\n');
}

/// Go's `csvCell`. A value a spreadsheet could read as a formula gets a leading
/// apostrophe. Importers differ in which leading blanks and controls they skip
/// before looking for a formula, so the check looks past all of them.
pub(crate) fn cell(s: &str) -> String {
    let unseen = |c: char| c.is_control() || is_format(c);
    let visible = s.trim_start_matches(|c: char| c.is_whitespace() || unseen(c));
    if s.starts_with(unseen) || visible.starts_with(['=', '+', '-', '@']) {
        format!("'{}", text(s))
    } else {
        text(s)
    }
}
