//! Markdown, JSON and per-feature CSV output, including share-safe redaction.
//!
//! Ported in Phase 4 from `internal/core/reports`, byte for byte: the same report
//! gives the same text as the Go CLI (checked by `parity report-diff`). The only
//! addition is that a share-safe report keeps this build's own version string.
//!
//! Markdown can also be written in Indonesian ([`render_in`]). English stays the
//! default and the text compared with Go; JSON and CSV are data for other programs
//! and keep their English fields in both languages.
//!
//! Everything in a report is untrusted text. [`text`] makes control and invisible
//! format characters visible for a terminal, Markdown and CSV cells are escaped
//! for their readers, and JSON keeps exact values behind `\uXXXX` escapes.

mod csv;
mod json;
mod markdown;
mod redact;

use std::fmt::{self, Write as _};

use ad_lang::Lang;
use ad_model::{FEATURES, FeatureResult, List, Report, is_format};
use ad_safety::go_quote;
use serde_json::Value;

pub use json::json;

/// A request the writers refuse, with Go's message.
#[derive(Debug, PartialEq, Eq)]
pub struct ReportError(String);

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ReportError {}

impl From<serde_json::Error> for ReportError {
    fn from(e: serde_json::Error) -> Self {
        Self(e.to_string())
    }
}

/// Go's `reports.Text`: untrusted text made safe for a terminal without hiding
/// control bytes.
pub fn text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() || is_format(c) {
            let _ = write!(out, "\\u{{{:04x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

/// The report as JSON, limited to `feature` unless it is empty, and redacted for
/// `share_safe`.
pub fn value(report: &Report, feature: &str, share_safe: bool) -> Result<Value, ReportError> {
    let mut value = if feature.is_empty() {
        serde_json::to_value(report)?
    } else {
        if !FEATURES.contains(&feature) {
            return Err(ReportError(format!(
                "unknown feature {}",
                go_quote(&text(feature))
            )));
        }
        let results: List<FeatureResult> = report
            .results
            .iter()
            .filter(|r| r.feature == feature)
            .cloned()
            .collect();
        serde_json::to_value(Report {
            results,
            selected_features: vec![feature.to_owned()].into(),
            ..report.clone()
        })?
    };
    if share_safe {
        redact::redact(&mut value, "");
    }
    Ok(value)
}

/// Go's `reports.Write`: the full selected inventory as `markdown`, `json` or
/// `csv`. CSV needs a single feature, so process samples cannot be confused with
/// files or applications.
pub fn render(
    report: &Report,
    format: &str,
    feature: &str,
    share_safe: bool,
) -> Result<String, ReportError> {
    render_in(Lang::En, report, format, feature, share_safe)
}

/// [`render`], with Markdown in the given language.
pub fn render_in(
    lang: Lang,
    report: &Report,
    format: &str,
    feature: &str,
    share_safe: bool,
) -> Result<String, ReportError> {
    // Go checks the feature, then the format, then renders.
    let value = value(report, feature, share_safe)?;
    match format {
        "json" => Ok(json(&value)?),
        "markdown" => Ok(markdown::render(lang, &value)),
        "csv" if feature.is_empty() => Err(ReportError("CSV requires --feature junk|performance|applications|duplicates; export each feature separately".into())),
        "csv" => Ok(csv::render(&value, feature)),
        _ => Err(ReportError("format must be markdown, json, or csv".into())),
    }
}

/// Go's `str`: a string as it is, anything else as compact JSON.
fn shown(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => json::compact(other),
    }
}

/// Go's `[]any` assertion: the items of a list, or none.
fn items(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

#[cfg(test)]
mod tests;
