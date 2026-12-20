//! The scan command shared by the UI (stage U1, ADR 0005) and `agent-doctor-rs
//! scan`: Go's `scan` branch in `internal/cli/run.go`.
//!
//! It only reads. Limits, scope rules, feature order, the cancelled-feature
//! result and the report envelope follow Go.

use std::time::{Duration, Instant, SystemTime};

use ad_model::{
    Changes, Coverage, Environment, FEATURES, FeatureResult, List, Report, Scope, Timestamp,
};
use ad_scan::{Cancel, walk};

use crate::{applications, duplicates, junk, performance};

/// Go's `buildinfo.ProductName`.
pub const PRODUCT: &str = "Agent Doctor For Your Devices";
/// The Go version this port matches, marked so a report says a Rust build wrote it.
pub const VERSION: &str = "0.3.0-rust";

/// What to scan and within which limits. Defaults are the CLI's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub roots: Vec<String>,
    pub exclusions: Vec<String>,
    pub features: Vec<String>,
    pub max_files: i64,
    pub max_depth: i64,
    pub max_bytes: i64,
    pub timeout: Duration,
    /// CPU observation window of the performance feature.
    pub sample: Duration,
    /// The user confirmed that a remote, container or subsystem environment is
    /// the one to scan.
    pub confirm_environment: bool,
}

impl Default for Request {
    fn default() -> Self {
        Self {
            roots: Vec::new(),
            exclusions: Vec::new(),
            features: FEATURES.iter().map(|f| (*f).to_owned()).collect(),
            max_files: 10_000,
            max_depth: 12,
            max_bytes: 1 << 30,
            timeout: Duration::from_secs(30),
            sample: performance::DEFAULT_SAMPLE,
            confirm_environment: false,
        }
    }
}

/// A request that passed every check: safe roots and known features.
#[derive(Clone, Debug, PartialEq)]
pub struct Checked {
    pub scope: Scope,
    pub features: Vec<String>,
    pub timeout: Duration,
    pub sample: Duration,
}

/// Whether a feature reads the chosen folders. The others read device metadata.
pub fn needs_scope(feature: &str) -> bool {
    matches!(feature, "junk" | "duplicates")
}

/// Go's checks, in Go's order and with Go's messages: environment, sample,
/// limits, features, explicit scope, then each root through `ad_safety::root`.
pub fn check(request: &Request, env: &Environment) -> Result<Checked, String> {
    let r = request;
    if (env.kind != "native" || env.remote) && !r.confirm_environment {
        return Err(format!(
            "execution environment {} (host {}): run doctor, then explicitly pass --confirm-environment to scan this environment",
            env.kind, env.host_os
        ));
    }
    if !performance::valid_sample(r.sample) {
        return Err("sample-duration must be between 1s and 30s".into());
    }
    if !(1..=100_000).contains(&r.max_files)
        || !(0..=64).contains(&r.max_depth)
        || !(0..=64 << 30).contains(&r.max_bytes)
        || r.timeout.is_zero()
        || r.timeout > Duration::from_secs(600)
    {
        return Err(
            "invalid resource limits: files 1..100000, depth 0..64, bytes 0..64GiB, timeout 0..10m"
                .into(),
        );
    }
    let mut features: Vec<String> = Vec::new();
    for f in &r.features {
        let f = f.trim();
        if !FEATURES.contains(&f) {
            return Err(unknown_feature());
        }
        if !features.iter().any(|seen| seen == f) {
            features.push(f.to_owned());
        }
    }
    if features.is_empty() {
        return Err(unknown_feature());
    }
    if r.roots.is_empty() && features.iter().any(|f| needs_scope(f)) {
        return Err(
            "filesystem scans require explicit --scope; --all grants no whole-disk permission"
                .into(),
        );
    }
    let mut roots = List::empty();
    for root in &r.roots {
        roots.push(ad_safety::root(root).map_err(|e| e.to_string())?);
    }
    let mut exclusions = List::empty();
    for path in &r.exclusions {
        exclusions.push(ad_safety::absolute(path).map_err(|e| e.to_string())?);
    }
    Ok(Checked {
        scope: Scope {
            roots,
            exclusions,
            max_files: r.max_files,
            max_depth: r.max_depth,
            max_bytes: r.max_bytes,
        },
        features,
        timeout: r.timeout,
        sample: r.sample,
    })
}

fn unknown_feature() -> String {
    format!("select --feature {} or --all", FEATURES.join(","))
}

/// A new `scan-` plus 24 hex characters ID from the OS random source.
pub fn new_scan_id() -> Option<String> {
    let mut bytes = [0u8; 12];
    getrandom::fill(&mut bytes).ok()?;
    Some(
        std::iter::once("scan-".to_owned())
            .chain(bytes.iter().map(|b| format!("{b:02x}")))
            .collect(),
    )
}

/// Runs the scan. `cancel` is checked between features as Go checks its
/// context; a feature reached after cancellation gets Go's SKIPPED result.
/// Nothing is changed on disk.
pub fn scan(
    cancel: &Cancel,
    checked: &Checked,
    env: Environment,
    zone: String,
    scan_id: String,
) -> Report {
    let now = Timestamp::from_system_time(SystemTime::now());
    scan_at(cancel, checked, env, zone, scan_id, now)
}

/// [`scan`] with a given start time, so a differential test can use the time
/// the Go scan recorded.
pub fn scan_at(
    cancel: &Cancel,
    checked: &Checked,
    env: Environment,
    zone: String,
    scan_id: String,
    timestamp: Timestamp,
) -> Report {
    let start = Instant::now();
    let mut report = Report {
        schema_version: "1.0".into(),
        product: PRODUCT.into(),
        version: VERSION.into(),
        scan_id,
        timestamp,
        display_timezone: zone,
        environment: env.clone(),
        scope: checked.scope.clone(),
        selected_features: checked.features.iter().cloned().collect(),
        method: "read-only-v1".into(),
        elapsed_seconds: 0.0,
        permissions: "current user only; no escalation".into(),
        accuracy_notes: List::from(vec![
            "No changes to file contents, applications or processes. Filesystem access time may be updated by the OS when reading.".to_owned(),
            "Unknown measurements remain null; snapshot evidence can become stale.".to_owned(),
        ]),
        results: List::empty(),
        actual_changes: Changes::default(),
    };
    let inventory = checked
        .features
        .iter()
        .any(|f| needs_scope(f))
        .then(|| walk(cancel, &checked.scope));
    for feature in &checked.features {
        if cancel.is_done() {
            report.results.push(FeatureResult {
                feature: feature.clone(),
                support: "SKIPPED".into(),
                coverage: Coverage {
                    status: "CANCELLED".into(),
                    ..Coverage::default()
                },
                findings: List::empty(),
                warnings: List::from(vec!["Scan interrupted or time budget reached".to_owned()]),
                ..FeatureResult::default()
            });
            continue;
        }
        let raw = match (feature.as_str(), &inventory) {
            ("junk", Some(inventory)) => junk::collect(inventory, &timestamp),
            ("duplicates", Some(inventory)) => {
                duplicates::collect(cancel, inventory, checked.scope.max_bytes)
            }
            ("performance", _) => performance::collect(cancel, &env, checked.sample),
            // `check` admits only the four features.
            _ => applications::collect(cancel, &env),
        };
        report.results.push(ad_decision::annotate(&raw, &timestamp));
    }
    report.elapsed_seconds = start.elapsed().as_secs_f64();
    report
}

#[cfg(test)]
mod tests;
