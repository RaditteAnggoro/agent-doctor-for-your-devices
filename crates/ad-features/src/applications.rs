//! Installed-application metadata (Go's `internal/features/applications`).
//!
//! The inventory never infers that an app is unused and never reads, shows or
//! runs an uninstall command. Texts, order, caps and field values follow Go.

mod mac;
mod packages;
mod plist;

use std::io;
use std::time::SystemTime;

use ad_model::{Application, Coverage, Environment, FeatureResult, Finding, List, Timestamp};
use ad_scan::Cancel;

use crate::{Runner, native_run, strings};

const MAX_APPS: usize = 10_000;

/// One inventory record before it becomes a finding.
#[derive(Clone, Debug, Default)]
struct App {
    name: String,
    version: String,
    location: String,
    source: &'static str,
    size: Option<i64>,
    size_method: &'static str,
    details: Application,
}

const NOT_MEASURED: &str = "UNKNOWN: not measured";

/// Go's `applications.Collect`.
pub fn collect(cancel: &Cancel, env: &Environment) -> FeatureResult {
    let mut r = FeatureResult {
        feature: "applications".into(),
        support: "PARTIAL".into(),
        coverage: Coverage {
            status: "PARTIAL".into(),
            ..Coverage::default()
        },
        findings: List::empty(),
        warnings: List::empty(),
        errors: List::empty(),
        observations: List::empty(),
        collection_method: "bounded read-only native package / app metadata inventory".into(),
    };
    let run: Runner<'_> = &native_run;
    let apps = match env.os.as_str() {
        "darwin" => {
            let now = Timestamp::from_system_time(SystemTime::now());
            mac::apps_from_roots(cancel, &mut r, &mac::default_roots(), run, &now)
        }
        "linux" => packages::linux(cancel, &mut r, run, &|name| {
            ad_platform::tool(name).is_some()
        }),
        "windows" => packages::windows(cancel, &mut r, run),
        _ => {
            r.support = "UNSUPPORTED".into();
            r.coverage.status = "UNSUPPORTED".into();
            r.warnings
                .push("No application metadata collector for this OS.".into());
            return r;
        }
    };
    finish(cancel, env, r, apps)
}

/// The part of Go's `Collect` after the native inventory: order, cap, IDs and
/// the closing notes.
fn finish(
    cancel: &Cancel,
    env: &Environment,
    mut r: FeatureResult,
    mut apps: Vec<App>,
) -> FeatureResult {
    apps.sort_by(|a, b| (a.source, &a.name).cmp(&(b.source, &b.name)));
    if apps.len() >= MAX_APPS {
        r.coverage.skipped += count(apps.len() - MAX_APPS);
        apps.truncate(MAX_APPS);
        r.warnings.push("Inventory capped at 10000 entries.".into());
    }
    r.coverage.visited = count(apps.len());
    for (i, app) in apps.into_iter().enumerate() {
        let mut f = finding(app, &env.os);
        f.id = format!("A-{:06}", i + 1);
        r.findings.push(f);
    }
    if cancel.is_done() {
        r.coverage.status = "CANCELLED".into();
        r.warnings
            .push("Cancelled; inventory is incomplete.".into());
    }
    r.observations.push("Last usage, installed time, running state, related services and dependencies are UNKNOWN unless explicitly populated; installed does not mean unused.".into());
    r.warnings.push("Application metadata is a partial inventory, not a list of recommended uninstall targets. No usage tracking is collected.".into());
    for limitation in &env.limitations {
        r.warnings.push(limitation.clone());
    }
    r
}

fn count(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn or(value: &mut String, default: &str) {
    if value.is_empty() {
        default.clone_into(value);
    }
}

/// Go's `appFinding`.
fn finding(a: App, os: &str) -> Finding {
    let method = match os {
        "darwin" => {
            "Use the app vendor's official uninstall instructions or macOS application management; do not recursively remove bundles or related files."
        }
        "windows" => {
            "Use Windows Settings > Apps > Installed apps; inspect the app's official uninstall flow and dependencies."
        }
        _ => {
            "Use the package manager's official application details and uninstall documentation after checking dependencies; no uninstall command is generated."
        }
    };
    let optional = |s: &str| (!s.is_empty()).then(|| s.to_owned());
    let mut info = a.details;
    info.name.clone_from(&a.name);
    info.version = optional(&a.version);
    info.location = optional(&a.location);
    info.source = a.source.into();
    info.install_size_bytes = a.size;
    info.size_method = a.size_method.into();
    or(
        &mut info.size_status,
        if a.size.is_some() {
            "ESTIMATED"
        } else {
            "UNKNOWN"
        },
    );
    or(&mut info.app_role, "UNKNOWN");
    or(&mut info.usage_status, "UNKNOWN");
    or(
        &mut info.usage_provenance,
        "UNKNOWN: no reliable last-launch telemetry collected",
    );
    or(
        &mut info.usage_reason,
        "No supported usage-history collector for this inventory source; unknown does not mean unused.",
    );
    or(
        &mut info.running_reason,
        "Running state was not collected for this inventory source.",
    );
    info.related_services = List::empty();
    info.dependency_notes = "UNKNOWN; bundle namespace/name similarities are review hints, not dependency proof. Consult the source package manager/vendor before manual uninstall.".into();
    info.uninstall_method = method.into();
    let (risk, recommendation) = if info.system_app == Some(true) {
        ("PROTECTED", "DO_NOT_TOUCH")
    } else {
        ("UNKNOWN", "INSPECT")
    };
    let mut evidence = vec![
        format!("Metadata source: {}", a.source),
        format!("Size method: {}", info.size_method),
        format!("Usage source: {}", info.usage_provenance),
        format!("Usage interpretation: {}", info.usage_reason),
        format!("Running evidence: {}", info.running_reason),
    ];
    if matches!(info.app_role.as_str(), "HELPER" | "UNINSTALLER") {
        evidence.push(format!(
            "Name-based component role hint: {}; review with its parent product rather than independently removing it.",
            info.app_role
        ));
    }
    Finding {
        feature: "applications".into(),
        title: a.name,
        paths: info.location.iter().cloned().collect(),
        risk: risk.into(),
        confidence: "MEDIUM".into(),
        recommendation: recommendation.into(),
        why_flagged: "Installed application metadata for user review; activity and workflow needs require separate evidence.".into(),
        evidence: evidence.into(),
        limitations: strings(&[
            "Logical bundle size excludes external app data, caches and shared runtimes; it is not promised physical storage recovery.",
            "Inventory may include system libraries, dependencies and multiple package records.",
            "Unknown or old launch metadata does not establish disuse; filesystem modification time is not installation/update time.",
            "Related-app namespace hints are capped at 20 records and do not prove dependency. Measurements are not atomic snapshots.",
        ]),
        possible_consequences: "Uninstalling manually may remove tools needed by other applications, disrupt active work, require reinstallation or affect access to locally stored app data.".into(),
        manual_inspection: format!("Review size completeness, launch-source limitations, running state and system/component role. Confirm data backup, workflow needs and the vendor's official uninstall process. {method}"),
        application: Some(info),
        ..Finding::default()
    }
}

/// Go keeps probe output as bytes; names in it are shown as text.
fn text(output: io::Result<Vec<u8>>) -> io::Result<String> {
    output.map(|b| String::from_utf8_lossy(&b).into_owned())
}

#[cfg(test)]
mod tests;
