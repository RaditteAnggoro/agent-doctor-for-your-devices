//! Pure decision rules that prepare a finding for human review.
//!
//! No I/O and never an approval. Ported in Phase 1 from `internal/core/decision`;
//! every message is the Go text word for word, because saved reports and the
//! parity harness compare them. Decisions only explain evidence, unknowns and
//! questions: nothing here can plan, approve or run a removal.

use ad_model::{
    Application, Decision, Duplicate, FeatureResult, File, Finding, Junk, List, Performance,
    Timestamp, lower_slash, protected,
};

/// Adds a review decision to every finding of a newly collected result. The
/// input is left unchanged. Dates are compared with `at`, the scan time.
pub fn annotate(result: &FeatureResult, at: &Timestamp) -> FeatureResult {
    let mut result = result.clone();
    // Go copies with `append([]Finding(nil), ...)`, which turns an empty list nil.
    let findings = if result.findings.is_empty() {
        List::nil()
    } else {
        result
            .findings
            .iter()
            .map(|finding| annotate_finding(finding.clone(), &result.coverage.status, at))
            .collect()
    };
    result.findings = findings;
    result
}

fn annotate_finding(mut f: Finding, coverage: &str, at: &Timestamp) -> Finding {
    let mut d = Decision {
        state: "NEEDS_REVIEW".into(),
        suggested_choice: "INSPECT".into(),
        reasons: List::empty(),
        missing_evidence: List::empty(),
        action_blockers: List::empty(),
        questions: List::empty(),
        next_steps: List::empty(),
        ..Decision::default()
    };
    if let Some(application) = f.application.clone() {
        annotate_application(&mut f, &application, &mut d, at);
    } else if let Some(junk) = &f.junk {
        annotate_junk(junk, &mut d, at);
    } else if let Some(duplicate) = &f.duplicate {
        annotate_duplicate(duplicate, &mut d);
    } else if let Some(performance) = &f.performance {
        annotate_performance(performance, &mut d);
    } else {
        d.missing_evidence
            .push("Feature-specific evidence is absent.".into());
    }
    if coverage != "COMPLETED" {
        d.missing_evidence.push(format!(
            "Collection coverage is {coverage}; this is a scoped observation, not a complete device assessment."
        ));
    }
    d.action_blockers.push(
        "This read-only review is not execution approval. A later action requires exact targets, current identity checks, consequences and explicit user confirmation."
            .into(),
    );
    f.decision = Some(d);
    f
}

fn annotate_application(f: &mut Finding, a: &Application, d: &mut Decision, at: &Timestamp) {
    d.action_type = "MANUAL_UNINSTALL_REVIEW".into();
    d.reasons.push(
        "An installed application record is available; installation is not evidence of disuse."
            .into(),
    );
    match a.install_size_bytes {
        None => d.missing_evidence.push(format!(
            "Application footprint unknown: {}",
            known(&a.size_method, "not measured in this scan")
        )),
        Some(size) => {
            d.reasons.push(format!(
                "Bundle/package logical size: {size} bytes; method: {}; status: {}.",
                known(&a.size_method, "unknown"),
                known(&a.size_status, "not recorded in this scan")
            ));
            if a.size_status == "COMPLETED" {
                d.potential_logical_bytes = Some(size);
            } else {
                d.missing_evidence.push(
                    "A complete measured bundle footprint is unavailable; a partial total is a lower bound and package metadata may be an estimate."
                        .into(),
                );
            }
        }
    }
    match &a.last_usage {
        None => d.missing_evidence.push(format!(
            "Last-use evidence unknown: {}",
            known(&a.usage_reason, &a.usage_provenance)
        )),
        Some(used) if at.is_zero() || used.is_after(at) => d.missing_evidence.push(
            "Last-use timestamp cannot be compared reliably to this observation.".into(),
        ),
        Some(used) => d.reasons.push(format!(
            "Last-used source signal: {} ({} days before scan), source: {}. Opening metadata is not a complete activity history.",
            used.to_rfc3339_utc(),
            at.whole_days_since(used),
            known(&a.usage_provenance, "source not recorded")
        )),
    }
    match a.running {
        None => d.missing_evidence.push(format!(
            "Running state unknown: {}",
            known(&a.running_reason, "not collected")
        )),
        Some(true) => {
            d.reasons
                .push("The application was observed running in the process snapshot.".into());
            d.action_blockers.push(
                "Save work and decide how to close the application before any future uninstall; no process will be stopped by this review."
                    .into(),
            );
        }
        Some(false) => d.reasons.push(
            "No matching process was observed in the snapshot; this does not prove the application is unused."
                .into(),
        ),
    }
    d.missing_evidence.push(
        "Private app data, licenses, reliable installation time and actual dependency graph are not measured by the bundle inventory."
            .into(),
    );
    d.questions = strings(&[
        "Do you still use this app, including occasional or offline work?",
        "Does another tool, browser extension, VPN or security workflow depend on it?",
        "Which documents, settings and licenses need backup or retention?",
    ]);
    d.next_steps = strings(&[
        "Review the exact installation location, measured size and usage source.",
        "Check the vendor's official uninstall instructions; identify a dedicated uninstaller if required.",
        "Record keep, review-later, skip or mark-reviewed; choose exact app/data scope separately for a future phase.",
    ]);
    if !a.uninstall_method.is_empty() {
        d.next_steps.push(a.uninstall_method.clone());
    }
    let in_system_folder = a
        .location
        .as_deref()
        .is_some_and(|location| to_slash(location).starts_with("/System/"));
    if a.system_app == Some(true) || in_system_folder {
        d.state = "BLOCKED".into();
        d.suggested_choice = "KEEP".into();
        f.risk = "PROTECTED".into();
        f.recommendation = "DO_NOT_TOUCH".into();
        d.action_blockers.push(
            "System application: independent removal is outside this workflow; use OS-supported application management."
                .into(),
        );
    }
    if a.app_role == "HELPER" || a.app_role == "UNINSTALLER" {
        d.state = "BLOCKED".into();
        d.suggested_choice = "KEEP".into();
        d.action_blockers.push(
            "This record appears to be a helper or uninstaller. Review it with its parent product rather than removing the component independently."
                .into(),
        );
    }
    if !a.related_apps.is_empty() {
        d.reasons.push(
            "Related-app metadata hints exist; these are not proof of runtime dependencies.".into(),
        );
    }
}

fn annotate_junk(j: &Junk, d: &mut Decision, at: &Timestamp) {
    d.action_type = "MANUAL_FILE_REVIEW".into();
    d.reasons.push(format!(
        "Category {}; logical size {} bytes; modification time {}.",
        j.category,
        j.file.size,
        j.file.modified.to_rfc3339_utc()
    ));
    let modified = &j.file.modified;
    if !modified.is_zero() && !at.is_zero() && !modified.is_after(at) {
        d.reasons.push(format!(
            "{} days since modification; modification age is not last use.",
            at.whole_days_since(modified)
        ));
    }
    d.missing_evidence = strings(&[
        "Reliable last use and owning app activity are unknown.",
        "Backup/sync role and physical storage recovery are not established.",
    ]);
    d.questions = strings(&[
        "Is the file still needed for work, troubleshooting, restoration or offline use?",
        "Is this the only copy you need, and is a usable backup available?",
    ]);
    match j.category.as_str() {
        "installer" => {
            d.questions.push(
                "Do you still need this specific installer/version for reinstalling or offline recovery?"
                    .into(),
            );
            d.reasons.push(
                "An installer file is separate from an installed app; removing this file would not uninstall the application."
                    .into(),
            );
        }
        "user_cache" => d.questions.push(
            "Is the owning application or build active, and can you afford regeneration/download time?"
                .into(),
        ),
        "log" => d.questions.push(
            "Is this log needed for an active support, audit or troubleshooting case?".into(),
        ),
        _ => {}
    }
    d.next_steps = strings(&[
        "Inspect the exact path and its purpose, then record keep or review-later if uncertain.",
        "If later selected for file cleanup, review backup/sync propagation and an OS Trash recovery route before approving exact targets.",
    ]);
    d.potential_logical_bytes = Some(j.file.size);
    protect_file(&j.file, d);
}

fn annotate_duplicate(g: &Duplicate, d: &mut Decision) {
    d.action_type = "COMPARE_DUPLICATES".into();
    d.suggested_choice = "COMPARE_COPIES".into();
    d.reasons.push(format!(
        "{} members; {} / {} verification; logical redundant bytes {}.",
        g.members.len(),
        g.match_type,
        g.hash_algorithm,
        g.logical_redundant_bytes
    ));
    if g.match_type != "EXACT_CONTENT" || g.hash_algorithm != "SHA-256" || g.digest.is_empty() {
        d.state = "BLOCKED".into();
        d.action_blockers.push(
            "Exact full-content verification is absent; filename, size or visual similarity alone is insufficient."
                .into(),
        );
    }
    d.missing_evidence = strings(&[
        "The purpose, external references and backup role of each copy are unknown.",
        "Physical storage recovery, clones and snapshot sharing are unknown.",
    ]);
    d.questions = strings(&[
        "Which exact path should remain available, and which applications or projects reference each copy?",
        "Are these intentional backups, exports or app-managed uploads?",
        "Has each proposed removal target been revalidated since this scan?",
    ]);
    d.next_steps = strings(&[
        "Compare every member path, modification date, size and link flags.",
        "Choose a retained path explicitly; the displayed suggestion is only a neutral review starting point.",
        "Keep all app-managed or referenced copies until their owners and recovery requirements are established.",
    ]);
    for member in &g.members {
        protect_file(member, d);
        if managed(&member.path) {
            d.state = "BLOCKED".into();
            d.suggested_choice = "KEEP".into();
            d.action_blockers.push_unique(
                "A path looks like project, backup or managed upload data. Establish references and retention requirements before considering any removal."
                    .into(),
            );
        }
    }
    d.potential_logical_bytes = Some(g.logical_redundant_bytes);
}

fn annotate_performance(p: &Performance, d: &mut Decision) {
    d.action_type = "INVESTIGATE_PROCESS".into();
    d.state = "OBSERVE".into();
    d.suggested_choice = "OBSERVE_LONGER".into();
    d.reasons.push(
        "Resource measurements are observations, not proof of a persistent fault or a reason to uninstall an app."
            .into(),
    );
    if p.pid.is_some() {
        d.reasons.push(format!(
            "Process sampled for {} seconds; {}",
            go_fixed3(p.observation_seconds),
            p.cpu_semantics
        ));
        if p.observation_seconds < 1.0 {
            d.missing_evidence.push(
                "The observation window is under one second; collect a longer sample before attributing sustained load."
                    .into(),
            );
        }
        d.questions = strings(&[
            "Is this process supporting work you are actively doing?",
            "Does the resource load persist after the current task finishes?",
        ]);
        d.action_blockers.push(
            "Process ownership, dependencies and unsaved work must be understood before any later manual process action."
                .into(),
        );
        if p.process_name
            .as_deref()
            .is_some_and(|name| name.starts_with("/System/"))
        {
            d.action_blockers.push(
                "This is a system component; keep it running while investigating application workload."
                    .into(),
            );
        }
    } else if p.startup_source.is_some() {
        d.reasons.push(
            "Startup metadata presence is observed; enablement and startup impact were not measured."
                .into(),
        );
        d.missing_evidence.push(
            "Enabled/running state, parent-app ownership and dependencies are unknown.".into(),
        );
        d.questions =
            strings(&["Do you still need the parent application and its background features?"]);
    } else {
        if p.memory_pressure_level.is_none() {
            d.missing_evidence.push(format!(
                "Memory pressure unknown: {}",
                known(&p.memory_pressure_reason, "not collected in this scan")
            ));
        }
        if p.memory_available_bytes.is_none() {
            d.missing_evidence.push(
                "Available memory is unknown; free pages and total RAM alone do not establish memory pressure."
                    .into(),
            );
        }
        if p.swap_used_bytes.is_none() {
            d.missing_evidence
                .push("Swap usage was not measured.".into());
        }
        d.questions = strings(&[
            "What slowdown or resource symptom are you observing, and during which workload?",
        ]);
    }
    d.next_steps = strings(&[
        "Compare resource observations over a longer representative workload in the OS system monitor.",
        "Review dependencies and active work before choosing any manual action; this report stops no processes and changes no startup entries.",
    ]);
}

fn protect_file(file: &File, d: &mut Decision) {
    if protected(&file.path) || file.symlink || file.cloud {
        d.state = "BLOCKED".into();
        d.suggested_choice = "DO_NOT_TOUCH".into();
        d.action_blockers.push_unique(
            "Protected, linked or cloud-managed content requires a separate owner-aware review."
                .into(),
        );
    }
    match file.hardlink {
        None => d.missing_evidence.push_unique(
            "Hardlink count is unknown; logical copies do not establish physical recovery.".into(),
        ),
        Some(true) => d.action_blockers.push_unique(
            "Hardlinked storage may be shared; a directory entry is not an extra physical copy."
                .into(),
        ),
        Some(false) => {}
    }
}

fn managed(path: &str) -> bool {
    let p = format!("/{}/", lower_slash(path));
    [
        "/public/uploads/",
        "/uploads/",
        "/node_modules/",
        "/src/",
        "/backup/",
        "/backups/",
        "/time machine/",
    ]
    .iter()
    .any(|hint| p.contains(hint))
}

fn known(value: &str, fallback: &str) -> String {
    let text = if !value.is_empty() {
        value
    } else if !fallback.is_empty() {
        fallback
    } else {
        "not available"
    };
    text.to_owned()
}

fn strings(items: &[&str]) -> List<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// `filepath.ToSlash` on this platform.
fn to_slash(path: &str) -> String {
    if cfg!(windows) {
        path.replace('\\', "/")
    } else {
        path.to_owned()
    }
}

/// Go's `%.3f`. Rust rounds exact ties to even like Go; only the spelling of
/// non-finite values differs.
fn go_fixed3(value: f64) -> String {
    if value.is_nan() {
        "NaN".into()
    } else if value.is_infinite() {
        if value > 0.0 { "+Inf" } else { "-Inf" }.into()
    } else {
        format!("{value:.3}")
    }
}

#[cfg(test)]
mod tests;
