//! Recorded reports: generated reports full of awkward values must render in every
//! format, with and without `share-safe`, exactly as `golden/reports/` says. The
//! first records were written by the Go CLI v0.3.0 just before it was removed
//! (ADR 0010). Nothing is scanned; every value is made up here.

use std::fmt::Write as _;

use ad_model::{
    Application, Changes, Coverage, Decision, Duplicate, Environment, FEATURES, FeatureResult,
    File, Finding, Junk, List, Performance, Report, Scope, Timestamp,
};

const REPORTS: u64 = 24;

/// Markup, formulas, controls, invisible characters, enumeration look-alikes.
const TEXTS: &[&str] = &[
    "",
    "plain",
    "/synthetic/資料/file one.tmp",
    "=HYPERLINK(\"https://invalid.test\")",
    "+1",
    "-2",
    "@x",
    " \t=cmd()",
    "\u{202e}=cmd()",
    "\u{a0}-x",
    "<script>[x](bad)</script> & `code` *b* _u_ #h | pipe \\",
    "line\nbreak\r\n\u{1b}[31mred\u{7}\u{0}\u{7f}\u{85}",
    "a,b;\"quoted\"",
    "\\.",
    "\u{2028}\u{2029}\u{feff}\u{ad}\u{890}\u{110cd}\u{e0001}\u{1f600}",
    "[REDACTED]",
    "UNKNOWN",
    "COMPLETED",
    "PARTIAL",
    "PERMISSION_DENIED",
    "INSPECT",
    "HIGH",
    "MEDIUM",
    "NEEDS_REVIEW",
    "AVAILABLE",
    "HELPER",
    "SHA-256",
    "EXACT_CONTENT",
    "file",
    "0.3.0",
    "junk",
    "J-000001",
    "J-00000x",
    "2026-01-01T00:00:00Z",
];
const NUMBERS: &[i64] = &[
    0,
    1,
    -1,
    999,
    1000,
    1005,
    999_999,
    1_000_000,
    1_234_565,
    999_999_999,
    1_000_000_000,
    9_007_199_254_740_993,
    i64::MAX,
    i64::MIN,
];
const FLOATS: &[f64] = &[
    0.0,
    3.0,
    0.1,
    -2.5,
    1e-6,
    9.99e-7,
    1.5e-7,
    1e20,
    1e21,
    1.25e22,
    123.456_789_012_345_67,
];
const TIMES: &[&str] = &[
    "0001-01-01T00:00:00Z",
    "2025-12-31T23:59:59.999999999Z",
    "2026-01-01T07:00:00+07:00",
    "2026-01-02T00:00:00Z",
    "1970-01-01T00:00:00.5-03:30",
    "1600-06-01T12:00:00Z",
];

/// A small fixed generator, so a failure repeats.
struct Gen(u64);

impl Gen {
    fn below(&mut self, n: usize) -> usize {
        // SplitMix64.
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        usize::try_from((z ^ (z >> 31)) % n as u64).unwrap_or(0)
    }
    fn text(&mut self) -> String {
        TEXTS[self.below(TEXTS.len())].to_owned()
    }
    fn number(&mut self) -> i64 {
        NUMBERS[self.below(NUMBERS.len())]
    }
    fn float(&mut self) -> f64 {
        FLOATS[self.below(FLOATS.len())]
    }
    fn flag(&mut self) -> bool {
        self.below(2) == 0
    }
    fn time(&mut self) -> Timestamp {
        Timestamp::parse(TIMES[self.below(TIMES.len())]).unwrap_or_default()
    }
    fn maybe<T>(&mut self, make: impl FnOnce(&mut Self) -> T) -> Option<T> {
        (self.below(3) > 0).then(|| make(self))
    }
    fn vec<T>(&mut self, make: impl Fn(&mut Self) -> T) -> Vec<T> {
        (0..self.below(4)).map(|_| make(self)).collect()
    }
    fn list<T>(&mut self, make: impl Fn(&mut Self) -> T) -> List<T> {
        if self.below(5) == 0 {
            List::nil()
        } else {
            self.vec(make).into()
        }
    }

    fn file(&mut self) -> File {
        File {
            path: self.text(),
            size: self.number(),
            modified: self.time(),
            device: self.text(),
            identity: self.text(),
            hardlink: self.maybe(Self::flag),
            symlink: self.flag(),
            sparse: self.maybe(Self::flag),
            clone: self.maybe(Self::flag),
            cloud: self.flag(),
        }
    }

    fn decision(&mut self) -> Decision {
        Decision {
            state: self.text(),
            suggested_choice: self.text(),
            action_type: self.text(),
            reasons: self.list(Self::text),
            missing_evidence: self.list(Self::text),
            action_blockers: self.list(Self::text),
            questions: self.list(Self::text),
            next_steps: self.list(Self::text),
            potential_logical_bytes: self.maybe(Self::number),
        }
    }

    fn application(&mut self) -> Application {
        Application {
            bundle_id: self.maybe(Self::text),
            app_role: self.text(),
            system_app: self.maybe(Self::flag),
            size_status: self.text(),
            size_entries: self.number(),
            size_limitations: self.vec(Self::text),
            usage_status: self.text(),
            usage_reason: self.text(),
            running_reason: self.text(),
            bundle_modified_at: self.maybe(Self::time),
            related_apps: self.vec(Self::text),
            name: self.text(),
            version: self.maybe(Self::text),
            location: self.maybe(Self::text),
            source: self.text(),
            install_size_bytes: self.maybe(Self::number),
            size_method: self.text(),
            last_usage: self.maybe(Self::time),
            usage_provenance: self.text(),
            installed_at: self.maybe(Self::time),
            updated_at: self.maybe(Self::time),
            running: self.maybe(Self::flag),
            related_services: self.list(Self::text),
            dependency_notes: self.text(),
            uninstall_method: self.text(),
        }
    }

    fn performance(&mut self) -> Performance {
        Performance {
            logical_cpus: self.number(),
            memory_free_bytes: self.maybe(Self::number),
            memory_compressed_bytes: self.maybe(Self::number),
            memory_pressure_level: self.maybe(Self::text),
            memory_pressure_reason: self.text(),
            pid: self.maybe(Self::number),
            process_name: self.maybe(Self::text),
            executable_path: self.maybe(Self::text),
            cpu_percent: self.maybe(Self::float),
            cpu_semantics: self.text(),
            rss_bytes: self.maybe(Self::number),
            memory_total_bytes: self.maybe(Self::number),
            memory_available_bytes: self.maybe(Self::number),
            swap_used_bytes: self.maybe(Self::number),
            disk_total_bytes: self.maybe(Self::number),
            disk_available_bytes: self.maybe(Self::number),
            observation_seconds: self.float(),
            startup_source: self.maybe(Self::text),
            owner: self.maybe(Self::text),
            running: self.maybe(Self::flag),
            dependency_notes: self.text(),
            observed_impact: self.text(),
        }
    }

    fn finding(&mut self, feature: &str) -> Finding {
        let mut f = Finding {
            id: self.text(),
            feature: feature.into(),
            title: self.text(),
            paths: self.list(Self::text),
            risk: self.text(),
            confidence: self.text(),
            recommendation: self.text(),
            why_flagged: self.text(),
            evidence: self.list(Self::text),
            limitations: self.list(Self::text),
            possible_consequences: self.text(),
            manual_inspection: self.text(),
            decision: self.maybe(Self::decision),
            ..Finding::default()
        };
        if self.below(8) == 0 {
            return f; // A finding without its feature's evidence.
        }
        match feature {
            "junk" => {
                f.junk = Some(Junk {
                    file: self.file(),
                    basename: self.text(),
                    kind: self.text(),
                    category: self.text(),
                    reclaimable_bytes: self.maybe(Self::number),
                    last_accessed: self.maybe(Self::time),
                    owning_app: self.maybe(Self::text),
                    active_use_hints: self.list(Self::text),
                    backup: self.flag(),
                    review_status: self.text(),
                });
            }
            "duplicates" => {
                f.duplicate = Some(Duplicate {
                    match_type: self.text(),
                    hash_algorithm: self.text(),
                    digest: self.text(),
                    members: self.list(Self::file),
                    suggested_retain: self.text(),
                    retain_reason: self.text(),
                    logical_redundant_bytes: self.number(),
                    physical_reclaimable_bytes: self.maybe(Self::number),
                    backup_warning: self.text(),
                });
            }
            "applications" => f.application = Some(self.application()),
            _ => f.performance = Some(self.performance()),
        }
        f
    }

    fn report(&mut self, scan_id: String) -> Report {
        let results: Vec<FeatureResult> = FEATURES
            .iter()
            .filter(|_| self.below(6) > 0)
            .copied()
            .collect::<Vec<_>>()
            .into_iter()
            .map(|feature| FeatureResult {
                feature: feature.into(),
                support: self.text(),
                coverage: Coverage {
                    status: self.text(),
                    visited: self.number(),
                    inaccessible: self.number(),
                    skipped: self.number(),
                    bytes_read: self.number(),
                },
                findings: self.list(|g| g.finding(feature)),
                warnings: self.list(Self::text),
                errors: self.list(Self::text),
                observations: self.list(Self::text),
                collection_method: self.text(),
            })
            .collect();
        Report {
            schema_version: "1.0".into(),
            product: "Agent Doctor For Your Devices".into(),
            version: ["0.3.0", "9.9.9"][self.below(2)].into(),
            scan_id,
            timestamp: Timestamp::parse("2026-01-01T00:00:00Z").unwrap_or_default(),
            display_timezone: self.text(),
            environment: Environment {
                os: self.text(),
                host_os: self.text(),
                architecture: self.text(),
                kind: self.text(),
                remote: self.flag(),
                os_version: self.text(),
                tools: self.list(Self::text),
                limitations: self.list(Self::text),
            },
            scope: Scope {
                roots: self.list(Self::text),
                exclusions: self.list(Self::text),
                max_files: self.number(),
                max_depth: self.number(),
                max_bytes: self.number(),
            },
            selected_features: self.list(Self::text),
            method: self.text(),
            elapsed_seconds: self.float(),
            permissions: self.text(),
            accuracy_notes: self.list(Self::text),
            results: results.into(),
            actual_changes: Changes {
                files_removed: self.number(),
                ..Changes::default()
            },
        }
    }
}

/// Renders every report: record name and all its outputs, one after the other.
pub fn run_all() -> Result<Vec<(String, String)>, String> {
    let mut forms = vec![("json", ""), ("markdown", "")];
    for feature in FEATURES {
        forms.extend([("csv", feature), ("json", feature), ("markdown", feature)]);
    }
    let mut out = Vec::new();
    for seed in 0..REPORTS {
        let report = Gen(seed).report(format!("generated-{seed:03}"));
        let mut text = String::new();
        for (format, feature) in &forms {
            for share in [false, true] {
                let body = ad_report::render(&report, format, feature, share)
                    .map_err(|e| format!("{}: {e}", report.scan_id))?;
                let _ = write!(text, "=== {format} {feature:?} share-safe={share}\n{body}");
            }
        }
        out.push((format!("{}.golden", report.scan_id), text));
    }
    Ok(out)
}
