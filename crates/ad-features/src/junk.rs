//! Junk review candidates: a recognised category AND a modification time older
//! than 30 days (Go's `internal/features/junk`). No file content is read.

use ad_model::{FeatureResult, Finding, Junk, List, Timestamp, lower_slash};
use ad_scan::Inventory;

const THIRTY_DAYS_NANOS: i64 = 30 * 24 * 3600 * 1_000_000_000;

fn category(lower: &str) -> &'static str {
    let name = lower.rsplit('/').next().unwrap_or(lower);
    if name.ends_with(".tmp") || name.ends_with(".temp") {
        "temporary_file"
    } else if name.ends_with(".dmg") || name.ends_with(".pkg") || name.ends_with(".msi") {
        "installer"
    } else if lower.contains("/.cache/") || lower.contains("/caches/") {
        "user_cache"
    } else if name.ends_with(".log") {
        "log"
    } else {
        ""
    }
}

/// Go's `filepath.Base` for the clean paths the walker produces.
fn base(path: &str) -> &str {
    let separators: &[char] = if cfg!(windows) { &['/', '\\'] } else { &['/'] };
    path.rsplit(separators).next().unwrap_or(path)
}

fn strings(items: &[&str]) -> List<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// Go's `junk.Collect`. `now` is the scan start.
pub fn collect(inv: &Inventory, now: &Timestamp) -> FeatureResult {
    let mut result = FeatureResult {
        feature: "junk".into(),
        support: "SUPPORTED".into(),
        coverage: inv.coverage.clone(),
        findings: List::from(Vec::new()),
        warnings: inv.warnings.clone().into(),
        collection_method:
            "bounded metadata walk; category and modification age; no file content reads".into(),
        ..FeatureResult::default()
    };
    for entry in &inv.entries {
        let file = &entry.file;
        let cat = category(&lower_slash(&file.path));
        // Age alone never establishes junk. A recognised category AND age makes a
        // review candidate, keeping the uncertainty about active use explicit.
        if cat.is_empty() || now.nanos_since(&file.modified) < THIRTY_DAYS_NANOS {
            continue;
        }
        let id = format!("J-{:06}", result.findings.len() + 1);
        result.findings.push(Finding {
            id,
            feature: "junk".into(),
            title: format!("Manual review: {cat}"),
            paths: vec![file.path.clone()].into(),
            risk: "MODERATE".into(),
            confidence: "MEDIUM".into(),
            recommendation: "INSPECT".into(),
            why_flagged: "Recognized file category with modification time older than 30 days; not evidence that removal is safe.".into(),
            evidence: vec![
                format!("Category: {cat}"),
                "Modification age exceeds 30 days".into(),
                format!("Logical bytes: {}", file.size),
            ]
            .into(),
            limitations: strings(&[
                "Active use, ownership by an app, backup status and reliable access time are unknown.",
                "Content was not opened. Cloud detection uses conservative known path names and is not exhaustive.",
            ]),
            possible_consequences: "Removal could lose diagnostic history, offline installers or cached work and require downloads or rebuilding.".into(),
            manual_inspection: "Reveal the containing folder, check the owning application and backup needs, then decide manually. Keep the file if uncertain.".into(),
            junk: Some(Junk {
                file: file.clone(),
                basename: base(&file.path).to_owned(),
                kind: "file".into(),
                category: cat.into(),
                active_use_hints: strings(&["UNKNOWN: ask whether the file or owning app is in active use"]),
                review_status: "REVIEW_WITH_CAUTION".into(),
                ..Junk::default()
            }),
            ..Finding::default()
        });
    }
    if result.coverage.status != "COMPLETED" {
        result.support = "PARTIAL".into();
    }
    result
}

#[cfg(test)]
mod tests {
    use ad_model::{Coverage, File, Timestamp};
    use ad_scan::{Entry, Inventory};

    use super::collect;

    fn at(text: &str) -> Timestamp {
        Timestamp::parse(text).unwrap_or_else(|e| panic!("{e}"))
    }

    fn inventory(status: &str, files: &[(&str, &str, i64)]) -> Inventory {
        Inventory {
            entries: files
                .iter()
                .map(|(path, modified, size)| {
                    Entry::from_file(File {
                        path: (*path).into(),
                        modified: at(modified),
                        size: *size,
                        ..File::default()
                    })
                })
                .collect(),
            coverage: Coverage {
                status: status.into(),
                ..Coverage::default()
            },
            warnings: Vec::new(),
        }
    }

    #[test]
    fn requires_known_category_and_age() {
        let now = at("2026-11-05T12:00:00Z");
        let (old, fresh, future) = (
            "2026-10-05T12:00:00Z",
            "2026-10-07T12:00:00Z",
            "2026-11-06T12:00:00Z",
        );
        let inv = inventory(
            "COMPLETED",
            &[
                ("/synthetic/old.tmp", old, 10),
                ("/synthetic/fresh.tmp", fresh, 10),
                ("/synthetic/archive/old.log", old, 20),
                ("/synthetic/installers/old.dmg", old, 30),
                ("/synthetic/.cache/blob.bin", old, 40),
                ("/synthetic/notes.txt", old, 50),
                ("/synthetic/future.tmp", future, 60),
            ],
        );
        let r = collect(&inv, &now);
        assert_eq!(r.support, "SUPPORTED");
        let want = [
            ("/synthetic/old.tmp", "temporary_file"),
            ("/synthetic/archive/old.log", "log"),
            ("/synthetic/installers/old.dmg", "installer"),
            ("/synthetic/.cache/blob.bin", "user_cache"),
        ];
        assert_eq!(r.findings.len(), want.len());
        for (i, (f, (path, cat))) in r.findings.iter().zip(want).enumerate() {
            assert_eq!(f.id, format!("J-{:06}", i + 1));
            let junk = f.junk.as_ref().unwrap_or_else(|| panic!("junk detail"));
            assert_eq!(
                (junk.category.as_str(), junk.file.path.as_str()),
                (cat, path)
            );
            assert_eq!(
                (
                    f.confidence.as_str(),
                    f.recommendation.as_str(),
                    f.risk.as_str()
                ),
                ("MEDIUM", "INSPECT", "MODERATE")
            );
            assert_eq!(f.paths.as_slice(), [path.to_owned()]);
            assert!(!f.possible_consequences.is_empty() && !f.manual_inspection.is_empty());
        }
        // Exactly 30 days is old enough, like Go's `< 30*24h` test.
        let edge = inventory("COMPLETED", &[("/s/edge.log", "2026-10-06T12:00:00Z", 1)]);
        assert_eq!(collect(&edge, &now).findings.len(), 1);
    }

    #[test]
    fn marks_partial_coverage() {
        let inv = inventory(
            "PARTIAL",
            &[("/synthetic/old.tmp", "2020-01-01T00:00:00Z", 1)],
        );
        assert_eq!(
            collect(&inv, &at("2026-11-05T12:00:00Z")).support,
            "PARTIAL"
        );
    }
}
