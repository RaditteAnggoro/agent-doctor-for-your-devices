//! Ports of `internal/features/duplicates/collect_test.go` and the duplicate
//! parts of `tests/safety`, on synthetic temporary folders.

use std::path::PathBuf;

use ad_model::Scope;
use ad_scan::{Cancel, Inventory, walk};

use super::collect;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let base = std::env::temp_dir().join(format!("ad-dup-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap_or_else(|e| panic!("{e}"));
        Self(std::fs::canonicalize(&base).unwrap_or_else(|e| panic!("{e}")))
    }
    fn join(&self, rel: &str) -> String {
        self.0.join(rel).to_string_lossy().into_owned()
    }
    fn file(&self, rel: &str, contents: &str) -> String {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap_or_else(|e| panic!("{e}"));
        }
        std::fs::write(&p, contents).unwrap_or_else(|e| panic!("{e}"));
        p.to_string_lossy().into_owned()
    }
    fn walk(&self) -> Inventory {
        let scope = Scope {
            roots: vec![self.0.to_string_lossy().into_owned()].into(),
            max_files: 100,
            max_depth: 4,
            max_bytes: 1 << 20,
            ..Scope::default()
        };
        walk(&Cancel::new(), &scope)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn finds_exact_duplicates_only() {
    let dir = TempDir::new("exact");
    let a = dir.file("a.txt", "same");
    let b = dir.file("b.txt", "diff");
    let c = dir.file("c.txt", "same");
    let r = collect(&Cancel::new(), &dir.walk(), 1 << 20);
    assert_eq!(r.findings.len(), 1, "{:?}", r.findings);
    let f = &r.findings[0];
    let d = f
        .duplicate
        .as_ref()
        .unwrap_or_else(|| panic!("duplicate detail"));
    assert_eq!(
        (d.match_type.as_str(), d.hash_algorithm.as_str()),
        ("EXACT_CONTENT", "SHA-256")
    );
    // printf same | shasum -a 256
    assert_eq!(
        d.digest,
        "0967115f2813a3541eaef77de9d9d5773f1c0c04314b0bbfe4ff3b3b1c55b5d5"
    );
    let members: Vec<&str> = d.members.iter().map(|m| m.path.as_str()).collect();
    assert_eq!(members, [a.as_str(), c.as_str()]);
    assert!(!members.contains(&b.as_str()));
    assert_eq!(
        (d.logical_redundant_bytes, d.suggested_retain.as_str()),
        (4, a.as_str())
    );
    assert_eq!(
        r.coverage.bytes_read, 20,
        "three 4-byte files hashed, one pair compared"
    );
    assert_eq!(
        (
            f.id.as_str(),
            f.confidence.as_str(),
            f.recommendation.as_str()
        ),
        ("D-000001", "HIGH", "INSPECT")
    );
    assert!(d.backup_warning.contains("Retain all files"));
    assert_eq!(
        (r.support.as_str(), r.coverage.status.as_str()),
        ("SUPPORTED", "COMPLETED")
    );
}

#[test]
fn groups_unicode_and_nested_names_and_empty_files() {
    let dir = TempDir::new("unicode");
    let a = dir.file("hello space.txt", "identical");
    let b = dir.file("nested/日本語.txt", "identical");
    dir.file("e1", "");
    dir.file("e2", "");
    let r = collect(&Cancel::new(), &dir.walk(), 1 << 20);
    assert_eq!(r.findings.len(), 2);
    // Go reports empty files as a group too; digests sort the groups.
    let paths: Vec<Vec<&str>> = r
        .findings
        .iter()
        .map(|f| f.paths.iter().map(String::as_str).collect())
        .collect();
    assert!(paths.contains(&vec![dir.join("e1").as_str(), dir.join("e2").as_str()]));
    assert!(paths.contains(&vec![a.as_str(), b.as_str()]));
}

#[cfg(unix)]
#[test]
fn ignores_hardlinked_alias_and_links() {
    let dir = TempDir::new("hardlink");
    let a = dir.file("a.txt", "same");
    std::fs::hard_link(&a, dir.join("b.txt")).unwrap_or_else(|e| panic!("{e}"));
    let r = collect(&Cancel::new(), &dir.walk(), 1 << 20);
    assert!(
        r.findings.is_empty(),
        "hardlink alias reported: {:?}",
        r.findings
    );
    assert_eq!(r.coverage.skipped, 1);

    let dir = TempDir::new("links");
    let a = dir.file("a.txt", "same");
    dir.file("b.txt", "same");
    std::fs::hard_link(&a, dir.join("hardlink")).unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(&a, dir.join("symlink")).unwrap_or_else(|e| panic!("{e}"));
    let r = collect(&Cancel::new(), &dir.walk(), 1 << 20);
    assert_eq!(r.findings.len(), 1);
    assert_eq!(
        r.findings[0].paths.len(),
        2,
        "links counted: {:?}",
        r.findings[0].paths
    );
}

#[test]
fn honours_budget_cancellation_and_partial_inventory() {
    let dir = TempDir::new("budget");
    dir.file("a.txt", "same");
    dir.file("b.txt", "same");
    let r = collect(&Cancel::new(), &dir.walk(), 1);
    assert!(r.findings.is_empty());
    assert_eq!(
        (r.support.as_str(), r.coverage.status.as_str()),
        ("PARTIAL", "PARTIAL")
    );
    assert!(
        r.warnings.iter().any(|w| w.contains("byte budget")),
        "{:?}",
        r.warnings
    );

    let cancel = Cancel::new();
    cancel.cancel();
    let r = collect(&cancel, &dir.walk(), 1 << 20);
    assert!(r.findings.is_empty());
    assert_eq!(
        (r.coverage.status.as_str(), r.support.as_str()),
        ("CANCELLED", "PARTIAL")
    );

    let mut inv = dir.walk();
    inv.coverage.status = "PARTIAL".into();
    assert_eq!(collect(&Cancel::new(), &inv, 1 << 20).support, "PARTIAL");

    // tests/safety: hashing stops inside the budget; comparison needs twice the size.
    let dir = TempDir::new("budget2");
    dir.file("a", "abcdef");
    dir.file("b", "abcdef");
    dir.file("deep/next/c", "x");
    let r = collect(&Cancel::new(), &dir.walk(), 5);
    assert!(r.findings.is_empty() && r.coverage.bytes_read <= 5 && r.coverage.status == "PARTIAL");
    let r = collect(&Cancel::new(), &dir.walk(), 12);
    assert_eq!(
        r.warnings.as_slice(),
        ["byte-comparison budget reached; group member omitted".to_owned()]
    );
    assert_eq!(r.coverage.bytes_read, 12);
}

#[test]
fn changed_file_is_left_out() {
    let dir = TempDir::new("changed");
    let a = dir.file("a.txt", "same");
    dir.file("b.txt", "same");
    let inv = dir.walk();
    std::fs::write(&a, "SAME").unwrap_or_else(|e| panic!("{e}"));
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(&a)
        .unwrap_or_else(|e| panic!("{e}"));
    f.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("{e}"));
    let r = collect(&Cancel::new(), &inv, 1 << 20);
    assert!(r.findings.is_empty());
    assert_eq!(
        r.warnings.as_slice(),
        [format!("file unavailable or changed: \"{a}\"")]
    );
    assert_eq!(
        (r.coverage.inaccessible, r.support.as_str()),
        (1, "PARTIAL")
    );
}

#[test]
fn identity_less_bucket_is_capped() {
    // Entries without identity take Windows' comparison path; cap it at 1024.
    let entries = (0..1026)
        .map(|i| {
            ad_scan::Entry::from_file(ad_model::File {
                path: format!("/synthetic/{i:04}"),
                size: 1,
                ..Default::default()
            })
        })
        .collect();
    let inv = Inventory {
        entries,
        coverage: ad_model::Coverage {
            status: "COMPLETED".into(),
            ..Default::default()
        },
        warnings: Vec::new(),
    };
    let r = collect(&Cancel::new(), &inv, 1 << 20);
    assert_eq!(r.coverage.skipped, 2);
    assert_eq!(
        r.coverage.inaccessible, 1024,
        "metadata-only entries cannot be opened"
    );
    assert_eq!(r.warnings.len(), 50, "warnings are capped");
    assert_eq!(
        r.warnings[0],
        "identity-unavailable size bucket capped at 1024 members"
    );
}
