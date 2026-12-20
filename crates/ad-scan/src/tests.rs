//! Ports of `internal/core/scanner/walk_test.go` and the walker parts of
//! `tests/safety`, on synthetic temporary folders.

use std::io::Read;
use std::path::{MAIN_SEPARATOR_STR as SEP, Path, PathBuf};
use std::time::{Duration, SystemTime};

use ad_model::Scope;

use super::{Cancel, Inventory, walk};

pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new(tag: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let base = std::env::temp_dir().join(format!("ad-scan-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap_or_else(|e| panic!("{e}"));
        Self(plain(
            std::fs::canonicalize(&base).unwrap_or_else(|e| panic!("{e}")),
        ))
    }
    pub(crate) fn path(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
    pub(crate) fn join(&self, rel: &str) -> String {
        // `rel` uses `/`; the result has the platform's separators.
        let path = rel.split('/').fold(self.0.clone(), |p, part| p.join(part));
        path.to_string_lossy().into_owned()
    }
    pub(crate) fn file(&self, rel: &str, contents: &str) -> String {
        let p = PathBuf::from(self.join(rel));
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap_or_else(|e| panic!("{e}"));
        }
        std::fs::write(&p, contents).unwrap_or_else(|e| panic!("{e}"));
        p.to_string_lossy().into_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        restore_permissions(&self.0);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Windows canonical paths start with `\\?\`, a form the scope rules refuse.
fn plain(path: PathBuf) -> PathBuf {
    path.to_string_lossy()
        .strip_prefix(r"\\?\")
        .map(PathBuf::from)
        .unwrap_or(path)
}

#[cfg(unix)]
fn restore_permissions(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700));
                restore_permissions(&p);
            }
        }
    }
}

#[cfg(not(unix))]
fn restore_permissions(_dir: &Path) {}

pub(crate) fn set_modified(path: &str, time: SystemTime) {
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap_or_else(|e| panic!("{e}"));
    f.set_modified(time).unwrap_or_else(|e| panic!("{e}"));
}

pub(crate) fn scope(dir: &str) -> Scope {
    Scope {
        roots: vec![dir.to_owned()].into(),
        exclusions: Vec::new().into(),
        max_files: 100,
        max_depth: 6,
        max_bytes: 1 << 20,
    }
}

fn paths(inv: &Inventory) -> Vec<&str> {
    inv.entries.iter().map(|e| e.file.path.as_str()).collect()
}

#[test]
fn skips_links_protected_and_excluded() {
    let dir = TempDir::new("skips");
    let keep = dir.file("keep.txt", "keep");
    let nested = dir.file("sub/nested.txt", "nested");
    dir.file(".ssh/id_ed25519", "synthetic secret");
    dir.file("skip/skip.txt", "skip");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&keep, dir.join("link.txt")).unwrap_or_else(|e| panic!("{e}"));
    let mut sc = scope(&dir.path());
    sc.exclusions = vec![dir.join("skip")].into();
    let inv = walk(&Cancel::new(), &sc);
    assert_eq!(paths(&inv), [keep.as_str(), nested.as_str()]);
    assert_eq!(inv.coverage.status, "COMPLETED", "{:?}", inv.warnings);
    assert!(
        inv.coverage.skipped >= 2,
        "ssh, skip and link counted: {:?}",
        inv.coverage
    );
    let file = &inv.entries[0].file;
    assert_eq!((file.size, file.symlink, file.cloud), (4, false, false));
    if cfg!(unix) {
        assert_eq!(file.hardlink, Some(false));
        assert!(file.identity.starts_with(&format!("{}:", file.device)));
    }
}

#[test]
fn entry_open_revalidates_the_file() {
    let dir = TempDir::new("open");
    let path = dir.file("sub/keep.txt", "keep");
    let inv = walk(&Cancel::new(), &scope(&dir.path()));
    assert_eq!(inv.entries.len(), 1);
    let entry = &inv.entries[0];
    let mut text = String::new();
    entry
        .open()
        .unwrap_or_else(|e| panic!("{e}"))
        .read_to_string(&mut text)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(text, "keep");
    set_modified(&path, SystemTime::now() + Duration::from_secs(3600));
    assert!(entry.open().is_err(), "changed file was opened");
    assert!(super::Entry::from_file(entry.file.clone()).open().is_err());
}

#[test]
fn stale_replaced_file_is_refused() {
    let dir = TempDir::new("stale");
    let a = dir.file("a.txt", "same");
    let inv = walk(&Cancel::new(), &scope(&dir.path()));
    std::fs::rename(&a, format!("{a}.original")).unwrap_or_else(|e| panic!("{e}"));
    dir.file("a.txt", "same");
    if cfg!(unix) {
        assert!(
            inv.entries[0].open().is_err(),
            "stale replaced file was accepted"
        );
    }
}

#[test]
fn budgets_depth_cancellation_and_missing_root() {
    let dir = TempDir::new("budget");
    dir.file("a.txt", "a");
    dir.file("b.txt", "b");
    let mut sc = scope(&dir.path());
    sc.max_files = 1;
    let inv = walk(&Cancel::new(), &sc);
    assert_eq!(
        (
            inv.coverage.status.as_str(),
            inv.entries.len(),
            inv.coverage.visited
        ),
        ("PARTIAL", 1, 1)
    );
    assert_eq!(inv.warnings, ["entry budget reached"]);

    let dir = TempDir::new("depth");
    let root_file = dir.file("root.txt", "root");
    dir.file("sub/inner.txt", "inner");
    let mut sc = scope(&dir.path());
    sc.max_depth = 0;
    let inv = walk(&Cancel::new(), &sc);
    assert_eq!(paths(&inv), [root_file.as_str()]);
    assert_eq!(inv.warnings, ["depth limit reached"]);

    let cancel = Cancel::new();
    cancel.cancel();
    let inv = walk(&cancel, &scope(&dir.path()));
    assert_eq!(
        (inv.coverage.status.as_str(), inv.entries.len()),
        ("CANCELLED", 0)
    );
    let expired = Cancel::with_timeout(Duration::ZERO);
    assert_eq!(
        walk(&expired, &scope(&dir.path())).coverage.status,
        "CANCELLED"
    );

    let missing = dir.join("missing");
    let inv = walk(&Cancel::new(), &scope(&missing));
    assert_eq!(
        inv.coverage.status, "PERMISSION_DENIED",
        "partial, empty and inaccessible"
    );
    assert_eq!(inv.coverage.inaccessible, 1);
    if cfg!(unix) {
        assert_eq!(
            inv.warnings,
            [format!("lstat {missing}: no such file or directory")]
        );
    }
}

#[cfg(unix)]
#[test]
fn links_never_escape_and_specials_are_skipped() {
    let dir = TempDir::new("links");
    let outside = TempDir::new("outside");
    outside.file("private.txt", "not scanned");
    let a = dir.file("a.txt", "same");
    dir.file("b.txt", "same");
    std::os::unix::fs::symlink(outside.path(), dir.join("escape"))
        .unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(dir.path(), dir.join("loop")).unwrap_or_else(|e| panic!("{e}"));
    std::fs::hard_link(&a, dir.join("hardlink")).unwrap_or_else(|e| panic!("{e}"));
    let fifo = std::process::Command::new("mkfifo")
        .arg(dir.join("pipe"))
        .status();
    let inv = walk(&Cancel::new(), &scope(&dir.path()));
    let got = paths(&inv);
    assert_eq!(
        got,
        [
            a.as_str(),
            dir.join("b.txt").as_str(),
            dir.join("hardlink").as_str()
        ]
    );
    assert!(
        inv.entries[0].file.hardlink == Some(true) && inv.entries[2].file.hardlink == Some(true)
    );
    assert_eq!(inv.entries[0].file_key(), inv.entries[2].file_key());
    let skipped = if fifo.is_ok_and(|s| s.success()) {
        3
    } else {
        2
    };
    assert_eq!(inv.coverage.skipped, skipped, "two links and the pipe");
    assert_eq!(inv.coverage.status, "COMPLETED");
}

#[cfg(unix)]
#[test]
fn permission_denied_is_not_an_empty_success() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("denied");
    let denied = dir.join("denied");
    dir.file("denied/private", "content");
    dir.file("ok/visible.txt", "visible");
    std::fs::set_permissions(&denied, std::fs::Permissions::from_mode(0o000))
        .unwrap_or_else(|e| panic!("{e}"));
    if std::fs::read_dir(&denied).is_ok() {
        return; // The current credentials bypass POSIX permission denial.
    }
    let inv = walk(&Cancel::new(), &scope(&denied));
    assert_eq!(
        (inv.coverage.status.as_str(), inv.coverage.inaccessible),
        ("PERMISSION_DENIED", 1)
    );
    assert_eq!(inv.warnings, [format!("root inaccessible: \"{denied}\"")]);

    let inv = walk(&Cancel::new(), &scope(&dir.path()));
    assert_eq!(inv.coverage.status, "PARTIAL");
    assert_eq!(
        inv.warnings,
        [format!("directory inaccessible: \"{denied}\"")]
    );
    assert_eq!(paths(&inv), [dir.join("ok/visible.txt").as_str()]);
}

#[test]
fn walking_and_reading_change_nothing() {
    let dir = TempDir::new("readonly");
    let a = dir.file("hello space.txt", "identical");
    let b = dir.file(&format!("nested{SEP}日本語.txt"), "identical");
    let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    set_modified(&a, old);
    set_modified(&b, old);
    let inv = walk(&Cancel::new(), &scope(&dir.path()));
    for entry in &inv.entries {
        let mut text = String::new();
        entry
            .open()
            .unwrap_or_else(|e| panic!("{e}"))
            .read_to_string(&mut text)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(text, "identical");
        assert_eq!(entry.file.modified.to_rfc3339_utc(), "2020-09-13T12:26:40Z");
    }
    for p in [&a, &b] {
        assert_eq!(std::fs::read_to_string(p).unwrap_or_default(), "identical");
        assert_eq!(
            std::fs::metadata(p).and_then(|m| m.modified()).ok(),
            Some(old)
        );
    }
}
