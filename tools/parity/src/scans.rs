//! Recorded scans: the scan crates walk synthetic trees, and the whole report must
//! equal the one in `golden/scans/`, field by field, including warnings, counters,
//! digests, timestamps and decisions. The first records were written by the Go CLI
//! v0.3.0 just before it was removed (ADR 0010).
//!
//! Start time, environment and scan ID are fixed, so records hold on every OS. Only
//! the folder the tree lives in and `device:inode` values are replaced. Windows reports
//! file identities as unknown; that is checked, then the recorded value is filled in. Trees cover
//! links, loops, hardlinks, a pipe, protected and cloud names, exclusions, depth,
//! entry and byte budgets, permission-denied folders, overlapping roots and names
//! that need quoting. Only files created here are scanned.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ad_features::run::{Request, check as validate, scan_at};
use ad_model::{Environment, File, Report, Timestamp};
use ad_scan::Cancel;

/// When every recorded scan started, just after `FRESH`.
const SCANNED: &str = "2026-12-20T12:00:00Z";

/// Windows canonical paths start with `\\?\`, a form the scope rules refuse.
pub(crate) fn plain(path: PathBuf) -> PathBuf {
    path.to_string_lossy()
        .strip_prefix(r"\\?\")
        .map(PathBuf::from)
        .unwrap_or(path)
}

/// 2020-01-01T00:00:00Z: old enough for junk.
const OLD: u64 = 1_577_836_800;
/// 2026-12-19T00:00:00Z: too recent for junk.
const FRESH: u64 = 1_797_638_400;
/// A name that needs Go's `%q` escapes: quotes, a backslash and a bidi override.
#[cfg(unix)]
const ODD: &str = "locked \"q\" \\ \u{202e}gpj.exe";

struct Tree {
    base: PathBuf,
}

impl Tree {
    fn new(name: &str) -> io::Result<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!(
            "agent-doctor-scans-{name}-{}-{nanos}-{next}",
            std::process::id()
        ));
        fs::create_dir(&base)?;
        let base = plain(fs::canonicalize(&base)?);
        private(&base)?;
        Ok(Self { base })
    }
    fn path(&self, rel: &str) -> PathBuf {
        self.base.join(rel)
    }
    fn arg(&self, rel: &str) -> String {
        self.path(rel).to_string_lossy().into_owned()
    }
    fn file(&self, rel: &str, contents: &[u8], old: bool) -> io::Result<()> {
        let p = self.path(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&p, contents)?;
        let modified = Duration::from_secs(if old { OLD } else { FRESH });
        fs::OpenOptions::new()
            .write(true)
            .open(&p)?
            .set_modified(UNIX_EPOCH + modified)
    }
    #[cfg(unix)]
    fn lock(&self, rel: &str) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(self.path(rel), fs::Permissions::from_mode(0o000))
    }
}

#[cfg(unix)]
fn private(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn private(_dir: &Path) -> io::Result<()> {
    Ok(())
}

impl Drop for Tree {
    fn drop(&mut self) {
        fn unlock(dir: &Path) {
            let _ = private(dir);
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    if entry.file_type().is_ok_and(|t| t.is_dir()) {
                        unlock(&entry.path());
                    }
                }
            }
        }
        unlock(&self.base);
        let _ = fs::remove_dir_all(&self.base);
    }
}

const DUP: &[u8] = b"synthetic duplicate content\n";
const DIF: &[u8] = b"synthetic different content\n";

/// Builds a tree and returns what to scan in it.
type Build = fn(&Tree) -> io::Result<Request>;

fn scan(roots: &[String]) -> Request {
    Request {
        roots: roots.to_vec(),
        features: vec!["junk".into(), "duplicates".into()],
        ..Request::default()
    }
}

fn mixed(t: &Tree) -> io::Result<Request> {
    t.file("root/old.tmp", b"temp\n", true)?;
    t.file("root/fresh.tmp", b"temp\n", false)?;
    t.file("root/logs/app.log", b"line\n", true)?;
    t.file("root/installers/setup.dmg", b"image\n", true)?;
    t.file("root/Library/Caches/blob.bin", b"cache\n", true)?;
    t.file("root/.cache/pip/wheel", b"wheel\n", true)?;
    t.file("root/notes.txt", b"notes\n", true)?;
    t.file("root/dup/a.txt", DUP, false)?;
    t.file("root/dup/b.txt", DUP, true)?;
    t.file("root/dup/c.txt", DIF, false)?;
    t.file("root/nested/日本語 copy.txt", DUP, false)?;
    t.file("root/empty1", b"", false)?;
    t.file("root/empty2", b"", false)?;
    let big: Vec<u8> = (0..200 * 1024).map(|i| (i % 251) as u8).collect();
    let mut other = big.clone();
    if let Some(last) = other.last_mut() {
        *last ^= 1;
    }
    t.file("root/big/one.bin", &big, false)?;
    t.file("root/big/two.bin", &big, false)?;
    t.file("root/big/three.bin", &other, false)?;
    for (rel, body) in [
        ("root/.ssh/id", DUP),
        ("root/secrets.pem", DUP),
        ("root/data.db", DUP),
        ("root/OneDrive/doc.txt", DUP),
        ("root/Tool.app/inner.txt", DUP),
        ("root/.git/config", DUP),
        ("root/.env", DUP),
        ("root/excluded/copy.txt", DUP),
        ("outside/private.txt", DUP),
    ] {
        t.file(rel, body, true)?;
    }
    Ok(Request {
        exclusions: vec![t.arg("root/excluded")],
        ..scan(&[t.arg("root")])
    })
}

/// [`mixed`] plus links, a loop, a hardlink and a pipe.
#[cfg(unix)]
fn links(t: &Tree) -> io::Result<Request> {
    let request = mixed(t)?;
    std::os::unix::fs::symlink(t.path("root/dup/a.txt"), t.path("root/link-file"))?;
    std::os::unix::fs::symlink(t.path("outside"), t.path("root/link-out"))?;
    std::os::unix::fs::symlink(t.path("root"), t.path("root/loop"))?;
    fs::hard_link(t.path("root/dup/a.txt"), t.path("root/dup/hard.txt"))?;
    let made = Command::new("mkfifo").arg(t.path("root/pipe")).status()?;
    if !made.success() {
        return Err(io::Error::other("mkfifo failed"));
    }
    Ok(request)
}

fn depth(t: &Tree) -> io::Result<Request> {
    t.file("root/top.tmp", b"t\n", true)?;
    t.file("root/a/one.tmp", b"1\n", true)?;
    t.file("root/a/b/two.tmp", b"2\n", true)?;
    t.file("root/a/b/c/three.tmp", b"3\n", true)?;
    Ok(Request {
        max_depth: 1,
        ..scan(&[t.arg("root")])
    })
}

/// One entry per folder: which entries fit must not depend on the order in which the
/// filesystem lists a folder. The budget ends inside the third root.
fn files_budget(t: &Tree) -> io::Result<Request> {
    let mut roots = Vec::new();
    for i in 0..5 {
        t.file(&format!("r{i}/d/g.log"), DUP, true)?;
        roots.push(t.arg(&format!("r{i}")));
    }
    Ok(Request {
        max_files: 5,
        ..scan(&roots)
    })
}

fn bytes_budget(t: &Tree, max_bytes: i64) -> io::Result<Request> {
    t.file("root/a", b"abcdef", false)?;
    t.file("root/b", b"abcdef", false)?;
    t.file("root/c", b"xyz", false)?;
    t.file("root/d", b"xyz", false)?;
    Ok(Request {
        max_bytes,
        ..scan(&[t.arg("root")])
    })
}

fn bytes_5(t: &Tree) -> io::Result<Request> {
    bytes_budget(t, 5)
}

fn bytes_14(t: &Tree) -> io::Result<Request> {
    bytes_budget(t, 14)
}

fn bytes_30(t: &Tree) -> io::Result<Request> {
    bytes_budget(t, 30)
}

/// Exactly on the comparison boundary: after hashing 6 bytes, 6 remain, and a
/// 3-byte member needs `size <= remaining / 2`.
fn compare_boundary(t: &Tree) -> io::Result<Request> {
    t.file("root/c", b"xyz", false)?;
    t.file("root/d", b"xyz", false)?;
    Ok(Request {
        max_bytes: 12,
        ..scan(&[t.arg("root")])
    })
}

/// Hashing boundary: the second 3-byte file needs `size <= remaining` with 3 left.
fn hash_boundary(t: &Tree) -> io::Result<Request> {
    t.file("root/c", b"xyz", false)?;
    t.file("root/d", b"xyz", false)?;
    Ok(Request {
        max_bytes: 6,
        ..scan(&[t.arg("root")])
    })
}

/// One byte short of the comparison boundary.
fn compare_short(t: &Tree) -> io::Result<Request> {
    t.file("root/c", b"xyz", false)?;
    t.file("root/d", b"xyz", false)?;
    Ok(Request {
        max_bytes: 11,
        ..scan(&[t.arg("root")])
    })
}

fn overlap(t: &Tree) -> io::Result<Request> {
    t.file("root/a.txt", DUP, false)?;
    t.file("root/sub/b.txt", DUP, false)?;
    t.file("root/sub/old.log", b"l\n", true)?;
    Ok(scan(&[t.arg("root"), t.arg("root/sub")]))
}

#[cfg(unix)]
fn denied_subdir(t: &Tree) -> io::Result<Request> {
    t.file("root/ok/a.txt", DUP, false)?;
    t.file("root/ok/b.txt", DUP, false)?;
    t.file(&format!("root/{ODD}/hidden.txt"), DUP, false)?;
    t.lock(&format!("root/{ODD}"))?;
    Ok(scan(&[t.arg("root")]))
}

#[cfg(unix)]
fn denied_root(t: &Tree) -> io::Result<Request> {
    t.file(&format!("root/{ODD}/hidden.txt"), DUP, false)?;
    t.lock(&format!("root/{ODD}"))?;
    Ok(scan(&[t.arg(&format!("root/{ODD}"))]))
}

/// Trees that need links or permissions as Unix has them.
#[cfg(test)]
pub const UNIX_ONLY: &[&str] = &["links.json", "denied-subdir.json", "denied-root.json"];

fn cases() -> Vec<(&'static str, Build)> {
    let cases: Vec<(&'static str, Build)> = vec![
        ("mixed", mixed),
        ("depth-limit", depth),
        ("entry-budget", files_budget),
        ("byte-budget-5", bytes_5),
        ("byte-budget-14", bytes_14),
        ("byte-budget-30", bytes_30),
        ("hash-boundary", hash_boundary),
        ("compare-boundary", compare_boundary),
        ("compare-short", compare_short),
        ("overlapping-roots", overlap),
    ];
    #[cfg(unix)]
    let cases = {
        let mut cases = cases;
        cases.push(("links", links));
        cases.push(("denied-subdir", denied_subdir));
        cases.push(("denied-root", denied_root));
        cases
    };
    cases
}

/// The machine every record names; scanning files does not depend on it.
fn environment() -> Environment {
    Environment {
        os: "darwin".into(),
        host_os: "darwin".into(),
        architecture: "arm64".into(),
        kind: "native".into(),
        ..Environment::default()
    }
}

/// Replaces the temporary folder and file identities, which differ in every run.
fn portable(json: &str, tree: &Tree) -> String {
    let quoted = serde_json::to_string(&tree.base.to_string_lossy()).unwrap_or_default();
    let mut text = json.replace(quoted.trim_matches('"'), "<BASE>");
    if cfg!(windows) {
        text = text.replace(r"\\", "/");
    }
    for (value, token) in crate::fixture::identities(&tree.base) {
        text = text.replace(&format!("\"{value}\""), &format!("\"{token}\""));
    }
    text + "\n"
}

fn files(report: &mut Report) -> impl Iterator<Item = &mut File> {
    let findings = report
        .results
        .iter_mut()
        .flat_map(|r| r.findings.iter_mut());
    findings.flat_map(|f| {
        let junk = f.junk.iter_mut().map(|j| &mut j.file);
        let members = f.duplicate.iter_mut().flat_map(|d| d.members.iter_mut());
        junk.chain(members)
    })
}

/// The review guidance mentions what is unknown about a file.
fn annotate(report: &mut Report) {
    for result in report.results.iter_mut() {
        for finding in result.findings.iter_mut() {
            finding.decision = None;
        }
        *result = ad_decision::annotate(result, &report.timestamp);
    }
}

/// Where the system tells no file identity (Windows), every field about it must be
/// unknown. Then it gets the values of the records, so that the rest is compared.
fn fill_unknown_identities(report: &mut Report) -> Result<(), String> {
    for file in files(report) {
        let known = !file.device.is_empty() || !file.identity.is_empty();
        if known || file.hardlink.is_some() || file.sparse.is_some() {
            return Err(format!("{} claims an identity", file.path));
        }
        file.device = "<DEV>".into();
        file.identity = "<IDENT>".into();
        file.hardlink = Some(false);
        file.sparse = Some(false);
    }
    annotate(report);
    Ok(())
}

/// Scans every tree: record name and report.
pub fn run_all() -> Result<Vec<(String, String)>, String> {
    let timestamp = Timestamp::parse(SCANNED).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for (name, build) in cases() {
        let why = |e: &dyn std::fmt::Display| format!("{name}: {e}");
        let tree = Tree::new(name).map_err(|e| why(&e))?;
        let request = build(&tree).map_err(|e| why(&e))?;
        let env = environment();
        let checked = validate(&request, &env).map_err(|e| why(&e))?;
        let id = "scan-000000000000000000000000".to_owned();
        let mut report = scan_at(&Cancel::new(), &checked, env, "UTC".into(), id, timestamp);
        // Only these change between runs and releases.
        report.elapsed_seconds = 0.0;
        report.version = "0.3.0".into();
        if cfg!(windows) {
            fill_unknown_identities(&mut report).map_err(|e| why(&e))?;
        }
        let json = serde_json::to_string_pretty(&report).map_err(|e| why(&e))?;
        out.push((format!("{name}.json"), portable(&json, &tree)));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a Windows run does, checked on every system.
    #[test]
    fn unknown_identities_leave_the_rest_comparable() {
        let recorded = include_str!("../golden/scans/mixed.json");
        let recorded: Report = serde_json::from_str(recorded).unwrap_or_else(|e| panic!("{e}"));
        let mut report = recorded.clone();
        assert!(files(&mut report).count() > 3);
        assert!(fill_unknown_identities(&mut report).is_err());
        for file in files(&mut report) {
            file.device.clear();
            file.identity.clear();
            (file.hardlink, file.sparse) = (None, None);
        }
        annotate(&mut report);
        assert_ne!(report, recorded);
        assert_eq!(fill_unknown_identities(&mut report), Ok(()));
        assert_eq!(report, recorded);
    }
}
