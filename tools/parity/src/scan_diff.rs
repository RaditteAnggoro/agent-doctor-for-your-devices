//! Differential scans (Phase 3): the Go CLI and the Rust scan crates walk the
//! same synthetic trees, and every feature result must be identical, field by
//! field, including warnings, counters, digests, timestamps and decisions.
//!
//! The Go report supplies the scope (as its CLI validated it), environment and
//! scan start time; Rust then runs the scan pipeline the UI uses
//! (`ad_features::run::scan_at`) with those, and the whole report must match
//! apart from elapsed time and the version string. The first case is also saved
//! with the Rust session store and must load unchanged through Go's
//! `agent-doctor report --scan`. Trees cover links,
//! loops, hardlinks, a pipe, protected and cloud names, exclusions, depth, entry
//! and byte budgets, permission-denied folders, overlapping roots and names that
//! need quoting. Only files created here are scanned.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ad_features::run::{Checked, scan_at};
use ad_model::{Report, ReviewState};
use ad_scan::Cancel;
use ad_session::SessionStore;

/// Windows canonical paths start with `\\?\`, a form the scope rules refuse.
pub(crate) fn plain(path: PathBuf) -> PathBuf {
    path.to_string_lossy()
        .strip_prefix(r"\\?\")
        .map(PathBuf::from)
        .unwrap_or(path)
}

/// 2020-01-01T00:00:00Z: old enough for junk.
const OLD: u64 = 1_577_836_800;
/// A name that needs Go's `%q` escapes: quotes, a backslash and a bidi override.
#[cfg(unix)]
const ODD: &str = "locked \"q\" \\ \u{202e}gpj.exe";

struct Tree {
    base: PathBuf,
}

impl Tree {
    fn new(name: &str) -> io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!(
            "agent-doctor-scan-diff-{name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&base)?;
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
        if old {
            let f = fs::OpenOptions::new().write(true).open(&p)?;
            f.set_modified(UNIX_EPOCH + Duration::from_secs(OLD))?;
        }
        Ok(())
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

/// Builds a tree and returns the scan arguments.
type Build = fn(&Tree) -> io::Result<Vec<String>>;

fn mixed(t: &Tree) -> io::Result<Vec<String>> {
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
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(t.path("root/dup/a.txt"), t.path("root/link-file"))?;
        std::os::unix::fs::symlink(t.path("outside"), t.path("root/link-out"))?;
        std::os::unix::fs::symlink(t.path("root"), t.path("root/loop"))?;
        fs::hard_link(t.path("root/dup/a.txt"), t.path("root/dup/hard.txt"))?;
        let _ = Command::new("mkfifo").arg(t.path("root/pipe")).status();
    }
    Ok(vec![
        "--scope".into(),
        t.arg("root"),
        "--exclude".into(),
        t.arg("root/excluded"),
    ])
}

fn depth(t: &Tree) -> io::Result<Vec<String>> {
    t.file("root/top.tmp", b"t\n", true)?;
    t.file("root/a/one.tmp", b"1\n", true)?;
    t.file("root/a/b/two.tmp", b"2\n", true)?;
    t.file("root/a/b/c/three.tmp", b"3\n", true)?;
    Ok(vec![
        "--scope".into(),
        t.arg("root"),
        "--max-depth".into(),
        "1".into(),
    ])
}

fn files_budget(t: &Tree) -> io::Result<Vec<String>> {
    for i in 0..6 {
        t.file(&format!("root/f{i}.log"), DUP, true)?;
        t.file(&format!("root/d{i}/g.log"), DUP, true)?;
    }
    Ok(vec![
        "--scope".into(),
        t.arg("root"),
        "--max-files".into(),
        "7".into(),
    ])
}

fn bytes_budget(t: &Tree, max: &str) -> io::Result<Vec<String>> {
    t.file("root/a", b"abcdef", false)?;
    t.file("root/b", b"abcdef", false)?;
    t.file("root/c", b"xyz", false)?;
    t.file("root/d", b"xyz", false)?;
    Ok(vec![
        "--scope".into(),
        t.arg("root"),
        "--max-bytes".into(),
        max.into(),
    ])
}

fn bytes_5(t: &Tree) -> io::Result<Vec<String>> {
    bytes_budget(t, "5")
}

fn bytes_14(t: &Tree) -> io::Result<Vec<String>> {
    bytes_budget(t, "14")
}

fn bytes_30(t: &Tree) -> io::Result<Vec<String>> {
    bytes_budget(t, "30")
}

/// Exactly on the comparison boundary: after hashing 6 bytes, 6 remain, and a
/// 3-byte member needs `size <= remaining / 2`.
fn compare_boundary(t: &Tree) -> io::Result<Vec<String>> {
    t.file("root/c", b"xyz", false)?;
    t.file("root/d", b"xyz", false)?;
    Ok(vec![
        "--scope".into(),
        t.arg("root"),
        "--max-bytes".into(),
        "12".into(),
    ])
}

/// Hashing boundary: the second 3-byte file needs `size <= remaining` with 3 left.
fn hash_boundary(t: &Tree) -> io::Result<Vec<String>> {
    t.file("root/c", b"xyz", false)?;
    t.file("root/d", b"xyz", false)?;
    Ok(vec![
        "--scope".into(),
        t.arg("root"),
        "--max-bytes".into(),
        "6".into(),
    ])
}

/// One byte short of the comparison boundary.
fn compare_short(t: &Tree) -> io::Result<Vec<String>> {
    t.file("root/c", b"xyz", false)?;
    t.file("root/d", b"xyz", false)?;
    Ok(vec![
        "--scope".into(),
        t.arg("root"),
        "--max-bytes".into(),
        "11".into(),
    ])
}

fn overlap(t: &Tree) -> io::Result<Vec<String>> {
    t.file("root/a.txt", DUP, false)?;
    t.file("root/sub/b.txt", DUP, false)?;
    t.file("root/sub/old.log", b"l\n", true)?;
    Ok(vec![
        "--scope".into(),
        t.arg("root"),
        "--scope".into(),
        t.arg("root/sub"),
    ])
}

#[cfg(unix)]
fn denied_subdir(t: &Tree) -> io::Result<Vec<String>> {
    t.file("root/ok/a.txt", DUP, false)?;
    t.file("root/ok/b.txt", DUP, false)?;
    t.file(&format!("root/{ODD}/hidden.txt"), DUP, false)?;
    t.lock(&format!("root/{ODD}"))?;
    Ok(vec!["--scope".into(), t.arg("root")])
}

#[cfg(unix)]
fn denied_root(t: &Tree) -> io::Result<Vec<String>> {
    t.file(&format!("root/{ODD}/hidden.txt"), DUP, false)?;
    t.lock(&format!("root/{ODD}"))?;
    Ok(vec!["--scope".into(), t.arg(&format!("root/{ODD}"))])
}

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
        cases.push(("denied-subdir", denied_subdir));
        cases.push(("denied-root", denied_root));
        cases
    };
    cases
}

/// The Rust report for the scan Go just ran, through the UI's pipeline.
fn rust_report(go: &Report) -> Report {
    let checked = Checked {
        scope: go.scope.clone(),
        features: go.selected_features.to_vec(),
        timeout: Duration::from_secs(30),
        sample: Duration::from_secs(1),
    };
    let mut rust = scan_at(
        &Cancel::new(),
        &checked,
        go.environment.clone(),
        go.display_timezone.clone(),
        go.scan_id.clone(),
        go.timestamp,
    );
    // Only these may differ: run time, and which build wrote the report.
    rust.elapsed_seconds = go.elapsed_seconds;
    rust.version.clone_from(&go.version);
    rust
}

/// Saves `report` with the Rust store and reads it back through Go's CLI.
fn go_loads_rust_session(bin: &Path, report: &Report) -> Result<(), String> {
    // Canonical: the store refuses links such as macOS `/var` → `/private/var`.
    let tmp =
        plain(fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir()));
    let dir = tmp.join(format!(
        "agent-doctor-scan-diff-store-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let result = (|| {
        let sessions = dir.join("sessions");
        SessionStore::new(&sessions)
            .save(report)
            .map_err(|e| format!("Rust save: {e}"))?;
        let output = Command::new(bin)
            .args([
                "report",
                "--scan",
                &report.scan_id,
                "--format",
                "json",
                "--data-dir",
            ])
            .arg(&sessions)
            .env("TZ", "UTC")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| e.to_string())?;
        if !output.status.success() {
            return Err(format!(
                "Go could not load the Rust session: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        let loaded: Report =
            serde_json::from_slice(&output.stdout).map_err(|e| format!("Go report output: {e}"))?;
        if &loaded != report {
            let pretty = |r: &Report| serde_json::to_string_pretty(r).unwrap_or_default();
            return Err(format!(
                "Go changed the Rust session on load\n{}",
                crate::first_difference(&pretty(report), &pretty(&loaded))
            ));
        }
        review_turns(bin, &sessions, report)
    })();
    let _ = fs::remove_dir_all(&dir);
    result
}

/// Runs the Go CLI as `bin <flags> --data-dir <sessions> <positionals>` (Go's
/// flag parser stops at the first positional); its stdout, or `Err(stderr)`.
fn go_cli(
    bin: &Path,
    sessions: &Path,
    flags: &[&str],
    positionals: &[&str],
) -> Result<Vec<u8>, String> {
    let output = Command::new(bin)
        .args(flags)
        .arg("--data-dir")
        .arg(sessions)
        .args(positionals)
        .env("TZ", "UTC")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(String::from_utf8_lossy(&output.stderr).into_owned())
    }
}

/// Go's view of the review state (`session resume --format json`).
fn go_state(bin: &Path, sessions: &Path, id: &str) -> Result<ReviewState, String> {
    let stdout = go_cli(
        bin,
        sessions,
        &["session", "--format", "json"],
        &["resume", id],
    )
    .map_err(|e| format!("Go session resume: {e}"))?;
    let value: serde_json::Value =
        serde_json::from_slice(&stdout).map_err(|e| format!("Go session resume: {e}"))?;
    serde_json::from_value(value["review_state"].clone())
        .map_err(|e| format!("Go review state: {e}"))
}

/// Go and Rust take turns on one session folder: Rust records a decision, Go
/// reads it and records another, Rust reads both, Rust closes the review and
/// Go then refuses a new decision. Every step must see the other's writes.
fn review_turns(bin: &Path, sessions: &Path, report: &Report) -> Result<(), String> {
    let ids: Vec<&str> = report
        .results
        .iter()
        .flat_map(|r| r.findings.iter())
        .map(|f| f.id.as_str())
        .collect();
    let (Some(first), Some(second)) = (ids.first(), ids.get(1)) else {
        return Err("review check needs a report with two findings".into());
    };
    let id = report.scan_id.as_str();
    let store = SessionStore::new(sessions);
    store
        .review(id, first, "keep", "<rust> & \"note\"\nline 2")
        .map_err(|e| format!("Rust review: {e}"))?;
    let rust_state = store.state(id).map_err(|e| e.to_string())?;
    if go_state(bin, sessions, id)? != rust_state {
        return Err("Go reads a different review state than Rust wrote".into());
    }
    go_cli(
        bin,
        sessions,
        &[
            "review",
            "--scan",
            id,
            "--decision",
            "review-later",
            "--note",
            "dari Go",
        ],
        &[second],
    )
    .map_err(|e| format!("Go review: {e}"))?;
    let both = store
        .state(id)
        .map_err(|e| format!("Rust reads Go's write: {e}"))?;
    let first_kept = both.decisions.get(*first) == rust_state.decisions.get(*first);
    let second_go = both
        .decisions
        .get(*second)
        .is_some_and(|d| d.decision == "review-later" && d.note == "dari Go");
    if !first_kept || !second_go || both.status != "ACTIVE" {
        return Err(format!("Rust reads Go's review write wrongly: {both:?}"));
    }
    store.cancel(id).map_err(|e| format!("Rust cancel: {e}"))?;
    if go_state(bin, sessions, id)?.status != "CANCELLED" {
        return Err("Go does not see the session closed by Rust".into());
    }
    match go_cli(
        bin,
        sessions,
        &["review", "--scan", id, "--decision", "skip"],
        &[first],
    ) {
        Err(stderr) if stderr.contains("session is cancelled") => {}
        other => {
            return Err(format!(
                "Go accepted a decision after Rust closed the review: {other:?}"
            ));
        }
    }
    Ok(())
}

fn go_report(bin: &Path, tree: &Tree, args: &[String]) -> Result<Report, String> {
    let output = Command::new(bin)
        .args(["scan", "--feature", "junk,duplicates", "--format", "json"])
        .args(args)
        .current_dir(&tree.base)
        .env("TZ", "UTC")
        .env("LC_ALL", "C")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout).map_err(|e| {
        format!(
            "Go output is not a report ({e}); stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

/// Runs every case. `Ok(false)` if any result differs.
pub fn run(bin: &Path) -> Result<bool, String> {
    let mut ok = true;
    let mut checked = 0;
    for (name, build) in cases() {
        let tree = Tree::new(name).map_err(|e| format!("{name}: {e}"))?;
        let args = build(&tree).map_err(|e| format!("{name}: {e}"))?;
        let report = go_report(bin, &tree, &args).map_err(|e| format!("{name}: {e}"))?;
        let rust = rust_report(&report);
        if checked == 0 {
            go_loads_rust_session(bin, &rust).map_err(|e| format!("{name}: {e}"))?;
            println!(
                "  {name}: saved by Rust, loaded unchanged by Go; review decisions and close shared both ways"
            );
        }
        checked += 1;
        if rust == report {
            let findings: usize = rust.results.iter().map(|r| r.findings.len()).sum();
            let statuses: Vec<&str> = rust
                .results
                .iter()
                .map(|r| r.coverage.status.as_str())
                .collect();
            println!(
                "  {name}: identical ({findings} findings, coverage {})",
                statuses.join("/")
            );
            continue;
        }
        ok = false;
        let pretty = |r: &Report| serde_json::to_string_pretty(r).unwrap_or_default();
        eprintln!(
            "DIFFERENT {name}\n{}",
            crate::first_difference(&pretty(&report), &pretty(&rust))
        );
    }
    println!(
        "scan-diff: {} {checked} synthetic trees, Go and Rust results {}",
        if ok { "matched" } else { "FAILED" },
        if ok { "identical" } else { "differ" }
    );
    Ok(ok)
}
