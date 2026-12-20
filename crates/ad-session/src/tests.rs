//! Read-path tests on synthetic private folders under the system temp directory.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use super::{SessionError, SessionStore, valid_id};

/// Windows canonical paths start with `\\?\`, a form the scope rules refuse.
fn plain(path: PathBuf) -> PathBuf {
    path.to_string_lossy()
        .strip_prefix(r"\\?\")
        .map(PathBuf::from)
        .unwrap_or(path)
}

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A private temporary folder, removed on drop. Canonical, because on macOS the
/// temp directory sits behind the `/var` → `/private/var` link the store refuses.
struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        let base =
            plain(fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir()));
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("ad-session-test-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
        chmod(&dir, 0o700);
        Self(dir)
    }
    fn sessions(&self) -> PathBuf {
        let dir = self.0.join("sessions");
        if !dir.exists() {
            fs::create_dir(&dir).unwrap_or_else(|e| panic!("{e}"));
            chmod(&dir, 0o700);
        }
        dir
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Windows has no mode bits; privacy there follows the parent folder's ACL.
#[cfg(not(unix))]
fn chmod(_: &Path, _: u32) {}

#[cfg(unix)]
fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
}

fn write(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).unwrap_or_else(|e| panic!("{e}"));
    chmod(&path, 0o600);
    path
}

fn report(id: &str) -> String {
    format!(r#"{{"schema_version": "1.0", "scan_id": "{id}", "results": []}}"#)
}

fn review(id: &str, decision: &str, note_len: usize) -> String {
    format!(
        r#"{{"schema_version": "1.0", "scan_id": "{id}", "status": "ACTIVE",
        "decisions": {{"D-000001": {{"decision": "{decision}", "note": "{}",
        "updated_at": "2026-10-29T00:00:00Z"}}}}}}"#,
        "n".repeat(note_len)
    )
}

fn err<T: std::fmt::Debug>(result: Result<T, SessionError>) -> String {
    match result {
        Ok(v) => panic!("expected an error, got {v:?}"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn ids_follow_the_go_pattern() {
    assert!(valid_id("scan-0a1b") && valid_id("D-000001") && valid_id(&"a".repeat(96)));
    for bad in ["", "-x", "_x", "a.b", "../x", "a/b", "é", &"a".repeat(97)] {
        assert!(!valid_id(bad), "{bad}");
    }
}

#[test]
fn missing_folder_lists_nothing_and_never_creates_it() {
    let t = Temp::new();
    let missing = t.0.join("not-there").join("sessions");
    assert_eq!(SessionStore::new(&missing).list().ok(), Some(Vec::new()));
    assert!(!t.0.join("not-there").exists());
}

#[test]
fn lists_loads_and_reads_review_state() -> Result<(), SessionError> {
    let t = Temp::new();
    let dir = t.sessions();
    write(&dir, "scan-b.json", &report("scan-b"));
    write(&dir, "scan-a.json", &report("scan-a"));
    write(&dir, "scan-a.review.json", &review("scan-a", "keep", 3));
    write(&dir, "notes.txt", "x");
    write(&dir, "bad.id.json", "{}");
    fs::create_dir(dir.join("folder.json"))?;
    let store = SessionStore::new(&dir);

    assert_eq!(store.list()?, ["scan-a", "scan-b"]);
    assert_eq!(store.load("scan-a")?.scan_id, "scan-a");
    assert!(store.load("folder").is_err(), "a folder is not a session");
    assert_eq!(
        store.state("scan-a")?.decisions["D-000001"].decision,
        "keep"
    );
    let fresh = store.state("scan-b")?;
    assert_eq!(
        (fresh.status.as_str(), fresh.decisions.len()),
        ("ACTIVE", 0)
    );
    Ok(())
}

#[test]
fn relative_and_dotted_paths_are_cleaned_like_go() -> Result<(), SessionError> {
    let t = Temp::new();
    let dir = t.sessions();
    write(&dir, "scan-a.json", &report("scan-a"));
    let dotted = t.0.join("sessions").join("..").join("sessions").join(".");
    assert_eq!(SessionStore::new(dotted).list()?, ["scan-a"]);
    Ok(())
}

#[cfg(unix)]
#[test]
fn refuses_non_private_folders_and_files() {
    let t = Temp::new();
    let dir = t.sessions();
    let file = write(&dir, "scan-a.json", &report("scan-a"));
    let store = SessionStore::new(&dir);

    chmod(&file, 0o644);
    assert_eq!(
        err(store.load("scan-a")),
        "session file must be private (mode 0600)"
    );
    chmod(&file, 0o600);
    chmod(&dir, 0o750);
    assert_eq!(
        err(store.list()),
        "session directory must be private (mode 0700)"
    );
}

#[cfg(unix)]
#[test]
fn refuses_links_in_the_folder_path_and_for_files() {
    let t = Temp::new();
    let dir = t.sessions();
    write(&dir, "scan-a.json", &report("scan-a"));
    let alias = t.0.join("alias");
    symlink(&dir, &alias).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        err(SessionStore::new(&alias).list()),
        "session directory contains a link or non-directory"
    );

    let outside = write(&t.0, "outside.json", &report("scan-b"));
    symlink(&outside, dir.join("scan-b.json")).unwrap_or_else(|e| panic!("{e}"));
    let store = SessionStore::new(&dir);
    assert_eq!(store.list().ok(), Some(vec!["scan-a".to_owned()]));
    assert_eq!(
        err(store.load("scan-b")),
        "session must be a bounded regular file"
    );
}

#[test]
fn refuses_volume_root_and_bad_ids() {
    let root = if cfg!(windows) { r"C:\" } else { "/" };
    assert_eq!(
        err(SessionStore::new(root).list()),
        "session directory cannot be a volume root"
    );
    let t = Temp::new();
    let store = SessionStore::new(t.sessions());
    for id in ["../x", "", "a.b", "..", "/absolute", r"bad\name", "nul\0"] {
        assert_eq!(err(store.load(id)), "invalid scan or finding ID");
    }
}

#[test]
fn validates_stored_content() {
    let t = Temp::new();
    let dir = t.sessions();
    let store = SessionStore::new(&dir);

    write(&dir, "scan-a.json", &format!("{} {{}}", report("scan-a")));
    assert_eq!(err(store.load("scan-a")), "session has trailing data");
    write(&dir, "scan-a.json", &report("scan-other"));
    assert_eq!(
        err(store.load("scan-a")),
        "stored scan ID or schema version is invalid"
    );

    write(&dir, "scan-a.json", &format!("{}\n", report("scan-a")));
    write(&dir, "scan-a.review.json", &review("scan-a", "delete", 0));
    assert_eq!(err(store.state("scan-a")), "invalid stored review decision");
    write(&dir, "scan-a.review.json", &review("scan-a", "keep", 8193));
    assert_eq!(err(store.state("scan-a")), "invalid stored review decision");
    write(&dir, "scan-a.review.json", &review("scan-other", "keep", 0));
    assert_eq!(err(store.state("scan-a")), "invalid review state");
    write(&dir, "scan-a.review.json", &review("scan-a", "keep", 8192));
    assert!(store.state("scan-a").is_ok());
}

#[test]
fn refuses_oversized_files_without_reading_them() -> Result<(), SessionError> {
    let t = Temp::new();
    let dir = t.sessions();
    let path = write(&dir, "scan-a.json", "");
    // Sparse: no data blocks are written.
    fs::File::options()
        .write(true)
        .open(&path)?
        .set_len(super::MAX_STORED_BYTES + 1)?;
    assert_eq!(
        err(SessionStore::new(&dir).load("scan-a")),
        "session must be a bounded regular file"
    );
    Ok(())
}

/// Checks the private mode of something the store created. Nothing to see on Windows.
fn assert_mode(path: &Path, want: u32) {
    let meta = fs::symlink_metadata(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    #[cfg(unix)]
    assert_eq!(
        meta.permissions().mode() & 0o777,
        want,
        "{}",
        path.display()
    );
    let _ = (meta, want);
}

fn sample(id: &str) -> ad_model::Report {
    serde_json::from_str(&report(id)).unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn save_creates_private_folders_and_round_trips() -> Result<(), SessionError> {
    let temp = Temp::new();
    let dir = temp.0.join("new").join("sessions");
    let store = SessionStore::new(&dir);
    store.save(&sample("scan-a"))?;
    assert_mode(&temp.0.join("new"), 0o700);
    assert_mode(&dir, 0o700);
    let file = dir.join("scan-a.json");
    assert_mode(&file, 0o600);
    let text = fs::read_to_string(&file).unwrap_or_else(|e| panic!("{e}"));
    assert!(
        text.starts_with("{\n  \"schema_version\": \"1.0\""),
        "{text}"
    );
    assert!(text.ends_with("}\n"));
    assert_eq!(store.load("scan-a")?, sample("scan-a"));
    assert_eq!(store.list()?, ["scan-a".to_owned()]);
    // Nothing else is left behind: no lock, no temporary file.
    let names: Vec<_> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{e}"))
        .filter_map(|e| e.ok().map(|e| e.file_name()))
        .collect();
    assert_eq!(names, ["scan-a.json"]);
    Ok(())
}

#[test]
fn save_never_replaces_and_respects_locks() -> Result<(), SessionError> {
    let temp = Temp::new();
    let dir = temp.sessions();
    let store = SessionStore::new(&dir);
    store.save(&sample("scan-a"))?;
    assert_eq!(err(store.save(&sample("scan-a"))), "scan ID already exists");

    write(&dir, ".lock-scan-b", "");
    let busy = err(store.save(&sample("scan-b")));
    assert!(
        busy.starts_with("session is busy or has a stale lock"),
        "{busy}"
    );
    assert!(!dir.join("scan-b.json").exists());
    // The other process's lock is left alone.
    assert!(dir.join(".lock-scan-b").exists());

    assert_eq!(
        err(store.save(&sample("../x"))),
        "invalid scan or finding ID"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn save_refuses_links_and_non_private_folders() {
    let temp = Temp::new();
    let dir = temp.sessions();
    let store = SessionStore::new(&dir);
    symlink(temp.0.join("elsewhere"), dir.join("scan-l.json")).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(err(store.save(&sample("scan-l"))), "scan ID already exists");
    assert!(!temp.0.join("elsewhere").exists());

    chmod(&dir, 0o755);
    assert_eq!(
        err(store.save(&sample("scan-m"))),
        "session directory must be private (mode 0700)"
    );
    chmod(&dir, 0o700);

    let linked = temp.0.join("linked");
    symlink(&dir, &linked).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        err(SessionStore::new(&linked).save(&sample("scan-n"))),
        "session directory contains a link or non-directory"
    );
}

fn with_finding(id: &str) -> String {
    format!(
        r#"{{"schema_version": "1.0", "scan_id": "{id}",
        "results": [{{"feature": "junk", "findings": [{{"id": "J-000001"}}]}}]}}"#
    )
}

#[test]
fn review_writes_a_private_go_shaped_state_and_keeps_others() -> Result<(), SessionError> {
    let temp = Temp::new();
    let dir = temp.sessions();
    write(&dir, "scan-r.json", &with_finding("scan-r"));
    let report_before = fs::read(dir.join("scan-r.json")).unwrap_or_default();
    let store = SessionStore::new(&dir);
    store.review("scan-r", "J-000001", "keep", "<b>mine</b>\nline 2")?;
    let file = dir.join("scan-r.review.json");
    assert_mode(&file, 0o600);
    let text = fs::read_to_string(&file).unwrap_or_default();
    assert!(
        text.starts_with(
            "{\n  \"schema_version\": \"1.0\",\n  \"scan_id\": \"scan-r\",\n  \"status\": \"ACTIVE\",\n  \"decisions\": {\n    \"J-000001\": {\n      \"decision\": \"keep\","
        ),
        "{text}"
    );
    assert!(text.ends_with("}\n"));
    let state = store.state("scan-r")?;
    let saved = &state.decisions["J-000001"];
    assert_eq!(
        (saved.decision.as_str(), saved.note.as_str()),
        ("keep", "<b>mine</b>\nline 2")
    );
    // Changing it replaces the one entry; the report itself is never touched.
    store.review("scan-r", "J-000001", "review-later", "")?;
    assert_eq!(
        store.state("scan-r")?.decisions["J-000001"].decision,
        "review-later"
    );
    assert_eq!(
        fs::read(dir.join("scan-r.json")).unwrap_or_default(),
        report_before
    );
    let mut names: Vec<_> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{e}"))
        .filter_map(|e| e.ok().map(|e| e.file_name()))
        .collect();
    names.sort();
    assert_eq!(names, ["scan-r.json", "scan-r.review.json"]);
    Ok(())
}

#[test]
fn review_refuses_like_go() -> Result<(), SessionError> {
    let temp = Temp::new();
    let dir = temp.sessions();
    write(&dir, "scan-r.json", &with_finding("scan-r"));
    let store = SessionStore::new(&dir);
    assert_eq!(
        err(store.review("scan-r", "J-000001", "delete", "")),
        "decision must be keep, review-later, skip, or mark-reviewed"
    );
    assert_eq!(
        err(store.review("scan-r", "J-000001", "keep", &"x".repeat(8193))),
        "review note exceeds 8192 bytes"
    );
    store.review("scan-r", "J-000001", "keep", &"é".repeat(4096))?;
    assert_eq!(
        err(store.review("scan-r", "../x", "keep", "")),
        "invalid scan or finding ID"
    );
    assert_eq!(
        err(store.review("scan-r", "J-999999", "keep", "")),
        "finding is not in this scan"
    );
    assert!(
        store
            .review("scan-none", "J-000001", "keep", "")
            .is_err_and(|e| e.is_not_found())
    );

    write(&dir, ".lock-scan-r", "");
    let busy = err(store.review("scan-r", "J-000001", "skip", ""));
    assert!(
        busy.starts_with("session is busy or has a stale lock"),
        "{busy}"
    );
    fs::remove_file(dir.join(".lock-scan-r")).unwrap_or_else(|e| panic!("{e}"));

    #[cfg(unix)]
    {
        let target = temp.0.join("elsewhere");
        fs::remove_file(dir.join("scan-r.review.json")).unwrap_or_else(|e| panic!("{e}"));
        symlink(&target, dir.join("scan-r.review.json")).unwrap_or_else(|e| panic!("{e}"));
        assert!(store.review("scan-r", "J-000001", "keep", "").is_err());
        assert!(!target.exists());
    }
    Ok(())
}

#[test]
fn cancel_closes_review_but_keeps_decisions() -> Result<(), SessionError> {
    let temp = Temp::new();
    let dir = temp.sessions();
    write(&dir, "scan-r.json", &with_finding("scan-r"));
    let store = SessionStore::new(&dir);
    store.review("scan-r", "J-000001", "keep", "n")?;
    store.cancel("scan-r")?;
    let state = store.state("scan-r")?;
    assert_eq!(state.status, "CANCELLED");
    assert_eq!(state.decisions["J-000001"].note, "n");
    assert_eq!(
        err(store.review("scan-r", "J-000001", "skip", "")),
        "session is cancelled; findings remain available for inspection and export"
    );
    // Cancelling twice is harmless; a session with no state yet can be cancelled.
    store.cancel("scan-r")?;
    write(&dir, "scan-s.json", &report("scan-s"));
    store.cancel("scan-s")?;
    assert_eq!(store.state("scan-s")?.status, "CANCELLED");
    assert!(store.cancel("scan-none").is_err_and(|e| e.is_not_found()));
    Ok(())
}

#[test]
fn action_plan_journal_and_locks() {
    let temp = Temp::new();
    let dir = temp.sessions();
    let store = SessionStore::new(&dir);
    let scan = "scan-1";
    let report = ad_model::Report {
        schema_version: "1.0".into(),
        scan_id: scan.into(),
        ..ad_model::Report::default()
    };
    store.save(&report).unwrap_or_else(|e| panic!("{e}"));
    let id = "plan-0123456789abcdef01234567";
    let plan = serde_json::json!({"id": id, "target": "synthetic"});
    store.save_plan(id, &plan).unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        store.save_plan(id, &plan),
        Err(SessionError::PlanExists)
    ));
    assert_eq!(store.load_plan::<serde_json::Value>(id).ok(), Some(plan));
    assert!(
        store
            .load_outcome::<serde_json::Value>(id)
            .is_err_and(|e| e.is_not_found())
    );

    let held = store.lock_actions().unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(store.lock_actions(), Err(SessionError::Busy(_))));
    drop(held);
    let held = store.lock_scan(scan).unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(store.cancel(scan), Err(SessionError::Busy(_))));
    drop(held);

    assert_eq!(store.attempted(id).ok(), Some(false));
    store
        .claim_action(id, "hash")
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(store.attempted(id).ok(), Some(true));
    assert!(matches!(
        store.claim_action(id, "hash"),
        Err(SessionError::AlreadyAttempted)
    ));
    for status in ["STARTED", "COMPLETED"] {
        let outcome = serde_json::json!({"status": status});
        store
            .save_outcome(id, &outcome)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            store.load_outcome::<serde_json::Value>(id).ok(),
            Some(outcome)
        );
    }
    for name in [format!(".attempt-{id}"), format!("{id}.outcome.json")] {
        assert_mode(&dir.join(&name), 0o600);
    }
    assert!(matches!(
        store.claim_action("../escape", "h"),
        Err(SessionError::InvalidId)
    ));
    assert!(matches!(
        store.lock_scan("../escape"),
        Err(SessionError::InvalidId)
    ));
    assert_eq!(store.list().ok(), Some(vec![scan.to_owned()]));
    store.cancel(scan).unwrap_or_else(|e| panic!("{e}"));
}

/// Runs `work` in several threads at once; how many succeeded.
fn winners(work: impl Fn() -> bool + Sync) -> usize {
    let start = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    work()
                })
            })
            .collect();
        threads
            .into_iter()
            .filter_map(|t| t.join().ok())
            .filter(|won| *won)
            .count()
    })
}

#[test]
fn only_one_of_several_writers_wins() {
    let temp = Temp::new();
    let store = SessionStore::new(temp.sessions());
    for round in 0..20 {
        let report = sample(&format!("scan-{round}"));
        assert_eq!(winners(|| store.save(&report).is_ok()), 1);
        assert_eq!(store.load(&report.scan_id).ok(), Some(report));
        let plan = format!("plan-{round:024x}");
        let saved = store.save_plan(&plan, &serde_json::json!({"id": plan}));
        assert!(saved.is_ok());
        assert_eq!(winners(|| store.claim_action(&plan, "hash").is_ok()), 1);
    }
}
