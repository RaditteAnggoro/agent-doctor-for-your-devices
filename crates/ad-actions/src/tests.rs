//! Port of the plan tests in `internal/core/actions/actions_test.go`, on
//! synthetic files only. A fake Trash moves files inside the temporary folder; only
//! the ignored, opt-in test at the end uses the real one.

use std::cell::Cell;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime};

use ad_model::{
    ActionOutcome, Duplicate, Environment, FeatureResult, File, Finding, Fingerprint, Junk, Plan,
    Report, Scope, Timestamp,
};
use ad_scan::Cancel;
use ad_session::{SessionError, SessionStore};

use super::execute::{Applied, Backend, apply_with, execute, running};
use super::fingerprint::{fingerprint, untouched};
use super::{Options, Refusal, approval_hash, build, expired, load, policy, prepare, validate};

const TEXT: &str = "synthetic data only";

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|e| panic!("{e}"));
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("ad-actions-test-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap_or_else(|e| panic!("{e}"));
        chmod(&dir, 0o700);
        Self(dir)
    }

    fn file(&self, rel: &str, body: &str) -> String {
        let path = self.0.join(rel);
        let parent = path.parent().unwrap_or(&self.0);
        fs::create_dir_all(parent).unwrap_or_else(|e| panic!("{e}"));
        fs::write(&path, body).unwrap_or_else(|e| panic!("{e}"));
        path.to_string_lossy().into_owned()
    }

    fn path(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap_or_else(|e| panic!("{e}"));
}

/// The files as a real scan records them.
fn scanned(dir: &Temp) -> (Scope, Vec<File>) {
    let scope = Scope {
        roots: vec![dir.path()].into(),
        max_files: 100,
        max_depth: 10,
        max_bytes: 1 << 20,
        ..Scope::default()
    };
    let files = ad_scan::walk(&Cancel::new(), &scope)
        .entries
        .into_iter()
        .map(|e| e.file)
        .collect();
    (scope, files)
}

fn report(scope: Scope, finding: Finding) -> Report {
    Report {
        schema_version: "1.0".into(),
        scan_id: "synthetic-action".into(),
        timestamp: Timestamp::from_system_time(SystemTime::now() - Duration::from_secs(60)),
        environment: Environment {
            os: ad_platform::go_os().into(),
            kind: "native".into(),
            ..Environment::default()
        },
        scope,
        results: vec![FeatureResult {
            findings: vec![finding].into(),
            ..FeatureResult::default()
        }]
        .into(),
        ..Report::default()
    }
}

fn junk(dir: &Temp) -> (Report, String) {
    let path = dir.file("old ; harmless.tmp", TEXT);
    let (scope, files) = scanned(dir);
    let finding = Finding {
        id: "J-000001".into(),
        possible_consequences: "Synthetic retention review".into(),
        junk: Some(Junk {
            file: files[0].clone(),
            ..Junk::default()
        }),
        ..Finding::default()
    };
    (report(scope, finding), path)
}

fn options(target: &str) -> Options {
    Options {
        action: "trash".into(),
        target: target.into(),
        backup_reviewed: true,
        max_read_bytes: 1 << 20,
        ..Options::default()
    }
}

fn plan(report: &Report, id: &str, options: &Options) -> Result<Plan, String> {
    build(&Cancel::new(), report, id, options, SystemTime::now())
}

fn made(report: &Report, id: &str, options: &Options) -> Plan {
    plan(report, id, options).unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn plan_records_the_exact_file_and_reads_only() {
    let dir = Temp::new();
    let (report, path) = junk(&dir);
    let before = fs::metadata(&path).unwrap_or_else(|e| panic!("{e}"));
    let p = made(&report, "J-000001", &options(&path));
    let after = fs::metadata(&path).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(before.modified().ok(), after.modified().ok());
    assert_eq!(fs::read_to_string(&path).ok().as_deref(), Some(TEXT));
    assert_eq!(
        (p.target.path.as_str(), p.target.logical_bytes),
        (path.as_str(), 19)
    );
    assert_eq!(p.approved_root, dir.path());
    assert_eq!(p.consequences[0], "Synthetic retention review");
    assert_eq!(p.schema_version, "2.0");
    assert_eq!(validate(&p, SystemTime::now()), Ok(()));
    // The saved form is the approved form.
    let json = serde_json::to_string(&p).unwrap_or_else(|e| panic!("{e}"));
    let back: Plan = serde_json::from_str(&json).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(back, p);
    let extra = json.replacen('{', r#"{"note":"unhashed","#, 1);
    assert!(serde_json::from_str::<Plan>(&extra).is_err());
}

#[test]
fn approval_hash_is_canonical_json() {
    let at = |text| Timestamp::parse(text).unwrap_or_else(|e| panic!("{e}"));
    let mut p = Plan {
        schema_version: "2.0".into(),
        id: "plan-0123456789abcdef01234567".into(),
        scan_id: "scan-1".into(),
        finding_id: "J-000001".into(),
        action: "TRASH_FILE".into(),
        os: "darwin".into(),
        created: at("2026-12-20T01:02:03.5Z"),
        expires: at("2026-12-20T01:17:03.5Z"),
        target: Fingerprint {
            path: "/s/é \"q\" <&>\u{1}\u{2028}/x".into(),
            device: "1".into(),
            identity: "1:2".into(),
            size: 3,
            modified: at("2025-01-01T00:00:00Z"),
            sha256: "ab".into(),
            logical_bytes: 3,
            directory: false,
        },
        retain: None,
        approved_root: "/s".into(),
        max_read_bytes: 1 << 30,
        backup_reviewed: true,
        bundle_only: false,
        consequences: vec!["a\nb".into()],
        recovery: "r".into(),
        approval_hash: "ignored".into(),
    };
    // Computed independently with Python's json and hashlib.
    assert_eq!(
        approval_hash(&p).as_deref(),
        Ok("4cc2632fe84276d9388a81f88e918c96952dbd84b2f8b82786651a0fc838aa35")
    );
    p.target.size = 1 << 53;
    assert!(approval_hash(&p).is_err(), "not exact as a JCS number");
}

#[test]
fn edits_and_expiry_are_refused() {
    let dir = Temp::new();
    let (report, path) = junk(&dir);
    let p = made(&report, "J-000001", &options(&path));
    let now = SystemTime::now();
    let edits: [fn(&mut Plan); 7] = [
        |p| p.target.path.push_str("other"),
        |p| p.consequences.clear(),
        |p| p.max_read_bytes += 1,
        |p| p.schema_version = "1.0".into(),
        |p| p.id = "plan-0123456789ABCDEF01234567".into(),
        |p| p.backup_reviewed = false,
        |p| p.approval_hash = p.approval_hash.to_uppercase(),
    ];
    for edit in edits {
        let mut edited = p.clone();
        edit(&mut edited);
        assert!(validate(&edited, now).is_err(), "{edited:?}");
    }
    // A longer life is refused even when the hash is recomputed to match.
    let mut longer = p.clone();
    longer.expires = Timestamp::from_system_time(now + Duration::from_secs(3600));
    longer.approval_hash = approval_hash(&longer).unwrap_or_default();
    assert!(validate(&longer, now).is_err());
    assert!(!expired(&p, now));
    assert!(expired(&p, now + Duration::from_secs(15 * 60)));
    assert!(
        expired(&p, now - Duration::from_secs(60)),
        "clock moved back"
    );
}

#[test]
fn unsafe_requests_are_refused() {
    type Change = fn(&mut Report, &mut Options, &str);
    let dir = Temp::new();
    let (good, path) = junk(&dir);
    let sibling = dir.file("not-in-scan", TEXT);
    let cases: [(Change, &str); 10] = [
        (|_, o, _| o.backup_reviewed = false, "--backup-reviewed"),
        (|_, o, _| o.max_read_bytes = 0, "read budget"),
        (|_, o, _| o.max_read_bytes = 1, "hash budget"),
        (
            |r, _, _| {
                r.timestamp =
                    Timestamp::from_system_time(SystemTime::now() - Duration::from_secs(25 * 3600));
            },
            "older than 24 hours",
        ),
        (|r, _, _| r.environment.kind = "container".into(), "native"),
        (|r, _, _| r.environment.remote = true, "native"),
        (|_, o, other| o.target = other.into(), "not a file recorded"),
        (|_, o, _| o.target.clear(), "--target"),
        (|_, o, _| o.action = "delete".into(), "trash or uninstall"),
        (
            |r, _, _| r.scope.exclusions = r.scope.roots.clone(),
            "outside scope",
        ),
    ];
    for (change, why) in cases {
        let (mut r, mut o) = (good.clone(), options(&path));
        change(&mut r, &mut o, &sibling);
        let refused = plan(&r, "J-000001", &o).expect_err(why);
        assert!(refused.contains(why), "{refused}");
    }
    assert!(plan(&good, "J-999999", &options(&path)).is_err());
    let stopped = Cancel::new();
    stopped.cancel();
    assert!(
        build(
            &stopped,
            &good,
            "J-000001",
            &options(&path),
            SystemTime::now()
        )
        .is_err()
    );

    for mode in [0o777, 0o770] {
        chmod(&dir.0, mode);
        let refused = plan(&good, "J-000001", &options(&path)).expect_err("shared parent");
        assert!(refused.contains("action parent"), "{refused}");
    }
    chmod(&dir.0, 0o700);
    assert!(plan(&good, "J-000001", &options(&path)).is_ok());
}

#[test]
fn a_changed_linked_or_replaced_target_is_refused() {
    type Change = fn(&Temp, &str);
    let changes: [(Change, &str); 4] = [
        (
            |_, path| fs::write(path, "different contents!").unwrap_or_else(|e| panic!("{e}")),
            "changed since scan",
        ),
        (
            |dir, path| {
                fs::hard_link(path, dir.0.join("alias")).unwrap_or_else(|e| panic!("{e}"));
            },
            "hardlink",
        ),
        (
            |dir, path| {
                let moved = dir.0.join("moved");
                fs::rename(path, &moved).unwrap_or_else(|e| panic!("{e}"));
                symlink(&moved, path).unwrap_or_else(|e| panic!("{e}"));
            },
            "link or irregular",
        ),
        (
            |_, path| {
                fs::remove_file(path).unwrap_or_else(|e| panic!("{e}"));
                fs::create_dir(path).unwrap_or_else(|e| panic!("{e}"));
            },
            "unexpected target type",
        ),
    ];
    for (change, why) in changes {
        let dir = Temp::new();
        let (report, path) = junk(&dir);
        // A different time, whatever the clock's resolution.
        let old = SystemTime::now() - Duration::from_secs(3600);
        fs::File::options()
            .write(true)
            .open(&path)
            .and_then(|f| f.set_modified(old))
            .unwrap_or_else(|e| panic!("{e}"));
        let mut report = report;
        let (_, files) = scanned(&dir);
        if let Some(j) = report.results[0].findings[0].junk.as_mut() {
            j.file = files[0].clone();
        }
        assert!(plan(&report, "J-000001", &options(&path)).is_ok());
        change(&dir, &path);
        let refused = plan(&report, "J-000001", &options(&path)).expect_err(why);
        assert!(refused.contains(why), "{refused}");
    }
}

#[test]
fn unmeasured_or_cloud_files_are_refused() {
    let dir = Temp::new();
    let (good, path) = junk(&dir);
    let changes: [fn(&mut File); 4] = [
        |f| f.hardlink = None,
        |f| f.hardlink = Some(true),
        |f| f.cloud = true,
        |f| f.identity.clear(),
    ];
    for change in changes {
        let mut r = good.clone();
        if let Some(j) = r.results[0].findings[0].junk.as_mut() {
            change(&mut j.file);
        }
        assert!(plan(&r, "J-000001", &options(&path)).is_err());
    }
}

#[test]
fn a_duplicate_keeps_another_verified_member() {
    let dir = Temp::new();
    let a = dir.file("a.tmp", TEXT);
    let b = dir.file("sub/b.tmp", TEXT);
    let c = dir.file("c.tmp", "other content here!");
    let (scope, files) = scanned(&dir);
    let digest = fingerprint(&Cancel::new(), &a, &dir.path(), false, 1000)
        .unwrap_or_else(|e| panic!("{e}"))
        .sha256;
    let finding = Finding {
        id: "D-000001".into(),
        duplicate: Some(Duplicate {
            match_type: "EXACT_CONTENT".into(),
            hash_algorithm: "SHA-256".into(),
            digest,
            members: files.into(),
            ..Duplicate::default()
        }),
        ..Finding::default()
    };
    let r = report(scope, finding);
    let with = |retain: &str| Options {
        retain: retain.into(),
        ..options(&a)
    };
    let p = made(&r, "D-000001", &with(&b));
    assert_eq!(p.retain.map(|k| k.path), Some(b.clone()));
    for (keep, why) in [
        ("", "--keep"),
        (a.as_str(), "--keep"),
        ("/synthetic/elsewhere", "not approved in this group"),
        (c.as_str(), "content or identity changed"),
    ] {
        let refused = plan(&r, "D-000001", &with(keep)).expect_err(why);
        assert!(refused.contains(why), "{refused}");
    }
    fs::remove_file(&b).unwrap_or_else(|e| panic!("{e}"));
    assert!(plan(&r, "D-000001", &with(&b)).is_err(), "lost copy");
}

#[test]
fn protected_managed_and_repository_paths_are_refused() {
    for path in [
        "/synthetic/.ssh/key",
        "/synthetic/OneDrive/file",
        "/synthetic/public/Uploads/file",
        "/synthetic/backups/file",
        "/synthetic/src/file",
    ] {
        assert!(policy::file(path).is_err(), "{path}");
    }
    assert_eq!(policy::file("/synthetic/downloads/file"), Ok(()));
    let dir = Temp::new();
    let file = dir.file("repo/sub/old.tmp", TEXT);
    assert_eq!(policy::file(&file), Ok(()));
    dir.file("repo/.git", "gitdir: elsewhere");
    assert!(policy::file(&file).is_err_and(|e| e.contains("repository")));
}

#[test]
fn bundles_are_hashed_whole_and_integrated_apps_refused() {
    let dir = Temp::new();
    dir.file("Synthetic.app/Contents/Info.plist", "synthetic");
    let data = dir.file("Synthetic.app/Contents/Resources/data", "before");
    let app = dir.0.join("Synthetic.app");
    let link = app.join("Contents/link");
    symlink("Info.plist", &link).unwrap_or_else(|e| panic!("{e}"));
    let path = app.to_string_lossy().into_owned();
    let print = |max| fingerprint(&Cancel::new(), &path, &dir.path(), true, max);
    let first = print(1000).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(print(1000).map(|f| f.sha256), Ok(first.sha256.clone()));
    assert_eq!(first.logical_bytes, 15);
    assert!(print(14).is_err_and(|e| e.contains("read budget")));

    // Same length and a restored time still change the digest.
    let time = fs::metadata(&data)
        .and_then(|m| m.modified())
        .unwrap_or_else(|e| panic!("{e}"));
    fs::write(&data, "edited").unwrap_or_else(|e| panic!("{e}"));
    fs::File::options()
        .write(true)
        .open(&data)
        .and_then(|f| f.set_modified(time))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_ne!(print(1000).map(|f| f.sha256), Ok(first.sha256));

    assert_eq!(policy::app(&path), Ok(()));
    fs::create_dir_all(app.join("Contents/Library/LoginItems")).unwrap_or_else(|e| panic!("{e}"));
    assert!(policy::app(&path).is_err_and(|e| e.contains("integration components")));
    for name in ["Some VPN.app", "Uninstall X.app", "plain-folder"] {
        let other = dir.0.join(name);
        fs::create_dir(&other).unwrap_or_else(|e| panic!("{e}"));
        assert!(policy::app(&other.to_string_lossy()).is_err(), "{name}");
    }
}

#[test]
fn prepare_saves_one_private_plan_only_where_trash_exists() {
    let dir = Temp::new();
    let sessions = Temp::new();
    let (report, path) = junk(&dir);
    let store = SessionStore::new(&sessions.0);
    store.save(&report).unwrap_or_else(|e| panic!("{e}"));
    let env = report.environment.clone();
    let go = |env: &Environment, scan: &str| {
        prepare(
            &store,
            env,
            scan,
            "J-000001",
            &options(&path),
            &Cancel::new(),
        )
    };
    let scan = report.scan_id.as_str();
    let remote = Environment {
        remote: true,
        ..env.clone()
    };
    assert!(matches!(go(&remote, scan), Err(Refusal::Invalid(_))));
    assert!(matches!(go(&env, "scan-missing"), Err(Refusal::Storage(_))));
    if cfg!(target_os = "macos") {
        let p = go(&env, scan).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(load(&store, &p.id), Ok(p.clone()));
        let saved = sessions.0.join(format!("{}.plan.json", p.id));
        let mode = fs::metadata(&saved).map(|m| m.permissions().mode() & 0o777);
        assert_eq!(mode.ok(), Some(0o600));
        assert_eq!(store.list().ok(), Some(vec![scan.to_owned()]));
        assert!(store.save_plan(&p.id, &p).is_err(), "immutable");
        // An edited file is refused when it is read back.
        let text = fs::read_to_string(&saved).unwrap_or_default();
        fs::write(&saved, text.replace("harmless", "hurtful!")).unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(load(&store, &p.id), Err(Refusal::Invalid(_))));
    } else {
        assert!(matches!(go(&env, scan), Err(Refusal::Unsupported(_))));
    }
    assert!(load(&store, "../escape").is_err());
    store.cancel(scan).unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(go(&env, scan), Err(Refusal::Invalid(_))));
    assert_eq!(fs::read_to_string(&path).ok().as_deref(), Some(TEXT));
}

/// A Trash inside the test's own folder.
#[derive(Default)]
struct Fake {
    calls: Cell<u32>,
    dest: String,
    error: Option<&'static str>,
    /// Pretends success without moving, or after moving something else there.
    lie: bool,
    /// Closes the fake Trash to every look after the move.
    seal: bool,
}

impl Backend for Fake {
    fn available(&self) -> Result<(), Refusal> {
        Ok(())
    }
    fn processes(&self, _: &dyn Fn() -> bool) -> Result<String, String> {
        Err("not used for files".into())
    }
    fn trash(&self, target: &Fingerprint) -> Result<String, String> {
        self.calls.set(self.calls.get() + 1);
        if let Some(e) = self.error {
            return Err(e.into());
        }
        if !self.lie {
            fs::rename(&target.path, &self.dest).map_err(|e| e.to_string())?;
        }
        if let Some(folder) = Path::new(&self.dest).parent().filter(|_| self.seal) {
            chmod(folder, 0o000);
        }
        Ok(self.dest.clone())
    }
}

fn fake(trash: &Temp) -> Fake {
    Fake {
        dest: trash
            .0
            .join("restorable.tmp")
            .to_string_lossy()
            .into_owned(),
        ..Fake::default()
    }
}

/// [`execute`] without a journal.
fn run(backend: &Fake, plan: &Plan, report: &Report) -> Result<ActionOutcome, Refusal> {
    let hash = &plan.approval_hash;
    execute(backend, &Cancel::new(), plan, report, hash, &mut |_| Ok(()))
}

#[test]
fn only_the_exact_approval_moves_the_file_once() {
    let (dir, trash) = (Temp::new(), Temp::new());
    let (report, path) = junk(&dir);
    let p = made(&report, "J-000001", &options(&path));
    let backend = fake(&trash);
    let journaled = Cell::new(0);
    let go = |hash: &str| {
        execute(&backend, &Cancel::new(), &p, &report, hash, &mut |o| {
            journaled.set(journaled.get() + 1);
            assert_eq!(
                (o.status.as_str(), o.target.as_str()),
                ("STARTED", path.as_str())
            );
            assert!(Path::new(&path).exists() && o.finished.is_zero());
            Ok(())
        })
    };
    for wrong in [
        "",
        "wrong",
        &p.approval_hash[..63],
        &p.approval_hash.to_uppercase(),
    ] {
        assert!(go(wrong).is_err());
    }
    assert_eq!((backend.calls.get(), journaled.get()), (0, 0));
    let out = go(&p.approval_hash).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out.status, "COMPLETED", "{}", out.message);
    assert_eq!(
        (
            out.files_trashed,
            out.app_bundles_trashed,
            out.permanent_deletions
        ),
        (1, 0, 0)
    );
    assert_eq!((backend.calls.get(), journaled.get()), (1, 1));
    assert_eq!(out.trash_location, backend.dest);
    assert_eq!(
        fs::read_to_string(&backend.dest).ok().as_deref(),
        Some(TEXT)
    );
}

#[test]
fn a_change_after_the_plan_is_never_dispatched() {
    type Change = fn(&Temp, &str, &mut Plan, &mut Report);
    let changes: [Change; 7] = [
        // Same length, restored time.
        |_, path, _, _| {
            let time = fs::metadata(path).and_then(|m| m.modified());
            fs::write(path, "SYNTHETIC DATA ONLY").unwrap_or_else(|e| panic!("{e}"));
            fs::File::options()
                .write(true)
                .open(path)
                .and_then(|f| f.set_modified(time?))
                .unwrap_or_else(|e| panic!("{e}"));
        },
        |_, path, _, _| fs::remove_file(path).unwrap_or_else(|e| panic!("{e}")),
        // Same content, another file.
        |dir, path, _, _| {
            fs::rename(path, dir.0.join("moved")).unwrap_or_else(|e| panic!("{e}"));
            fs::write(path, TEXT).unwrap_or_else(|e| panic!("{e}"));
        },
        |_, _, p, _| p.max_read_bytes += 1,
        |_, _, _, r| r.scan_id = "another-scan".into(),
        |_, _, _, r| r.scope.exclusions = r.scope.roots.clone(),
        // A changed explanation, even with a hash that matches it.
        |_, _, p, _| {
            p.consequences = vec!["harmless".into()];
            p.approval_hash = approval_hash(p).unwrap_or_default();
        },
    ];
    for (i, change) in changes.into_iter().enumerate() {
        let (dir, trash) = (Temp::new(), Temp::new());
        let (mut report, path) = junk(&dir);
        let mut p = made(&report, "J-000001", &options(&path));
        change(&dir, &path, &mut p, &mut report);
        let backend = fake(&trash);
        assert!(run(&backend, &p, &report).is_err(), "change {i}");
        assert_eq!(backend.calls.get(), 0, "change {i}");
    }
}

#[test]
fn nothing_is_dispatched_without_a_journal_or_after_a_late_change() {
    let (dir, trash) = (Temp::new(), Temp::new());
    let (report, path) = junk(&dir);
    let p = made(&report, "J-000001", &options(&path));
    let hash = p.approval_hash.as_str();
    let backend = fake(&trash);
    let full = || Err(std::io::Error::other("disk full").into());
    let refused = execute(&backend, &Cancel::new(), &p, &report, hash, &mut |_| full());
    assert!(matches!(refused, Err(Refusal::Storage(_))));

    // Cancelled or changed while the journal was being written.
    let cancel = Cancel::new();
    let out = execute(&backend, &cancel, &p, &report, hash, &mut |_| {
        cancel.cancel();
        Ok(())
    });
    assert!(out.is_ok_and(|o| o.status == "NOT_DISPATCHED" && o.files_trashed == 0));
    let out = execute(&backend, &Cancel::new(), &p, &report, hash, &mut |_| {
        fs::write(&path, "longer synthetic data").unwrap_or_else(|e| panic!("{e}"));
        Ok(())
    });
    assert!(out.is_ok_and(|o| o.status == "NOT_DISPATCHED" && !o.finished.is_zero()));
    assert_eq!(backend.calls.get(), 0);
}

#[test]
fn an_unclear_native_result_is_unknown() {
    let (dir, trash) = (Temp::new(), Temp::new());
    let (report, path) = junk(&dir);
    let p = made(&report, "J-000001", &options(&path));
    let failing = Fake {
        error: Some("native timeout"),
        ..fake(&trash)
    };
    let lying = Fake {
        lie: true,
        ..fake(&trash)
    };
    for backend in [&failing, &lying] {
        let out = run(backend, &p, &report).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((out.status.as_str(), out.files_trashed), ("UNKNOWN", 0));
        assert_eq!(backend.calls.get(), 1);
        assert!(Path::new(&path).exists());
    }

    // The original is gone, but something else is at the reported place.
    struct Wrong(Fake);
    impl Backend for Wrong {
        fn available(&self) -> Result<(), Refusal> {
            Ok(())
        }
        fn processes(&self, _: &dyn Fn() -> bool) -> Result<String, String> {
            Err("not used".into())
        }
        fn trash(&self, target: &Fingerprint) -> Result<String, String> {
            let dest = self.0.trash(target)?;
            fs::rename(&dest, format!("{dest}-real")).map_err(|e| e.to_string())?;
            fs::write(&dest, "someone else's").map_err(|e| e.to_string())?;
            Ok(dest)
        }
    }
    let hash = &p.approval_hash;
    let wrong = Wrong(fake(&trash));
    let out = execute(&wrong, &Cancel::new(), &p, &report, hash, &mut |_| Ok(()));
    assert!(out.is_ok_and(|o| o.status == "UNKNOWN" && o.files_trashed == 0));
}

#[test]
fn a_lost_or_changed_copy_stops_a_duplicate() {
    let changes: [fn(&str); 2] = [
        |keep| fs::remove_file(keep).unwrap_or_else(|e| panic!("{e}")),
        |keep| fs::write(keep, "SYNTHETIC DATA ONLY").unwrap_or_else(|e| panic!("{e}")),
    ];
    for (i, change) in changes.into_iter().enumerate() {
        for late in [false, true] {
            let (dir, trash) = (Temp::new(), Temp::new());
            let a = dir.file("a.tmp", TEXT);
            let b = dir.file("b.tmp", TEXT);
            let old = SystemTime::now() - Duration::from_secs(3600);
            fs::File::options()
                .write(true)
                .open(&b)
                .and_then(|f| f.set_modified(old))
                .unwrap_or_else(|e| panic!("{e}"));
            let (scope, files) = scanned(&dir);
            let digest = fingerprint(&Cancel::new(), &a, &dir.path(), false, 1000)
                .unwrap_or_else(|e| panic!("{e}"))
                .sha256;
            let finding = Finding {
                id: "D-000001".into(),
                duplicate: Some(Duplicate {
                    match_type: "EXACT_CONTENT".into(),
                    hash_algorithm: "SHA-256".into(),
                    digest,
                    members: files.into(),
                    ..Duplicate::default()
                }),
                ..Finding::default()
            };
            let r = report(scope, finding);
            let o = Options {
                retain: b.clone(),
                ..options(&a)
            };
            let p = made(&r, "D-000001", &o);
            let backend = fake(&trash);
            if !late {
                change(&b);
            }
            let out = execute(
                &backend,
                &Cancel::new(),
                &p,
                &r,
                &p.approval_hash,
                &mut |_| {
                    if late {
                        change(&b);
                    }
                    Ok(())
                },
            );
            let stopped = match &out {
                Ok(o) => late && o.status == "NOT_DISPATCHED",
                Err(_) => !late,
            };
            assert!(stopped, "change {i} late {late}: {out:?}");
            assert_eq!(backend.calls.get(), 0);
            assert!(Path::new(&a).exists());
        }
    }
}

#[test]
fn running_apps_are_found_by_bundle_name() {
    let app = "/Applications/Synthetic App.app";
    let found = |list| running(list, app);
    assert_eq!(
        found("/sbin/launchd\n/Applications/Synthetic App.app/Contents/MacOS/x\n"),
        Some(true)
    );
    assert_eq!(
        found("/private/var/folders/q/AppTranslocation/1/d/synthetic app.app/Contents/MacOS/x"),
        Some(true)
    );
    assert_eq!(
        found("/sbin/launchd\n/Applications/Other Synthetic App.app2/x\n"),
        Some(false)
    );
    assert_eq!(found(" \n"), None, "an empty list says nothing");
    for odd in ["Café", "a\tb", "a\u{7f}"] {
        assert_eq!(
            running("/sbin/launchd", &format!("/Applications/{odd}.app")),
            None
        );
    }
}

/// A saved scan and plan, ready to apply.
struct Ready {
    dir: Temp,
    _sessions: Temp,
    trash: Temp,
    store: SessionStore,
    report: Report,
    plan: Plan,
}

impl Ready {
    fn new() -> Self {
        let (dir, sessions, trash) = (Temp::new(), Temp::new(), Temp::new());
        let (report, path) = junk(&dir);
        let store = SessionStore::new(&sessions.0);
        store.save(&report).unwrap_or_else(|e| panic!("{e}"));
        let plan = made(&report, "J-000001", &options(&path));
        store
            .save_plan(&plan.id, &plan)
            .unwrap_or_else(|e| panic!("{e}"));
        Self {
            dir,
            _sessions: sessions,
            trash,
            store,
            report,
            plan,
        }
    }

    fn apply(&self, backend: &dyn Backend, approval: &str) -> Result<Applied, Refusal> {
        let env = &self.report.environment;
        apply_with(
            backend,
            &self.store,
            env,
            &self.plan.id,
            approval,
            &Cancel::new(),
        )
    }
}

#[test]
fn apply_journals_once_and_replays_the_result() {
    let ready = Ready::new();
    let (store, plan) = (&ready.store, &ready.plan);
    let backend = fake(&ready.trash);
    assert!(matches!(
        ready.apply(&backend, ""),
        Err(Refusal::Invalid(_))
    ));
    assert!(matches!(
        ready.apply(&backend, "wrong"),
        Err(Refusal::Invalid(_))
    ));
    let remote = Environment {
        remote: true,
        ..ready.report.environment.clone()
    };
    let hash = plan.approval_hash.as_str();
    let cancel = Cancel::new();
    assert!(apply_with(&backend, store, &remote, &plan.id, hash, &cancel).is_err());
    assert!(apply_with(&backend, store, &remote, "plan-none", hash, &cancel).is_err());
    assert!(
        super::status(store, &plan.id).is_err(),
        "nothing journaled yet"
    );
    let held = store.lock_actions();
    assert!(matches!(
        ready.apply(&backend, hash),
        Err(Refusal::Storage(_))
    ));
    drop(held);
    let held = store.lock_scan(&plan.scan_id);
    assert!(matches!(
        ready.apply(&backend, hash),
        Err(Refusal::Storage(_))
    ));
    drop(held);
    assert_eq!(backend.calls.get(), 0);

    let first = ready
        .apply(&backend, hash)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        (first.replayed, first.outcome.status.as_str()),
        (false, "COMPLETED")
    );
    assert_eq!(super::status(store, &plan.id), Ok(first.outcome.clone()));
    // Put it back: a replay must not move it again.
    fs::rename(&backend.dest, &plan.target.path).unwrap_or_else(|e| panic!("{e}"));
    let again = ready
        .apply(&backend, hash)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!((again.replayed, &again.outcome), (true, &first.outcome));
    assert_eq!(backend.calls.get(), 1);
    assert!(Path::new(&plan.target.path).exists());
    // Both locks are free again.
    assert!(store.lock_actions().is_ok() && store.lock_scan(&plan.scan_id).is_ok());
}

#[test]
fn interrupted_unknown_and_closed_sessions_are_not_retried() {
    // Interrupted between the marker and the first journal entry.
    let ready = Ready::new();
    let hash = ready.plan.approval_hash.as_str();
    let backend = fake(&ready.trash);
    ready
        .store
        .claim_action(&ready.plan.id, hash)
        .unwrap_or_else(|e| panic!("{e}"));
    let refused = ready.apply(&backend, hash);
    assert!(matches!(refused, Err(Refusal::Storage(e)) if e.contains("already attempted")));

    // An unclear result stays recorded.
    let ready = Ready::new();
    let hash = ready.plan.approval_hash.as_str();
    let failing = Fake {
        error: Some("native timeout"),
        ..fake(&ready.trash)
    };
    for replayed in [false, true] {
        let applied = ready
            .apply(&failing, hash)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            (applied.replayed, applied.outcome.status.as_str()),
            (replayed, "UNKNOWN")
        );
    }
    assert_eq!(failing.calls.get(), 1);

    // A journal entry of another plan is not trusted.
    let ready = Ready::new();
    let hash = ready.plan.approval_hash.as_str();
    let other = ActionOutcome {
        plan_id: ready.plan.id.clone(),
        approval_hash: "0".repeat(64),
        status: "COMPLETED".into(),
        ..ActionOutcome::default()
    };
    ready
        .store
        .save_outcome(&ready.plan.id, &other)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        ready.apply(&backend, hash),
        Err(Refusal::Storage(_))
    ));

    let ready = Ready::new();
    let hash = ready.plan.approval_hash.as_str();
    ready
        .store
        .cancel(&ready.plan.scan_id)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        ready.apply(&backend, hash),
        Err(Refusal::Invalid(_))
    ));
    assert_eq!(backend.calls.get(), 0);
    assert!(ready.dir.0.join("old ; harmless.tmp").exists());
}

/// Never a correct approval here: once `apply` is open, this must still not reach
/// the real Trash.
#[test]
fn the_public_entry_point_refuses_a_wrong_approval() {
    let ready = Ready::new();
    let (env, wrong) = (&ready.report.environment, "0".repeat(64));
    assert!(super::apply(&ready.store, env, &ready.plan.id, &wrong, &Cancel::new()).is_err());
    assert!(super::status(&ready.store, &ready.plan.id).is_err());
    assert!(Path::new(&ready.plan.target.path).exists());
}

/// A duplicate group of `paths`, as a scan of `dir` records it.
fn group(dir: &Temp, paths: &[&str]) -> Report {
    let (scope, files) = scanned(dir);
    let members: Vec<File> = files
        .into_iter()
        .filter(|f| paths.contains(&f.path.as_str()))
        .collect();
    assert_eq!(members.len(), paths.len());
    let digest = fingerprint(&Cancel::new(), paths[0], &dir.path(), false, 1000)
        .unwrap_or_else(|e| panic!("{e}"))
        .sha256;
    let finding = Finding {
        id: "D-000001".into(),
        duplicate: Some(Duplicate {
            match_type: "EXACT_CONTENT".into(),
            hash_algorithm: "SHA-256".into(),
            digest,
            members: members.into(),
            ..Duplicate::default()
        }),
        ..Finding::default()
    };
    report(scope, finding)
}

#[test]
fn policy_covers_the_target_and_the_copy_that_stays() {
    for folder in [".Trash", ".Trashes/501", ".Trash-1000/files", "uploads"] {
        let dir = Temp::new();
        let plain = dir.file("a.tmp", TEXT);
        let other = dir.file(&format!("{folder}/b.tmp"), TEXT);
        for part in Path::new(folder)
            .ancestors()
            .filter(|p| *p != Path::new(""))
        {
            chmod(&dir.0.join(part), 0o700);
        }
        let r = group(&dir, &[&plain, &other]);
        for (target, keep) in [(&plain, &other), (&other, &plain)] {
            let o = Options {
                retain: keep.clone(),
                ..options(target)
            };
            let refused = plan(&r, "D-000001", &o).expect_err(folder);
            assert!(
                refused.contains("Trash folder") || refused.contains("upload"),
                "{refused}"
            );
        }
    }
}

#[test]
fn duplicate_evidence_must_match_the_scan() {
    let dir = Temp::new();
    let (a, b) = (dir.file("a.tmp", TEXT), dir.file("b.tmp", TEXT));
    let good = group(&dir, &[&a, &b]);
    let o = Options {
        retain: b,
        ..options(&a)
    };
    assert!(plan(&good, "D-000001", &o).is_ok());
    let changes: [fn(&mut Duplicate); 5] = [
        |d| d.digest = "0".repeat(64),
        |d| d.match_type = "SAME_SIZE".into(),
        |d| d.members[0].identity = "1:1".into(),
        |d| d.members[1].identity = "1:1".into(),
        |d| d.members[1].size += 1,
    ];
    for (i, change) in changes.into_iter().enumerate() {
        let mut r = good.clone();
        if let Some(d) = r.results[0].findings[0].duplicate.as_mut() {
            change(d);
        }
        assert!(plan(&r, "D-000001", &o).is_err(), "change {i}");
    }
}

#[test]
fn a_junk_plan_mentions_a_duplicate_group() {
    let dir = Temp::new();
    let (mut r, path) = junk(&dir);
    let copy = dir.file("copy.tmp", TEXT);
    let plain = made(&r, "J-000001", &options(&path)).consequences.len();
    let duplicates = group(&dir, &[&path, &copy]);
    r.results.push(duplicates.results[0].clone());
    let noted = made(&r, "J-000001", &options(&path)).consequences;
    assert_eq!(noted.len(), plain + 1);
    assert!(noted.iter().any(|c| c.contains("duplicate group")));
}

#[test]
fn the_last_look_sees_a_replaced_or_edited_file() {
    let dir = Temp::new();
    let path = dir.file("a.tmp", TEXT);
    let set_time = |time: SystemTime| {
        fs::File::options()
            .write(true)
            .open(&path)
            .and_then(|f| f.set_modified(time))
            .unwrap_or_else(|e| panic!("{e}"));
    };
    let time = SystemTime::now() - Duration::from_secs(3600);
    set_time(time);
    let seen = fingerprint(&Cancel::new(), &path, &dir.path(), false, 1000)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(untouched(&seen));
    // Only the time.
    set_time(time + Duration::from_secs(1));
    assert!(!untouched(&seen));
    // Only the size.
    fs::write(&path, "longer synthetic data").unwrap_or_else(|e| panic!("{e}"));
    set_time(time);
    assert!(!untouched(&seen));
    // Only the identity.
    fs::rename(&path, dir.0.join("moved")).unwrap_or_else(|e| panic!("{e}"));
    fs::write(&path, TEXT).unwrap_or_else(|e| panic!("{e}"));
    set_time(time);
    assert!(!untouched(&seen));
}

#[test]
fn a_plan_that_expires_while_it_is_journaled_is_not_dispatched() {
    let (dir, trash) = (Temp::new(), Temp::new());
    let (mut report, path) = junk(&dir);
    report.timestamp = Timestamp::from_system_time(SystemTime::now() - Duration::from_secs(3600));
    let left = Duration::from_secs(3);
    let created = SystemTime::now() - Duration::from_secs(15 * 60) + left;
    let p = build(
        &Cancel::new(),
        &report,
        "J-000001",
        &options(&path),
        created,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let backend = fake(&trash);
    let hash = &p.approval_hash;
    let out = execute(&backend, &Cancel::new(), &p, &report, hash, &mut |_| {
        std::thread::sleep(left);
        Ok(())
    });
    assert!(out.is_ok_and(|o| o.status == "NOT_DISPATCHED" && o.message.contains("expired")));
    assert_eq!(backend.calls.get(), 0);
}

/// Runs a closure in place of the native move.
struct During<'a>(&'a Fake, &'a dyn Fn());

impl Backend for During<'_> {
    fn available(&self) -> Result<(), Refusal> {
        Ok(())
    }
    fn processes(&self, _: &dyn Fn() -> bool) -> Result<String, String> {
        Err("not used".into())
    }
    fn trash(&self, target: &Fingerprint) -> Result<String, String> {
        (self.1)();
        self.0.trash(target)
    }
}

#[test]
fn both_locks_and_the_journal_are_in_place_during_the_move() {
    let ready = Ready::new();
    let (store, plan) = (&ready.store, &ready.plan);
    let backend = fake(&ready.trash);
    let checked = Cell::new(false);
    let during = || {
        assert!(matches!(store.lock_actions(), Err(SessionError::Busy(_))));
        assert!(matches!(
            store.cancel(&plan.scan_id),
            Err(SessionError::Busy(_))
        ));
        assert!(matches!(
            store.claim_action(&plan.id, "x"),
            Err(SessionError::AlreadyAttempted)
        ));
        assert!(super::status(store, &plan.id).is_ok_and(|o| o.status == "STARTED"));
        checked.set(true);
    };
    let applied = ready.apply(&During(&backend, &during), &plan.approval_hash);
    assert!(applied.is_ok_and(|a| a.outcome.status == "COMPLETED") && checked.get());
}

#[test]
fn a_journal_that_cannot_be_written_or_read_is_reported() {
    // The final write fails: the error names both places and nothing is retried.
    let ready = Ready::new();
    let (sessions, plan) = (&ready._sessions.0, &ready.plan);
    let backend = fake(&ready.trash);
    let during = || chmod(sessions, 0o500);
    let result = ready.apply(&During(&backend, &during), &plan.approval_hash);
    chmod(sessions, 0o700);
    let Err(Refusal::Storage(why)) = result else {
        panic!("{result:?}");
    };
    assert!(
        why.contains(&backend.dest) && why.contains(&plan.target.path),
        "{why}"
    );
    assert!(super::status(&ready.store, &plan.id).is_ok_and(|o| o.status == "STARTED"));
    // The folder was read-only, so the locks stayed too.
    for lock in ["action-execution".to_owned(), plan.scan_id.clone()] {
        fs::remove_file(sessions.join(format!(".lock-{lock}"))).unwrap_or_else(|e| panic!("{e}"));
    }
    let again = ready.apply(&backend, &plan.approval_hash);
    assert!(again.is_ok_and(|a| a.replayed && a.outcome.status == "STARTED"));
    assert_eq!(backend.calls.get(), 1);

    // An unreadable journal is not "no journal".
    let ready = Ready::new();
    let backend = fake(&ready.trash);
    let journal = ready
        ._sessions
        .0
        .join(format!("{}.outcome.json", ready.plan.id));
    fs::write(&journal, "{").unwrap_or_else(|e| panic!("{e}"));
    chmod(&journal, 0o600);
    let result = ready.apply(&backend, &ready.plan.approval_hash);
    assert!(matches!(result, Err(Refusal::Storage(_))));
    assert_eq!(backend.calls.get(), 0);
}

/// Reports a destination that cannot be checked.
#[test]
fn an_unconfirmed_trash_location_is_unknown() {
    let (dir, trash) = (Temp::new(), Temp::new());
    let real = trash.0.join("real");
    fs::create_dir(&real).unwrap_or_else(|e| panic!("{e}"));
    symlink(&real, trash.0.join("link")).unwrap_or_else(|e| panic!("{e}"));
    let (report, path) = junk(&dir);
    let p = made(&report, "J-000001", &options(&path));
    let backend = Fake {
        dest: trash.0.join("link/a.tmp").to_string_lossy().into_owned(),
        ..Fake::default()
    };
    let out = run(&backend, &p, &report).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!((out.status.as_str(), out.files_trashed), ("UNKNOWN", 0));
}

/// macOS can refuse to let a program read the Trash after a successful move.
#[test]
fn a_trash_that_may_not_be_read_is_said_so() {
    let (dir, trash) = (Temp::new(), Temp::new());
    let closed = trash.0.join("closed");
    fs::create_dir(&closed).unwrap_or_else(|e| panic!("{e}"));
    let (report, path) = junk(&dir);
    let p = made(&report, "J-000001", &options(&path));
    let backend = Fake {
        dest: closed.join("a.tmp").to_string_lossy().into_owned(),
        seal: true,
        ..Fake::default()
    };
    let out = run(&backend, &p, &report);
    chmod(&closed, 0o700);
    let out = out.unwrap_or_else(|e| panic!("{e}"));
    assert_eq!((out.status.as_str(), out.files_trashed), ("COMPLETED", 1));
    assert!(
        out.message.contains("could not be read back"),
        "{}",
        out.message
    );
}

/// The script up to the move: it must accept the planned item and nothing else.
#[cfg(target_os = "macos")]
#[test]
fn the_script_checks_identity_before_it_moves() {
    use super::native::TRASH_SCRIPT;
    let (checks, rest) = TRASH_SCRIPT
        .split_once(" set {succeeded")
        .unwrap_or_else(|| panic!("no move in the script"));
    assert!(!checks.contains("trashItem"), "this part is run below");
    // The move uses the checked reference, and its result is looked at.
    assert!(rest.contains("trashItemAtURL:referenceURL "));
    assert!(rest.contains("if not (succeeded as boolean) then error"));
    let script = format!("{checks} return \"checked\"\nend run");
    let check = |path: &str, identity: &str| {
        let limit = Duration::from_secs(30);
        ad_platform::run_for(
            "osascript",
            &["-e", &script, path, identity],
            limit,
            &|| false,
        )
        .is_ok_and(|out| out == b"checked\n")
    };
    let dir = Temp::new();
    let path = dir.file("synthetic é ' \" ; $(x).tmp", TEXT);
    let other = dir.file("other.tmp", TEXT);
    let id = |path: &str| {
        super::fingerprint::identity_at(Path::new(path)).unwrap_or_else(|e| panic!("{e}"))
    };
    assert!(check(&path, &id(&path)));
    assert!(!check(&path, &id(&other)));
    assert!(!check(&path, ""));
    let link = dir.0.join("link").to_string_lossy().into_owned();
    symlink(&path, &link).unwrap_or_else(|e| panic!("{e}"));
    assert!(!check(&link, &id(&path)), "a link is not its target");
    assert!(!check(&dir.0.join("missing").to_string_lossy(), &id(&path)));
}

/// The uninstall branch, with `HOME` pointing at a synthetic folder. `HOME` can
/// only be set for another process, so the test runs itself again.
#[cfg(target_os = "macos")]
#[test]
fn uninstall_needs_a_stopped_unchanged_bundle() {
    const INNER: &str = "AGENT_DOCTOR_TEST_SYNTHETIC_HOME";
    if std::env::var_os(INNER).is_none() {
        let home = Temp::new();
        let exe = std::env::current_exe().unwrap_or_else(|e| panic!("{e}"));
        let name = "tests::uninstall_needs_a_stopped_unchanged_bundle";
        let out = std::process::Command::new(exe)
            .args(["--exact", name, "--nocapture"])
            .env("HOME", &home.0)
            .env(INNER, "1")
            .output()
            .unwrap_or_else(|e| panic!("{e}"));
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && text.contains("1 passed"), "{text}");
        return;
    }
    let home = ad_platform::home().unwrap_or_default();
    assert!(home.starts_with(fs::canonicalize(std::env::temp_dir()).unwrap_or_default()));

    struct Apps<'a>(&'a Fake, Result<&'a str, &'a str>);
    impl Backend for Apps<'_> {
        fn available(&self) -> Result<(), Refusal> {
            Ok(())
        }
        fn processes(&self, _: &dyn Fn() -> bool) -> Result<String, String> {
            self.1.map(str::to_owned).map_err(str::to_owned)
        }
        fn trash(&self, target: &Fingerprint) -> Result<String, String> {
            self.0.trash(target)
        }
    }

    let apps = home.join("Applications");
    let app = apps.join("Synthetic.app");
    fs::create_dir_all(app.join("Contents")).unwrap_or_else(|e| panic!("{e}"));
    chmod(&apps, 0o700);
    fs::write(app.join("Contents/Info.plist"), "synthetic").unwrap_or_else(|e| panic!("{e}"));
    let path = app.to_string_lossy().into_owned();
    let seen = fingerprint(&Cancel::new(), &path, &apps.to_string_lossy(), true, 1000)
        .unwrap_or_else(|e| panic!("{e}"));
    let finding = Finding {
        id: "A-000001".into(),
        application: Some(ad_model::Application {
            location: Some(path.clone()),
            app_role: "MAIN".into(),
            system_app: Some(false),
            running: Some(false),
            bundle_modified_at: Some(seen.modified),
            ..ad_model::Application::default()
        }),
        ..Finding::default()
    };
    let r = report(Scope::default(), finding);
    let o = Options {
        action: "uninstall".into(),
        ..options(&path)
    };
    assert!(plan(&r, "A-000001", &o).is_err_and(|e| e.contains("--bundle-only")));
    let o = Options {
        bundle_only: true,
        ..o
    };
    let p = made(&r, "A-000001", &o);
    let trash = Temp::new();
    let backend = fake(&trash);
    let go = |list| {
        let hash = &p.approval_hash;
        execute(
            &Apps(&backend, list),
            &Cancel::new(),
            &p,
            &r,
            hash,
            &mut |_| Ok(()),
        )
    };
    let inside = format!("/sbin/launchd\n{path}/Contents/MacOS/Synthetic\n");
    for list in [Ok(inside.as_str()), Ok(""), Err("ps failed")] {
        assert!(matches!(go(list), Err(Refusal::Invalid(_))), "{list:?}");
    }
    // An added login item changes the bundle and is refused by policy.
    let added = app.join("Contents/Library/LoginItems");
    fs::create_dir_all(&added).unwrap_or_else(|e| panic!("{e}"));
    assert!(go(Ok("/sbin/launchd")).is_err());
    assert_eq!(backend.calls.get(), 0);
    fs::remove_dir_all(app.join("Contents/Library")).unwrap_or_else(|e| panic!("{e}"));

    let p = made(&r, "A-000001", &o);
    let hash = &p.approval_hash;
    let list = Apps(&backend, Ok("/sbin/launchd"));
    let out = execute(&list, &Cancel::new(), &p, &r, hash, &mut |_| Ok(()))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out.status, "COMPLETED", "{}", out.message);
    assert_eq!((out.files_trashed, out.app_bundles_trashed), (0, 1));
}

/// Moves two synthetic items to the real Trash and puts them back at once. Run
/// only on purpose:
/// `AGENT_DOCTOR_NATIVE_TRASH_TEST=1 cargo test -p ad-actions -- --ignored`
#[cfg(target_os = "macos")]
#[test]
#[ignore = "uses the real macOS Trash"]
fn native_trash_and_restore_synthetic() {
    use super::native::Native;

    if std::env::var("AGENT_DOCTOR_NATIVE_TRASH_TEST").as_deref() != Ok("1") {
        return;
    }
    for directory in [false, true] {
        let dir = Temp::new();
        let mut path = dir.file("agent-doctor-synthetic é ' ; test.tmp", TEXT);
        if directory {
            dir.file(
                "Agent Doctor Synthetic.app/Contents/Info.plist",
                "synthetic",
            );
            path = dir
                .0
                .join("Agent Doctor Synthetic.app")
                .to_string_lossy()
                .into_owned();
        }
        let target = fingerprint(&Cancel::new(), &path, &dir.path(), directory, 1000)
            .unwrap_or_else(|e| panic!("{e}"));
        // Another identity must be refused before anything moves.
        let other = Fingerprint {
            identity: format!("{}0", target.identity),
            ..target.clone()
        };
        assert!(Native.trash(&other).is_err());
        assert!(Path::new(&path).exists());

        let dest = Native.trash(&target).unwrap_or_else(|e| panic!("{e}"));
        let gone = !Path::new(&path).exists();
        let seen = super::fingerprint::identity_at(Path::new(&dest));
        // Restore exactly this item; never list or empty the Trash.
        fs::rename(&dest, &path).unwrap_or_else(|e| panic!("restore {dest:?} to {path:?}: {e}"));
        assert!(gone, "the original was still there");
        // What `execute` accepts as confirmed, or as a refused look.
        println!(
            "Trash read back: {:?}",
            seen.as_ref().map(|_| "identity").map_err(|e| e.kind())
        );
        match seen {
            Ok(id) => assert_eq!(id, target.identity),
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
        }
        let back = fingerprint(&Cancel::new(), &path, &dir.path(), directory, 1000);
        assert_eq!(back.map(|f| f.identity), Ok(target.identity));
    }
}
