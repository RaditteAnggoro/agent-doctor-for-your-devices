//! Port of the plan tests in `internal/core/actions/actions_test.go`, on
//! synthetic files only. Nothing here reaches a Trash.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime};

use ad_model::{
    Duplicate, Environment, FeatureResult, File, Finding, Fingerprint, Junk, Plan, Report, Scope,
    Timestamp,
};
use ad_scan::Cancel;
use ad_session::SessionStore;

use super::fingerprint::fingerprint;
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
    assert!(super::apply_availability().is_err());
}
