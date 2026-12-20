//! Go's `applications_test.go` and `mac_evidence_test.go`, with synthetic
//! bundles and fake probes; no installed app or process is read.

use std::cell::RefCell;
use std::io;

use ad_model::{Application, Environment, FeatureResult, Timestamp};
use ad_scan::Cancel;

use super::{App, finding, finish, mac, packages};
use crate::test_dir::TempDir;

fn ts(text: &str) -> Timestamp {
    Timestamp::parse(text).unwrap_or_else(|e| panic!("{e}"))
}

fn denied() -> io::Error {
    io::Error::other("permission denied")
}

fn app_of(a: App, os: &str) -> (ad_model::Finding, Application) {
    let f = finding(a, os);
    let app = f.application.clone().unwrap_or_default();
    (f, app)
}

#[test]
fn package_inventory_does_not_claim_disuse() {
    let mut apps = packages::dpkg("tool:amd64\t2.3\tii \t12\nremoved\t1\trc \t4\ninvalid\n");
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].size, Some(12288));
    let (f, a) = app_of(apps.remove(0), "linux");
    assert_eq!((a.last_usage, a.running), (None, None));
    assert_eq!(f.recommendation, "INSPECT");
    assert!(a.usage_provenance.contains("UNKNOWN"));
    assert_eq!(a.size_status, "ESTIMATED");
    assert!(!a.uninstall_method.is_empty() && !a.dependency_notes.is_empty());
}

#[test]
fn package_parsers_keep_unknown_sizes_unknown() {
    let rpm = packages::rpm("bash\t5.2-1\t100\nodd\t1-1\t-5\nshort\t1\n");
    assert_eq!(rpm.len(), 2);
    assert_eq!((rpm[0].size, rpm[1].size), (Some(100), None));
    let huge = packages::dpkg(&format!("big\t1\tii \t{}\nnone\t1\tii \t\n", 1i64 << 50));
    assert_eq!((huge[0].size, huge[1].size), (None, None));
    let pacman = packages::pacman("linux 6.1\nbad line here\n");
    assert_eq!(pacman.len(), 1);
    let flatpak = packages::flatpak("org.example.App\t1.0\tsystem\nsolo\n");
    assert_eq!(flatpak.len(), 1);
    assert_eq!(flatpak[0].version, "1.0");
}

#[test]
fn unavailable_and_failed_linux_probes_are_not_a_clean_result() {
    let cancel = Cancel::new();
    let mut r = FeatureResult::default();
    let apps = packages::linux(&cancel, &mut r, &|_, _, _| Ok(Vec::new()), &|_| false);
    assert!(apps.is_empty());
    assert_eq!(
        (r.support.as_str(), r.coverage.status.as_str()),
        ("UNSUPPORTED", "UNSUPPORTED")
    );
    let mut r = FeatureResult::default();
    r.coverage.status = "PARTIAL".into();
    let apps = packages::linux(&cancel, &mut r, &|_, _, _| Err(denied()), &|name| {
        name == "dpkg-query"
    });
    assert!(apps.is_empty());
    assert_eq!(
        r.errors.as_slice(),
        ["dpkg-query metadata probe failed or exceeded its budget."]
    );
    assert_eq!(r.coverage.status, "PARTIAL");
}

#[test]
fn registry_metadata_never_asks_for_uninstall_commands() {
    let called = RefCell::new(0);
    let mut r = FeatureResult::default();
    let apps = packages::windows(&Cancel::new(), &mut r, &|_, name, args| {
        *called.borrow_mut() += 1;
        let script = args.join(" ");
        assert_eq!(name, "powershell");
        for banned in ["Win32_Product", "UninstallString", "Remove-"] {
            assert!(!script.contains(banned), "{banned}");
        }
        Ok(br#"[{"DisplayName":"App","DisplayVersion":"1","InstallLocation":"C:\\Apps\\App","EstimatedSize":4},{"DisplayName":null}]"#.to_vec())
    });
    assert_eq!((*called.borrow(), apps.len()), (1, 1));
    assert_eq!(apps[0].size, Some(4096));
    assert_eq!(apps[0].location, r"C:\Apps\App");

    let one = packages::registry(r#"{"DisplayName":"Only App","EstimatedSize":null}"#)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!((one.len(), one[0].size), (1, None));
    assert!(packages::registry("").is_err());
}

#[test]
fn system_apps_and_components_carry_review_warnings() {
    let system = App {
        name: "System App".into(),
        details: Application {
            system_app: Some(true),
            ..Application::default()
        },
        ..App::default()
    };
    let (f, _) = app_of(system, "darwin");
    assert_eq!(
        (f.risk.as_str(), f.recommendation.as_str()),
        ("PROTECTED", "DO_NOT_TOUCH")
    );
    for (name, want) in [
        ("Product Uninstaller", "UNINSTALLER"),
        ("Product Helper", "HELPER"),
        ("McAfeeSystemExtensions", "HELPER"),
        ("Example", "MAIN"),
    ] {
        assert_eq!(mac::role_hint(name), want, "{name}");
    }
    let mut apps: Vec<App> = (0..30)
        .map(|_| App {
            name: "Tool".into(),
            details: Application {
                bundle_id: Some("com.example.tool".into()),
                ..Application::default()
            },
            ..App::default()
        })
        .collect();
    mac::attach_related_hints(&mut apps);
    assert_eq!(apps[0].details.related_apps.len(), 20);
    assert!(apps[0].details.related_apps[0].contains("dependency not proven"));
}

#[test]
fn findings_are_sorted_numbered_and_capped() {
    let app = |name: &str, source| App {
        name: name.into(),
        source,
        ..App::default()
    };
    let env = Environment {
        os: "linux".into(),
        limitations: vec!["Container namespace only".to_owned()].into(),
        ..Environment::default()
    };
    let r = finish(
        &Cancel::new(),
        &env,
        FeatureResult::default(),
        vec![app("b", "rpm"), app("z", "dpkg"), app("a", "rpm")],
    );
    let got: Vec<(&str, &str)> = r
        .findings
        .iter()
        .map(|f| (f.id.as_str(), f.title.as_str()))
        .collect();
    assert_eq!(
        got,
        [("A-000001", "z"), ("A-000002", "a"), ("A-000003", "b")]
    );
    assert_eq!(
        r.warnings.last().map(String::as_str),
        Some("Container namespace only")
    );

    let many = vec![app("x", "rpm"); super::MAX_APPS + 3];
    let cancel = Cancel::new();
    cancel.cancel();
    let r = finish(&cancel, &env, FeatureResult::default(), many);
    assert_eq!((r.findings.len(), r.coverage.skipped), (super::MAX_APPS, 3));
    assert_eq!(r.coverage.status, "CANCELLED");
}

#[test]
fn running_needs_a_path_inside_the_bundle() {
    let mut a = App {
        location: "/Applications/Example.app".into(),
        ..App::default()
    };
    let sibling = ["/Applications/Example.app.other/Contents/MacOS/tool".to_owned()];
    mac::apply_running(&mut a, Some(&sibling));
    assert_eq!(a.details.running, Some(false));
    let child = ["/Applications/Example.app/Contents/MacOS/tool".to_owned()];
    mac::apply_running(&mut a, Some(&child));
    assert_eq!(a.details.running, Some(true));
    mac::apply_running(&mut a, None);
    assert_eq!(a.details.running, None);
}

#[test]
fn unknown_or_future_spotlight_dates_do_not_mean_unused() {
    let now = ts("2026-10-29T00:00:00Z");
    for output in [
        Some("kMDItemLastUsedDate = (null)"),
        Some("kMDItemLastUsedDate = 2099-01-01 00:00:00 +0000"),
        Some("kMDItemLastUsedDate = yesterday"),
        Some("kMDItemLastUsedDate = 2026-10-20 10:30:00 +00:0"),
        None,
    ] {
        let mut a = App {
            details: Application {
                last_usage: Some(ts("2026-10-28T23:00:00Z")),
                ..Application::default()
            },
            ..App::default()
        };
        mac::apply_spotlight(&mut a, output, &now);
        assert_eq!(a.details.last_usage, None, "{output:?}");
        assert_eq!(a.details.usage_status, "UNKNOWN");
        assert!(!a.details.usage_reason.is_empty());
    }
    let mut a = App::default();
    mac::apply_spotlight(
        &mut a,
        Some(
            "kMDItemVersion = \"9.0 \\\"beta\\\"\"\nkMDItemCFBundleIdentifier = \"org.example.tool\"\nkMDItemLastUsedDate = 2026-10-20 17:30:00 +0700",
        ),
        &now,
    );
    assert_eq!(a.version, "9.0 \"beta\"");
    assert_eq!(a.details.bundle_id.as_deref(), Some("org.example.tool"));
    assert_eq!(a.details.last_usage, Some(ts("2026-10-20T17:30:00+07:00")));
}

const PLIST: &str = "<plist><dict><key>CFBundleDisplayName</key><string>Example App</string><key>CFBundleIdentifier</key><string>com.example.primary</string><key>CFBundleShortVersionString</key><string>1.2.3</string></dict></plist>";

#[test]
fn bundle_evidence_uses_only_the_given_folder_and_probes() {
    let dir = TempDir::new("bundle");
    dir.file("Example App.app/Contents/Info.plist", PLIST);
    dir.file(
        "Example App.app/Contents/Resources/data.bin",
        "synthetic bytes",
    );
    dir.file("Not an app/file", "x");
    dir.file("plain.app", "a file, not a bundle");
    let location = dir.0.join("Example App.app").to_string_lossy().into_owned();
    let calls = RefCell::new(Vec::new());
    let run = |_: &Cancel, name: &str, args: &[&str]| {
        calls.borrow_mut().push(name.to_owned());
        if name == "ps" {
            assert_eq!(args, ["-axo", "comm="]);
            return Ok(format!("{location}/Contents/MacOS/example\n").into_bytes());
        }
        assert_eq!(name, "mdls");
        assert_eq!(args[args.len() - 2..], ["--", location.as_str()]);
        Ok(
            b"kMDItemLastUsedDate = 2026-10-20 10:30:00 +0000\nkMDItemVersion = \"1.2.3\"\n"
                .to_vec(),
        )
    };
    let mut r = FeatureResult::default();
    let roots = [dir.0.clone(), dir.0.join("missing")];
    let now = ts("2026-10-29T08:00:00Z");
    let mut apps = mac::apps_from_roots(&Cancel::new(), &mut r, &roots, &run, &now);
    assert_eq!((apps.len(), calls.borrow().len()), (1, 2));
    assert_eq!(r.coverage.inaccessible, 0);
    let (f, a) = app_of(apps.remove(0), "darwin");
    if cfg!(unix) {
        let want = i64::try_from(PLIST.len() + "synthetic bytes".len()).unwrap_or_default();
        assert_eq!(a.install_size_bytes, Some(want));
        assert_eq!(a.size_status, "COMPLETED");
        assert_eq!(a.running, Some(true));
    } else {
        assert_eq!(a.install_size_bytes, None);
        assert_eq!(a.size_status, "UNKNOWN");
    }
    assert_eq!(a.last_usage, Some(ts("2026-10-20T10:30:00Z")));
    assert_eq!(a.usage_status, "AVAILABLE");
    assert!(a.usage_provenance.contains("LaunchServices"));
    assert_eq!(a.bundle_id.as_deref(), Some("com.example.primary"));
    assert_eq!((a.system_app, a.app_role.as_str()), (Some(false), "MAIN"));
    assert_eq!(a.version.as_deref(), Some("1.2.3"));
    assert_eq!((a.installed_at, a.updated_at), (None, None));
    assert!(a.bundle_modified_at.is_some());
    assert_eq!(f.recommendation, "INSPECT");
    assert!(!f.why_flagged.contains("is unused"));
}

#[cfg(unix)]
fn open(path: &std::path::Path) -> cap_std::fs::Dir {
    cap_std::fs::Dir::open_ambient_dir(path, cap_std::ambient_authority())
        .unwrap_or_else(|e| panic!("{e}"))
}

#[cfg(unix)]
#[test]
fn footprint_excludes_symlinks_and_counts_hardlinks_once() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = TempDir::new("footprint");
    let outside = TempDir::new("outside");
    let one = dir.file("one", "12345");
    outside.file("secret", "long external data must not be counted");
    let must = |r: io::Result<()>| r.unwrap_or_else(|e| panic!("{e}"));
    must(std::fs::hard_link(&one, dir.0.join("hardlink")));
    must(symlink(&outside.0, dir.0.join("escape")));
    must(symlink(&dir.0, dir.0.join("cycle")));
    // Unreadable content still has a size: files are never opened.
    must(std::fs::set_permissions(
        &one,
        std::fs::Permissions::from_mode(0o000),
    ));
    let size = mac::measure(&Cancel::new(), &open(&dir.0), &mut 100);
    assert_eq!(
        (size.status, size.bytes, size.symlinks),
        ("COMPLETED", 5, 2)
    );
    assert!(size.limitations.join(" ").contains("symlink"));
}

#[cfg(unix)]
#[test]
fn footprint_budget_and_cancellation_are_explicit() {
    let dir = TempDir::new("budget");
    dir.file("a", "123");
    dir.file("b", "4567");
    let root = open(&dir.0);
    let mut budget = 1;
    let partial = mac::measure(&Cancel::new(), &root, &mut budget);
    assert_eq!((partial.status, partial.entries, budget), ("PARTIAL", 1, 0));
    assert!(partial.bytes <= 4);
    let unknown = mac::measure(&Cancel::new(), &root, &mut budget);
    assert_eq!((unknown.status, unknown.entries), ("UNKNOWN", 0));
    let cancel = Cancel::new();
    cancel.cancel();
    let stopped = mac::measure(&cancel, &root, &mut 100);
    assert_eq!((stopped.status, stopped.entries), ("UNKNOWN", 0));
    assert!(stopped.limitations.join(" ").contains("cancellation"));
}

#[cfg(unix)]
#[test]
fn a_replaced_bundle_discards_stale_evidence() {
    let dir = TempDir::new("replaced");
    dir.file("Changed.app/Contents/Info.plist", "<plist><dict/></plist>");
    let location = dir.0.join("Changed.app");
    let run = |_: &Cancel, name: &str, _: &[&str]| {
        if name == "ps" {
            return Ok(Vec::new());
        }
        std::fs::rename(&location, dir.0.join("Changed.app.old"))?;
        dir.file("Changed.app/Contents/replacement", "other data");
        Ok(b"kMDItemLastUsedDate = 2026-10-01 00:00:00 +0000".to_vec())
    };
    let mut r = FeatureResult::default();
    let apps = mac::apps_from_roots(
        &Cancel::new(),
        &mut r,
        std::slice::from_ref(&dir.0),
        &run,
        &ts("2026-10-29T00:00:00Z"),
    );
    assert_eq!(apps.len(), 1);
    let a = &apps[0];
    assert_eq!(a.size, None);
    assert_eq!((a.details.last_usage, a.details.running), (None, None));
    assert_eq!(a.details.size_status, "UNKNOWN");
}

#[cfg(unix)]
#[test]
fn a_linked_app_folder_is_reported_not_followed() {
    let dir = TempDir::new("linkedroot");
    dir.file("real/Inner.app/file", "x");
    let link = dir.0.join("link");
    std::os::unix::fs::symlink(dir.0.join("real"), &link).unwrap_or_else(|e| panic!("{e}"));
    let mut r = FeatureResult::default();
    let apps = mac::apps_from_roots(
        &Cancel::new(),
        &mut r,
        &[link],
        &|_, _, _| Err(denied()),
        &ts("2026-10-29T00:00:00Z"),
    );
    assert!(apps.is_empty());
    assert_eq!(r.coverage.inaccessible, 1);
    assert!(r.warnings[0].starts_with("App metadata directory inaccessible or linked: "));
}
