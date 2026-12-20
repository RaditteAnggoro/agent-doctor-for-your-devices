//! Commands run in-process on synthetic temporary folders. `parity check`
//! compares the same commands with recorded output.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use ad_lang::Lang;
use ad_model::{Environment, Finding, Report};

use super::flags::Flags;
use super::{Io, VERSION, onboarding, run_cli};

/// A temporary folder without links in its path, removed afterwards.
struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir();
        let base = std::fs::canonicalize(&base).unwrap_or(base);
        // Windows answers `\\?\C:\…`, which the scope rules refuse, as Go does.
        let base = base.to_string_lossy();
        let dir = PathBuf::from(base.strip_prefix(r"\\?\").unwrap_or(&base)).join(format!(
            "agent-doctor-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        Self(dir)
    }

    fn file(&self, name: &str, body: &str) {
        std::fs::write(self.0.join(name), body).unwrap_or_else(|e| panic!("{e}"));
    }

    fn at(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }

    fn path(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_on(terminal: bool, input: &str, args: &[&str]) -> (u8, String, String) {
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_cli(
        &args,
        &mut Io {
            input: &mut input.as_bytes(),
            out: &mut out,
            err: &mut err,
            terminal,
            lang: Lang::En,
            interrupt: ad_platform::Interrupt::default(),
        },
    );
    let text = |bytes| String::from_utf8(bytes).unwrap_or_else(|e| panic!("{e}"));
    (code, text(out), text(err))
}

fn run(input: &str, args: &[&str]) -> (u8, String, String) {
    run_on(false, input, args)
}

/// Two identical files, scanned and saved. Returns the folder, store and report.
fn stored() -> (Temp, Temp, Report) {
    let (dir, store) = (Temp::new(), Temp::new());
    dir.file("private-a.txt", "same");
    dir.file("private-b.txt", "same");
    let (code, out, err) = run(
        "",
        &[
            "scan",
            "--feature",
            "duplicates",
            "--scope",
            &dir.path(),
            "--store",
            "--data-dir",
            &store.at("sessions"),
            "--format",
            "json",
            "--confirm-environment",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let report = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}"));
    (dir, store, report)
}

#[test]
fn manual_review_lifecycle() {
    let (dir, store, report) = stored();
    let sessions = store.at("sessions");
    let id = "D-000001";
    assert_eq!(report.results[0].findings[0].id, id);
    let common = ["--scan", &report.scan_id, "--data-dir", &sessions];
    let with = |args: &[&str]| run("", &[args, &common].concat());
    for command in ["inspect", "explain", "reveal"] {
        let (code, out, err) = with(&[command, id]);
        assert_eq!(code, 0, "{command} {err}");
        assert!(!out.is_empty());
    }
    let secret = "secret private path";
    assert_eq!(
        with(&["review", id, "--decision", "keep", "--note", secret]).0,
        0
    );
    for format in ["json", "markdown", "csv"] {
        let target = store.at(&format!("report.{format}"));
        let export = [
            "export",
            "--format",
            format,
            "--feature",
            "duplicates",
            "--output",
            &target,
        ];
        assert_eq!(with(&export).0, 0, "{format}");
        let saved = std::fs::read(&target).unwrap_or_default();
        assert!(!saved.is_empty());
        let (code, _, err) = with(&export);
        assert_eq!(code, 1, "an export never overwrites");
        assert!(err.contains("openat report."), "{err}");
        assert_eq!(std::fs::read(&target).unwrap_or_default(), saved);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&target).map_or(0, |m| m.permissions().mode());
            assert_eq!(mode & 0o777, 0o600);
        }
    }
    let resume = [
        "session",
        "resume",
        &report.scan_id,
        "--data-dir",
        &sessions,
        "--format",
        "json",
        "--share-safe",
    ];
    let (code, out, _) = run("", &resume);
    let value: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
    assert_eq!(code, 0);
    assert!(value["report"].is_object() && value["review_state"].is_object());
    assert!(!out.contains(secret) && !out.contains("private-a") && !out.contains(&dir.path()));
    let (code, out, _) = run("", &["session", "list", "--data-dir", &sessions]);
    assert_eq!((code, out.trim()), (0, report.scan_id.as_str()));
}

#[test]
fn inspect_revalidates_and_reveal_never_executes() {
    let (dir, store, mut report) = stored();
    let sessions = store.at("sessions");
    let common = ["--scan", &report.scan_id, "--data-dir", &sessions];
    let inspect = || run("", &[&["inspect", "D-000001"], &common[..]].concat()).1;
    assert_eq!(inspect().matches("\"CURRENT\"").count(), 2);
    dir.file("private-a.txt", "longer than before");
    assert!(std::fs::remove_file(dir.0.join("private-b.txt")).is_ok());
    let seen = inspect();
    assert!(
        seen.contains("\"CHANGED\"") && seen.contains("\"MISSING\""),
        "{seen}"
    );
    let (code, out, err) = run("", &[&["reveal", "D-000001"], &common[..]].concat());
    assert_eq!((code, out.as_str()), (1, ""));
    assert!(err.contains("no current approved file location"));

    // Outside the roots, excluded, or without a recorded identity.
    let kept = dir.at("private-a.txt");
    report.scope.exclusions = vec![dir.at("excluded")].into();
    report.results[0].findings.push(Finding {
        id: "J-000001".into(),
        paths: vec![
            dir.at("excluded"),
            store.at("outside"),
            "relative".into(),
            kept,
        ]
        .into(),
        ..Finding::default()
    });
    let items = super::reviewer::inspect(&report, "J-000001").map(|i| i.items);
    let statuses: Vec<_> = items.unwrap_or_default().iter().map(|i| i.status).collect();
    assert_eq!(statuses, ["REJECTED", "REJECTED", "REJECTED", "UNVERIFIED"]);
}

/// A name made of shell text and a file that could run stay data: revealing one
/// names its folder. A newer time alone makes it stale.
#[test]
fn reveal_treats_a_script_as_data() {
    let dir = Temp::new();
    let name = "; rm -rf ~; =formula.command";
    for file in [name, "copy.command"] {
        dir.file(file, "#!/bin/sh\ntouch SHOULD_NEVER_BE_CREATED\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let run = std::fs::Permissions::from_mode(0o700);
            assert!(std::fs::set_permissions(dir.0.join(file), run).is_ok());
        }
    }
    let scan = [
        "scan",
        "--feature",
        "duplicates",
        "--scope",
        &dir.path(),
        "--format",
        "json",
        "--confirm-environment",
    ];
    let (code, out, err) = run("", &scan);
    assert_eq!(code, 0, "{err}");
    let report: Report = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}"));
    let folders = || super::reviewer::reveal(&report, "D-000001");
    assert_eq!(folders(), Ok(vec![dir.path()]));
    assert!(!dir.0.join("SHOULD_NEVER_BE_CREATED").exists());
    assert!(!std::path::Path::new("SHOULD_NEVER_BE_CREATED").exists());

    for file in [name, "copy.command"] {
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
        let changed = std::fs::File::options()
            .write(true)
            .open(dir.0.join(file))
            .and_then(|f| f.set_modified(later));
        assert!(changed.is_ok());
    }
    let items = super::reviewer::inspect(&report, "D-000001").map(|i| i.items);
    let statuses: Vec<_> = items.unwrap_or_default().iter().map(|i| i.status).collect();
    assert_eq!(statuses, ["CHANGED", "CHANGED"]);
    assert!(folders().is_err());
}

/// A full disk behind `>` is an error, never a report that looks complete.
#[test]
fn output_that_cannot_be_written_fails() {
    struct Full;
    impl std::io::Write for Full {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("disk full"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let dir = Temp::new();
    dir.file("a.tmp", "synthetic");
    for format in ["json", "markdown", "csv"] {
        let args = ["scan", "--feature", "junk", "--confirm-environment"];
        let root = dir.path();
        let args: Vec<String> = [&args[..], &["--scope", &root, "--format", format]]
            .concat()
            .iter()
            .map(|a| (*a).to_owned())
            .collect();
        let mut err = Vec::new();
        let code = run_cli(
            &args,
            &mut Io {
                input: &mut std::io::empty(),
                out: &mut Full,
                err: &mut err,
                terminal: false,
                lang: Lang::En,
                interrupt: ad_platform::Interrupt::default(),
            },
        );
        assert_ne!(code, 0, "{format}");
        assert!(
            String::from_utf8_lossy(&err).contains("disk full"),
            "{format}"
        );
    }
}

#[cfg(unix)]
#[test]
fn links_are_neither_inspected_nor_exported_through() {
    let (dir, store, mut report) = stored();
    store.file("x", "behind the link");
    let link = dir.0.join("link");
    assert!(std::os::unix::fs::symlink(&store.0, &link).is_ok());
    report.results[0].findings[0].paths = vec![dir.at("link"), dir.at("link/x")].into();
    let items = super::reviewer::inspect(&report, "D-000001").map(|i| i.items);
    assert!(
        items
            .unwrap_or_default()
            .iter()
            .all(|i| i.status == "REJECTED")
    );
    let error = super::write_new(&dir.at("link/report.md"), "x");
    assert!(error.is_err_and(|e| e.contains("link or irregular path rejected")));
    assert!(!store.0.join("report.md").exists());
}

#[test]
fn nothing_is_saved_without_store() {
    let (dir, store) = (Temp::new(), Temp::new());
    dir.file("a", "a");
    let sessions = store.at("not-created");
    let scan = [
        "scan",
        "--feature",
        "junk",
        "--scope",
        &dir.path(),
        "--data-dir",
        &sessions,
        "--confirm-environment",
    ];
    assert_eq!(run("", &scan).0, 0);
    assert!(!store.0.join("not-created").exists());
}

#[test]
fn actions_need_opt_in_and_apply_needs_a_saved_plan() {
    let store = Temp::new();
    let sessions = store.path();
    for command in ["plan", "apply"] {
        let (code, _, err) = run("", &[command, "--data-dir", &sessions]);
        assert_eq!(code, 64);
        assert!(err.contains("enable-actions"), "{err}");
    }
    let apply = ["apply", "--enable-actions", "--data-dir", &sessions];
    let (code, out, err) = run("", &apply);
    assert_eq!((code, out.as_str()), (64, ""));
    assert!(err.contains("exact --approve"), "{err}");
    let unknown = [&apply[..], &["--plan", "p", "--approve", "h"]].concat();
    let (code, out, _) = run("", &unknown);
    assert_eq!((code, out.as_str()), (1, ""));
    let status = ["action-status", "--plan", "p", "--data-dir", &sessions];
    assert_eq!(run("", &status).0, 1, "no journal");
    let (code, out, _) = run("", &["plan", "--enable-actions", "--data-dir", &sessions]);
    assert_eq!((code, out.as_str()), (64, ""));
    let (code, _, err) = run("", &["plan", "--enable-actions", "--share-safe"]);
    assert!(code == 64 && err.contains("private targets"));
}

/// Go's `TestNativeCLIActionJournalAndReplay`: scan, plan, apply, restore, replay.
/// Moves one synthetic file to the real Trash and puts it back. Run only on purpose:
/// `AGENT_DOCTOR_NATIVE_TRASH_TEST=1 cargo test -p ad-cli -- --ignored`
#[cfg(target_os = "macos")]
#[test]
#[ignore = "uses the real macOS Trash"]
fn native_apply_journals_and_replays() {
    use ad_model::{ActionOutcome, Plan};

    if std::env::var("AGENT_DOCTOR_NATIVE_TRASH_TEST").as_deref() != Ok("1") {
        return;
    }
    let (dir, store) = (Temp::new(), Temp::new());
    let (root, sessions) = (dir.path(), store.at("sessions"));
    let name = "agent-doctor-native-cli-synthetic.tmp";
    dir.file(name, "synthetic CLI Trash fixture");
    let path = dir.at(name);
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(60 * 86400);
    std::fs::File::options()
        .write(true)
        .open(&path)
        .and_then(|f| f.set_modified(old))
        .unwrap_or_else(|e| panic!("{e}"));

    let scan = [
        "scan",
        "--feature",
        "junk",
        "--scope",
        &root,
        "--store",
        "--data-dir",
        &sessions,
        "--format",
        "json",
        "--confirm-environment",
    ];
    let (code, out, err) = run("", &scan);
    assert_eq!(code, 0, "{err}");
    let report: Report = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}"));
    let plan = [
        "plan",
        "--enable-actions",
        "--scan",
        &report.scan_id,
        "--finding",
        "J-000001",
        "--action",
        "trash",
        "--target",
        &path,
        "--backup-reviewed",
        "--data-dir",
        &sessions,
        "--format",
        "json",
    ];
    let (code, out, err) = run("", &plan);
    assert_eq!(code, 0, "{err}");
    let plan: Plan = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}"));
    let apply = |hash: &str| {
        let id = plan.id.as_str();
        let args = ["apply", "--enable-actions", "--plan", id, "--approve", hash];
        run("", &[&args[..], &["--data-dir", &sessions]].concat())
    };

    let (code, out, _) = apply(&"0".repeat(64));
    assert_eq!((code, out.as_str()), (64, ""));
    assert!(std::path::Path::new(&path).exists());

    let (code, out, err) = apply(&plan.approval_hash);
    let done: ActionOutcome =
        serde_json::from_str(&out).unwrap_or_else(|e| panic!("{code} {e}: {out} {err}"));
    let gone = !std::path::Path::new(&path).exists();
    // Restore exactly this item before any other check; never list or empty the Trash.
    if gone {
        std::fs::rename(&done.trash_location, &path)
            .unwrap_or_else(|e| panic!("restore {:?} to {path:?}: {e}", done.trash_location));
    }
    assert!(gone && code == 0, "{code} {out} {err}");
    assert_eq!(
        (
            done.status.as_str(),
            done.files_trashed,
            done.permanent_deletions
        ),
        ("COMPLETED", 1, 0)
    );

    let (code, again, err) = apply(&plan.approval_hash);
    assert_eq!((code, &again), (0, &out));
    assert!(err.contains("no new native action"), "{err}");
    assert!(
        std::path::Path::new(&path).exists(),
        "replay moved it again"
    );
    let status = ["action-status", "--plan", &plan.id, "--data-dir", &sessions];
    assert_eq!(run("", &status).1, out);
    let left = std::fs::read_dir(&sessions).unwrap_or_else(|e| panic!("{e}"));
    let locks = left
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(".lock-"));
    assert_eq!(locks.count(), 0);
}

#[test]
fn help_version_and_bad_flags() {
    for args in [&[][..], &["--help"], &["help"], &["scan", "-h"]] {
        let (code, out, _) = run("", args);
        assert!(code == 0 && out.contains("Exit codes"));
    }
    assert_eq!(run("", &["version"]).1.trim(), VERSION);
    let (code, _, err) = run("", &["scan", "--bogus\u{1b}"]);
    assert_eq!(code, 64);
    assert!(err.starts_with("flag provided but not defined: -bogus\\u{001b}"));
}

#[test]
fn terminal_preview_is_bounded_and_files_are_not() {
    let dir = Temp::new();
    for i in 0..25 {
        let body = format!("pair {i:02}");
        dir.file(&format!("{i:02}-a"), &body);
        dir.file(&format!("{i:02}-b"), &body);
    }
    let scan = [
        "scan",
        "--feature",
        "duplicates",
        "--scope",
        &dir.path(),
        "--confirm-environment",
    ];
    let shown = run_on(true, "", &scan).1;
    assert!(shown.contains("first 20 of 25 findings"));
    assert_eq!(shown.matches("\n### D-").count(), 20);
    assert_eq!(run("", &scan).1.matches("\n### D-").count(), 25);
}

// Onboarding, with a fixed device.

fn device() -> Environment {
    Environment {
        os: "darwin".into(),
        host_os: "darwin".into(),
        kind: "native".into(),
        ..Environment::default()
    }
}

/// The conversation in Indonesian, the wording of the Go CLI.
fn talk(input: &str, flags: &mut Flags) -> (Result<(), onboarding::Stop>, String) {
    talk_in(Lang::Id, input, flags)
}

fn talk_in(lang: Lang, input: &str, flags: &mut Flags) -> (Result<(), onboarding::Stop>, String) {
    let mut out = Vec::new();
    let result = onboarding::onboard(lang, &mut input.as_bytes(), &mut out, &device(), flags);
    (result, String::from_utf8_lossy(&out).into_owned())
}

#[test]
fn introduction_never_becomes_a_choice_or_approval() {
    let dir = Temp::new();
    let mut flags = Flags {
        all: true,
        scope: vec!["old-scope".into()],
        ..Flags::default()
    };
    // The name and the symptom look like later answers on purpose.
    let input = format!("ya\nsemua\n5\nmaybe\nya\n1\n1\n{}\n", dir.path());
    let (result, text) = talk(&input, &mut flags);
    assert_eq!(result, Ok(()));
    assert_eq!((flags.feature.as_str(), flags.all), ("junk", false));
    assert_eq!(flags.scope, [dir.path()]);
    assert!(flags.confirm_environment && text.contains("Belum aku lanjutkan"));
}

#[test]
fn every_question_can_be_cancelled() {
    let questions = [
        "",
        "\n",
        "\n\n",
        "\n\n5\n",
        "\n\n5\nya\n",
        "\n\n5\nya\n1\n",
        "\n\n5\nya\n1\n1\n",
    ];
    for prefix in questions {
        let mut flags = Flags::default();
        let (result, _) = talk(&format!("{prefix}batal\n"), &mut flags);
        assert_eq!(result, Err(onboarding::Stop::Cancelled), "{prefix:?}");
        assert!(flags.scope.is_empty());
    }
    let mut flags = Flags::default();
    let (result, text) = talk("Nama\ncek rutin\n5\ntidak\n", &mut flags);
    assert_eq!(result, Err(onboarding::Stop::Cancelled));
    assert_eq!(flags, Flags::default());
    assert!(!text.contains("Mau kita cek yang mana"));
}

#[test]
fn checks_are_chosen_whole_or_not_at_all() {
    let choices = onboarding::feature_choices;
    assert_eq!(
        choices("1, aplikasi, 4, 1"),
        Some(vec!["junk", "applications", "duplicates"])
    );
    for unclear in ["", "maybe", "ya", "1,unknown", "5,approve-all"] {
        assert_eq!(choices(unclear), None, "{unclear:?}");
    }
    for all in ["5", "all", "semua"] {
        assert_eq!(choices(all), Some(ad_model::FEATURES.to_vec()), "{all}");
    }
}

#[test]
fn the_home_shortcut_cannot_hide_a_parent_folder() {
    let dir = Temp::new();
    let mut flags = Flags::default();
    let input = format!(
        "\n\ndetect\nyes\nduplicates\nreview\n~/../other\n{}\n",
        dir.path()
    );
    let (result, text) = talk(&input, &mut flags);
    assert_eq!(result, Ok(()));
    assert_eq!(flags.feature, "duplicates");
    assert_eq!(flags.scope, [dir.path()]);
    assert!(text.contains("tanpa .."), "{text}");
}

#[test]
fn names_are_bounded_and_safe_to_print() {
    let mut flags = Flags::default();
    let input = format!("{}\n\u{1b}[31mUji\u{202e}\n\n5\nya\n3\n1\n", "a".repeat(41));
    let (result, text) = talk(&input, &mut flags);
    assert_eq!(result, Ok(()));
    assert!(flags.scope.is_empty() && flags.feature == "applications");
    assert!(!text.contains(['\u{1b}', '\u{202e}']));
    assert!(text.contains("\\u{001b}") && text.contains("40 karakter"));
    let long = "a".repeat(9000);
    assert_eq!(
        onboarding::read_answer(&mut long.as_bytes()),
        Err(onboarding::Stop::Refused(
            "response exceeds 8192 bytes".into()
        ))
    );
}

#[test]
fn introduction_stays_out_of_the_saved_report() {
    let (dir, store) = (Temp::new(), Temp::new());
    dir.file("a.tmp", "synthetic");
    let (name, issue) = ("TemanUjiRahasia", "KonteksUjiRahasia");
    let args = [
        "scan",
        "--interactive",
        "--lang",
        "id",
        "--store",
        "--data-dir",
        &store.at("sessions"),
        "--format",
        "json",
    ];
    let answers = |last: &str| format!("{name}\n{issue}\n5\nya\n1\n1\n{}\n{last}\n", dir.path());

    // Declining the final question scans and saves nothing.
    let (code, out, err) = run(&answers("tidak"), &args);
    assert_eq!((code, out.as_str()), (130, ""));
    assert!(err.contains("0 file dihapus") && !err.contains("Sip, aku mulai cek"));
    assert!(!store.0.join("sessions").exists());

    let (code, out, err) = run(&answers("ya"), &args);
    assert_eq!(code, 0, "{err}");
    let report: Report = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(report.selected_features.as_slice(), ["junk"]);
    assert!(err.contains(name) && err.contains("Sip, aku mulai cek"));
    let saved = std::fs::read_dir(store.0.join("sessions")).unwrap_or_else(|e| panic!("{e}"));
    for entry in saved.flatten() {
        let body = std::fs::read_to_string(entry.path()).unwrap_or_default();
        assert!(!body.contains(name) && !body.contains(issue));
    }
    assert!(!out.contains(name) && !out.contains(issue));
}

#[test]
fn the_conversation_is_english_unless_asked() {
    let dir = Temp::new();
    let input = format!("\n\n5\nyes\n1\n1\n{}\n", dir.path());
    let (mut english, mut indonesian) = (Flags::default(), Flags::default());
    let (result, text) = talk_in(Lang::En, &input, &mut english);
    assert_eq!(result, Ok(()));
    assert!(text.contains("welcome to Agent Doctor") && !text.contains("Hai"));
    let (result, text) = talk(&input, &mut indonesian);
    assert_eq!(result, Ok(()));
    assert!(text.contains("selamat datang di Agent Doctor"));
    // The language changes the words, never the choices.
    assert_eq!(english, indonesian);
    let (code, _, err) = run("\n\n5\nno\n", &["scan", "--interactive"]);
    assert_eq!(code, 130);
    assert!(err.contains("OK, we stop here. 0 files removed"), "{err}");
}

#[test]
fn language_changes_markdown_but_not_json() {
    let dir = Temp::new();
    dir.file("a.tmp", "synthetic");
    let scan = |extra: &[&str]| {
        let root = dir.path();
        let mut args = vec!["scan", "--feature", "junk", "--scope", &root];
        args.push("--confirm-environment");
        args.extend(extra);
        run("", &args)
    };
    assert!(scan(&[]).1.contains("Review report"));
    assert!(scan(&["--lang", "en"]).1.contains("Review report"));
    assert!(scan(&["--lang", "id"]).1.contains("Laporan tinjauan"));
    let (code, out, _) = scan(&["--lang", "id", "--format", "json"]);
    assert_eq!(code, 0);
    let report: Report = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}"));
    let statuses: Vec<_> = report.results.iter().map(|r| &r.coverage.status).collect();
    assert_eq!(statuses, ["COMPLETED"]);
    let (code, out, err) = scan(&["--lang", "fr"]);
    assert_eq!((code, out.as_str()), (64, ""));
    assert!(err.contains("--lang must be en or id"));
}
