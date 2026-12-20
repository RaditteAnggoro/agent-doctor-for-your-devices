//! The fixed case list. Each case records exit code, stdout, stderr and any files
//! the command wrote, after normalization.

use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use crate::fixture::Fixture;
use crate::normalize::normalize;

const STORED_FINDING: &str = "D-000001";

struct Case {
    name: &'static str,
    args: Vec<String>,
    stdin: String,
    /// Files under the fixture's `out` folder to capture after the command.
    files: &'static [&'static str],
}

fn case(name: &'static str, args: &[&str]) -> Case {
    Case {
        name,
        args: args.iter().map(|a| (*a).to_owned()).collect(),
        stdin: String::new(),
        files: &[],
    }
}

pub fn run_all(bin: &Path, fx: &Fixture) -> Result<Vec<(String, String)>, String> {
    let root = fx.root.display().to_string();
    let data = fx.data.display().to_string();
    let scan = |feature: &str, format: &str| -> Vec<String> {
        [
            "scan",
            "--feature",
            feature,
            "--scope",
            &root,
            "--format",
            format,
            "--confirm-environment",
        ]
        .iter()
        .map(|a| (*a).to_owned())
        .collect()
    };

    let mut cases = vec![
        case("version", &["version"]),
        case("help", &["--help"]),
        case("unknown-command", &["bogus"]),
        case(
            "scan-without-scope",
            &["scan", "--feature", "junk", "--confirm-environment"],
        ),
        case(
            "scan-all-without-scope",
            &["scan", "--all", "--confirm-environment"],
        ),
        Case {
            name: "interactive-cancel",
            stdin: "batal\n".into(),
            ..case("interactive-cancel", &["scan", "--interactive"])
        },
        Case {
            args: scan("junk", "json"),
            ..case("junk-json", &[])
        },
        Case {
            args: scan("junk", "markdown"),
            ..case("junk-markdown", &[])
        },
        Case {
            args: scan("duplicates", "json"),
            ..case("duplicates-json", &[])
        },
        Case {
            args: scan("duplicates", "markdown"),
            ..case("duplicates-markdown", &[])
        },
        Case {
            args: [scan("junk", "json"), vec!["--max-files".into(), "2".into()]].concat(),
            ..case("junk-file-limit", &[])
        },
        case(
            "plan-without-enable-actions",
            &[
                "plan",
                "--scan",
                "scan-000000000000000000000000",
                "--finding",
                STORED_FINDING,
            ],
        ),
    ];

    cases.extend(refusals(&root));
    cases.extend(conversations(&root));
    cases.extend([
        Case {
            args: scan("junk", "csv"),
            ..case("junk-csv", &[])
        },
        Case {
            args: [
                scan("junk,duplicates", "markdown"),
                vec!["--exclude".into(), format!("{root}/dup/../dup")],
            ]
            .concat(),
            ..case("scan-exclusion", &[])
        },
        Case {
            args: [scan("junk", "json"), vec!["--share-safe".into()]].concat(),
            ..case("junk-json-share-safe", &[])
        },
    ]);

    let mut results = Vec::new();
    for c in cases.drain(..) {
        results.push((c.name.to_owned(), execute(bin, fx, &c)?));
    }

    // Stored-session lifecycle: scan once, then every command that reads the session.
    let mut store_args = scan("duplicates", "json");
    store_args.extend(["--store".into(), "--data-dir".into(), data.clone()]);
    let store = Case {
        args: store_args,
        ..case("session-store-scan", &[])
    };
    let (stored, raw_stdout) = execute_raw(bin, fx, &store)?;
    results.push((store.name.to_owned(), stored));
    let scan_id = extract_scan_id(&raw_stdout).ok_or("stored scan printed no scan_id")?;

    let common = ["--scan", scan_id.as_str(), "--data-dir", data.as_str()];
    let with = |head: &[&str], tail: &[&str]| -> Vec<String> {
        head.iter().chain(tail).map(|a| (*a).to_owned()).collect()
    };
    let out = |file: &str| fx.out.join(file).display().to_string();
    let md = out("report.md");
    let csv = out("duplicates.csv");
    let json = out("shared.json");
    let session_cases = [
        Case {
            args: with(&["report"], &[&common[..], &["--summary"]].concat()),
            ..case("session-report-summary", &[])
        },
        Case {
            args: with(&["inspect", STORED_FINDING], &common),
            ..case("session-inspect", &[])
        },
        Case {
            args: with(&["explain", STORED_FINDING], &common),
            ..case("session-explain", &[])
        },
        Case {
            args: with(&["reveal", STORED_FINDING], &common),
            ..case("session-reveal", &[])
        },
        Case {
            args: with(
                &["review", STORED_FINDING],
                &[&common[..], &["--decision", "keep"]].concat(),
            ),
            ..case("session-review-keep", &[])
        },
        Case {
            args: with(&["session", "list", "--data-dir"], &[&data]),
            ..case("session-list", &[])
        },
        Case {
            args: with(&["session", "resume", &scan_id, "--data-dir"], &[&data]),
            ..case("session-resume", &[])
        },
        Case {
            args: with(
                &["export"],
                &[&common[..], &["--format", "markdown", "--output", &md]].concat(),
            ),
            files: &["report.md"],
            ..case("export-markdown", &[])
        },
        Case {
            args: with(
                &["export"],
                &[&common[..], &["--format", "markdown", "--output", &md]].concat(),
            ),
            ..case("export-refuses-existing", &[])
        },
        Case {
            args: with(
                &["export"],
                &[
                    &common[..],
                    &[
                        "--feature",
                        "duplicates",
                        "--format",
                        "csv",
                        "--output",
                        &csv,
                    ],
                ]
                .concat(),
            ),
            files: &["duplicates.csv"],
            ..case("export-csv", &[])
        },
        Case {
            args: with(
                &["export"],
                &[
                    &common[..],
                    &["--format", "json", "--share-safe", "--output", &json],
                ]
                .concat(),
            ),
            files: &["shared.json"],
            ..case("export-json-share-safe", &[])
        },
        Case {
            args: with(
                &[
                    "session",
                    "resume",
                    &scan_id,
                    "--format=json",
                    "-share-safe",
                ],
                &["--data-dir", &data],
            ),
            ..case("session-resume-json-share-safe", &[])
        },
        Case {
            args: with(
                &["report", "--format", "json", "--feature", "junk"],
                &common,
            ),
            ..case("report-feature-not-scanned", &[])
        },
        Case {
            args: with(&["report", "--format", "csv"], &common),
            ..case("report-csv-needs-feature", &[])
        },
        Case {
            args: with(&["report", "--summary", "--share-safe"], &common),
            ..case("report-summary-share-safe", &[])
        },
        Case {
            args: with(&["inspect", "D-999999"], &common),
            ..case("inspect-unknown-finding", &[])
        },
        Case {
            args: with(&["review", STORED_FINDING, "--decision", "delete"], &common),
            ..case("review-unknown-decision", &[])
        },
        Case {
            args: with(&["explain"], &common),
            ..case("explain-without-finding", &[])
        },
        Case {
            args: with(&["bogus"], &common),
            ..case("unknown-command-with-scan", &[])
        },
        Case {
            args: with(&["session", "cancel", &scan_id, "--data-dir"], &[&data]),
            ..case("session-cancel", &[])
        },
        Case {
            args: with(&["review", STORED_FINDING, "--decision", "skip"], &common),
            ..case("review-after-cancel", &[])
        },
    ];
    // Plans read the fixture and save private metadata; none is applied.
    let (cancel, after) = session_cases.split_at(session_cases.len() - 2);
    for c in cancel
        .iter()
        .chain(&duplicate_plans(fx, &common))
        .chain(after)
    {
        results.push((c.name.to_owned(), execute(bin, fx, c)?));
    }
    let (target, keep) = (at(fx, &["dup", "b.txt"]), at(fx, &["dup", "a.txt"]));
    let chosen = [
        "--finding",
        STORED_FINDING,
        "--action",
        "trash",
        "--backup-reviewed",
        "--target",
        &target,
        "--keep",
        &keep,
    ];
    let closed = plan("plan-after-cancel", &common, &chosen);
    results.push((closed.name.to_owned(), execute(bin, fx, &closed)?));

    let junk = Case {
        args: [
            scan("junk", "json"),
            vec!["--store".into(), "--data-dir".into(), data.clone()],
        ]
        .concat(),
        ..case("junk-store-scan", &[])
    };
    let (stored, raw_stdout) = execute_raw(bin, fx, &junk)?;
    results.push((junk.name.to_owned(), stored));
    let scan_id = extract_scan_id(&raw_stdout).ok_or("stored scan printed no scan_id")?;
    let common = ["--scan", scan_id.as_str(), "--data-dir", data.as_str()];
    for c in &junk_plans(fx, &common) {
        results.push((c.name.to_owned(), execute(bin, fx, c)?));
    }

    // The journal of an action that never happened.
    fx.save_private(&format!("{JOURNALED}.outcome.json"), OUTCOME)
        .map_err(|e| format!("write journal: {e}"))?;
    for (name, id) in [
        ("action-status", JOURNALED),
        ("action-status-bad-id", "../x"),
    ] {
        let c = case(name, &["action-status", "--plan", id, "--data-dir", &data]);
        results.push((c.name.to_owned(), execute(bin, fx, &c)?));
    }
    // Only refusals: neither can name a plan.
    let none = "0".repeat(64);
    let bad_id = ["--plan", "../x", "--approve", &none];
    for (name, rest) in [
        ("apply-without-plan", &[][..]),
        ("apply-bad-plan-id", &bad_id[..]),
    ] {
        let args = [&["apply", "--enable-actions", "--data-dir", &data], rest].concat();
        results.push((name.to_owned(), execute(bin, fx, &case(name, &args))?));
    }
    Ok(results)
}

/// A made-up journal entry, so reading it can be compared.
pub const JOURNALED: &str = "plan-00000000000000000000beef";
const OUTCOME: &str = r#"{
  "plan_id": "plan-00000000000000000000beef",
  "approval_hash": "synthetic",
  "status": "UNKNOWN",
  "action": "TRASH_FILE",
  "target": "/synthetic/a <b> & \u001b.tmp",
  "trash_location": "/synthetic/.Trash/a.tmp",
  "started": "2026-01-02T03:04:05.5Z",
  "finished": "0001-01-01T00:00:00Z",
  "files_trashed": 0,
  "app_bundles_trashed": 0,
  "permanent_deletions": 0,
  "message": "synthetic"
}
"#;

fn plan(name: &'static str, common: &[&str], extra: &[&str]) -> Case {
    case(
        name,
        &[&["plan", "--enable-actions"], common, extra].concat(),
    )
}

fn at(fx: &Fixture, rel: &[&str]) -> String {
    let path = rel.iter().fold(fx.root.clone(), |p, part| p.join(part));
    path.display().to_string()
}

/// Plans for the stored duplicate group (`dup/a.txt`, `dup/b.txt`).
fn duplicate_plans(fx: &Fixture, common: &[&str]) -> Vec<Case> {
    let (a, b) = (at(fx, &["dup", "a.txt"]), at(fx, &["dup", "b.txt"]));
    let c = at(fx, &["dup", "c.txt"]);
    let this = ["--finding", STORED_FINDING, "--action", "trash"];
    let of = |name, extra: &[&str]| plan(name, common, &[&this[..], extra].concat());
    let ready = |name, target: &str, keep: &str, extra: &[&str]| {
        let chosen = ["--backup-reviewed", "--target", target, "--keep", keep];
        of(name, &[&chosen[..], extra].concat())
    };
    vec![
        ready("plan-duplicate", &b, &a, &[]),
        ready("plan-duplicate-json", &a, &b, &["--format", "json"]),
        ready("plan-duplicate-same-keep", &a, &a, &[]),
        ready("plan-duplicate-foreign-keep", &a, &c, &[]),
        ready("plan-target-not-in-finding", &c, &a, &[]),
        ready("plan-read-budget", &a, &b, &["--max-bytes", "1"]),
        ready("plan-no-read-budget", &a, &b, &["--max-bytes", "0"]),
        ready("plan-unknown-action", &a, &b, &["--action", "delete"]),
        ready("plan-uninstall-a-file", &a, &b, &["--action", "uninstall"]),
        of(
            "plan-duplicate-without-keep",
            &["--backup-reviewed", "--target", &a],
        ),
        of("plan-without-target", &["--backup-reviewed"]),
        of("plan-without-backup-review", &["--target", &a]),
        plan("plan-without-finding", common, &[]),
        plan(
            "plan-unknown-finding",
            common,
            &["--finding", "D-999999", "--backup-reviewed"],
        ),
    ]
}

/// Plans for the stored junk scan.
fn junk_plans(fx: &Fixture, common: &[&str]) -> Vec<Case> {
    let of = |name, finding: &str, target: &str, extra: &[&str]| {
        let chosen = [
            "--finding",
            finding,
            "--action",
            "trash",
            "--backup-reviewed",
        ];
        plan(
            name,
            common,
            &[&chosen[..], &["--target", target], extra].concat(),
        )
    };
    let json = ["--format", "json"];
    let installer = at(fx, &["installers", "setup.dmg"]);
    let log = at(fx, &["logs", "service.log"]);
    let tmp = at(fx, &["old.tmp"]);
    vec![
        of("plan-junk-installer", "J-000001", &installer, &json),
        of("plan-junk-log", "J-000002", &log, &json),
        of("plan-junk-tmp", "J-000003", &tmp, &[]),
        of("plan-junk-wrong-finding", "J-000001", &tmp, &[]),
    ]
}

/// Arguments both CLIs refuse before any scan, with the same text. Malformed
/// flags are not here: Go also prints its generated flag table for those.
fn refusals(root: &str) -> Vec<Case> {
    let scan = |name, extra: &[&str]| {
        let head = ["scan", "--confirm-environment", "--scope", root];
        case(name, &[&head[..], extra].concat())
    };
    vec![
        case("about", &["about"]),
        case("doctor-with-flags", &["doctor", "--all"]),
        scan("refuse-unknown-feature", &["--feature", "junk,browser"]),
        scan("refuse-no-feature", &[]),
        scan(
            "refuse-sample",
            &["--feature", "junk", "--sample-duration", "200ms"],
        ),
        scan("refuse-limits", &["--feature", "junk", "--max-files", "0"]),
        scan(
            "refuse-timeout",
            &["--feature", "junk", "--timeout", "-1m0.5s"],
        ),
        scan("refuse-format", &["--feature", "junk", "--format", "html"]),
        scan(
            "refuse-csv-two-features",
            &["--feature", "junk,duplicates", "--format", "csv"],
        ),
        scan("refuse-positional", &["--feature", "junk", "extra"]),
        scan(
            "refuse-traversal",
            &["--feature", "junk", "--scope", "../x"],
        ),
        scan("refuse-volume", &["--feature", "junk", "--scope", "/"]),
        case("report-without-scan", &["report"]),
        case("session-without-command", &["session"]),
        case("session-unknown-command", &["session", "open"]),
        case("session-list-extra", &["session", "list", "extra"]),
        case(
            "plan-share-safe",
            &["plan", "--enable-actions", "--share-safe"],
        ),
        case("plan-csv", &["plan", "--format", "csv"]),
        case("apply-without-enable-actions", &["apply"]),
        case("action-status-without-plan", &["action-status"]),
    ]
}

/// Whole onboarding conversations: unclear answers, refusals and a scan.
fn conversations(root: &str) -> Vec<Case> {
    let talk = |name, stdin: String, args: &[&str]| Case {
        stdin,
        ..case(name, &[&["scan", "--interactive"], args].concat())
    };
    let other_os = if cfg!(target_os = "linux") { "1" } else { "3" };
    vec![
        talk(
            "interactive-scan",
            format!("Uji\u{202e}\nperangkat lemot\n5\nya\n1, duplikat,1\n1\n{root}\nya\n"),
            &["--max-files", "500", "--timeout", "90s"],
        ),
        talk(
            "interactive-unclear-then-declined",
            format!(
                "{}\nlewati\nskip\nmungkin\n\nhmm\niya\n9\nfile sisa\n7\nlaporan\n\n~/../x\n{root}/tidak-ada\n{root}\ntidak\n",
                "a".repeat(41)
            ),
            &["--exclude", root],
        ),
        talk("interactive-other-device", "\n\n\ntidak\n".into(), &[]),
        talk("interactive-other-os", format!("\n\n{other_os}\nya\n"), &[]),
        talk("interactive-end-of-input", "\n\n".into(), &[]),
        talk("interactive-long-answer", "a".repeat(9000), &[]),
    ]
}

fn execute(bin: &Path, fx: &Fixture, c: &Case) -> Result<String, String> {
    execute_raw(bin, fx, c).map(|(text, _)| text)
}

/// Go talks Indonesian before an interactive scan and then reports in English. The
/// Rust build uses one language for both, English unless told otherwise, so its
/// conversation is taken from a run with `--lang id`.
fn run(bin: &Path, fx: &Fixture, c: &Case) -> Result<Output, String> {
    let mut output = output(bin, fx, c, &[])?;
    if c.args.iter().any(|arg| arg == "--interactive") && is_rust(bin)? {
        let talk = self::output(bin, fx, c, &["--lang", "id"])?;
        if talk.status != output.status {
            return Err(format!("{}: the languages end differently", c.name));
        }
        output.stderr = talk.stderr;
    }
    Ok(output)
}

fn output(bin: &Path, fx: &Fixture, c: &Case, extra: &[&str]) -> Result<Output, String> {
    let mut child = Command::new(bin)
        .args(&c.args)
        .args(extra)
        .current_dir(&fx.out)
        .env("TZ", "UTC")
        .env("LC_ALL", "C")
        .env("NO_COLOR", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{}: {e}", c.name))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(c.stdin.as_bytes())
            .map_err(|e| format!("{} stdin: {e}", c.name))?;
    }
    child
        .wait_with_output()
        .map_err(|e| format!("{}: {e}", c.name))
}

fn is_rust(bin: &Path) -> Result<bool, String> {
    let version = Command::new(bin)
        .arg("version")
        .output()
        .map_err(|e| format!("version: {e}"))?;
    Ok(String::from_utf8_lossy(&version.stdout)
        .trim()
        .ends_with("-rust"))
}

/// Returns the normalized golden text and the raw stdout.
fn execute_raw(bin: &Path, fx: &Fixture, c: &Case) -> Result<(String, String), String> {
    let output = run(bin, fx, c)?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let paths = fx.replacements();

    let mut text = String::new();
    let args = normalize(&c.args.join(" "), &paths);
    let code = output
        .status
        .code()
        .map_or_else(|| "signal".to_owned(), |c| c.to_string());
    let _ = writeln!(text, "# case: {}\n# args: {args}\nexit: {code}", c.name);
    let _ = write!(text, "--- stdout\n{}", normalize(&stdout, &paths));
    let _ = write!(text, "--- stderr\n{}", normalize(&stderr, &paths));
    for file in c.files {
        let body = fs::read_to_string(fx.out.join(file))
            .unwrap_or_else(|e| format!("<unreadable: {e}>\n"));
        let _ = write!(text, "--- file {file}\n{}", normalize(&body, &paths));
    }
    Ok((text, stdout))
}

fn extract_scan_id(stdout: &str) -> Option<String> {
    let key = "\"scan_id\": \"";
    let start = stdout.find(key)? + key.len();
    let end = stdout[start..].find('"')? + start;
    Some(stdout[start..end].to_owned())
}
