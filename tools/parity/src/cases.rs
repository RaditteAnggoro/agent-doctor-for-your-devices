//! The fixed case list. Each case records exit code, stdout, stderr and any files
//! the command wrote, after normalization.

use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::fixture::Fixture;
use crate::normalize::normalize;

const STORED_FINDING: &str = "D-000001";

struct Case {
    name: &'static str,
    args: Vec<String>,
    stdin: &'static str,
    /// Files under the fixture's `out` folder to capture after the command.
    files: &'static [&'static str],
}

fn case(name: &'static str, args: &[&str]) -> Case {
    Case {
        name,
        args: args.iter().map(|a| (*a).to_owned()).collect(),
        stdin: "",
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
            stdin: "batal\n",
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
    let session_cases = vec![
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
            args: with(&["session", "cancel", &scan_id, "--data-dir"], &[&data]),
            ..case("session-cancel", &[])
        },
    ];
    for c in &session_cases {
        results.push((c.name.to_owned(), execute(bin, fx, c)?));
    }
    Ok(results)
}

fn execute(bin: &Path, fx: &Fixture, c: &Case) -> Result<String, String> {
    execute_raw(bin, fx, c).map(|(text, _)| text)
}

/// Returns the normalized golden text and the raw stdout.
fn execute_raw(bin: &Path, fx: &Fixture, c: &Case) -> Result<(String, String), String> {
    let mut child = Command::new(bin)
        .args(&c.args)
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
    let output = child
        .wait_with_output()
        .map_err(|e| format!("{}: {e}", c.name))?;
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
