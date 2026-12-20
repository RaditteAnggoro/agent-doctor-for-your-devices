//! `agent-doctor-rs`: the Rust command line during the migration.
//!
//! Phase 0 skeleton. It ports no command yet, never scans and never changes a
//! file. Exit codes follow `docs/REPORTING.md`.

use std::io::Write;
use std::process::ExitCode;

const SUCCESS: u8 = 0;
const UNSUPPORTED: u8 = 3;
const INVALID_ARGUMENTS: u8 = 64;

/// Commands the Go CLI documents. They are recognised here so the skeleton can
/// say "not ported yet" instead of "unknown command".
const GO_COMMANDS: &[&str] = &[
    "doctor",
    "scan",
    "report",
    "inspect",
    "explain",
    "reveal",
    "review",
    "session",
    "export",
    "plan",
    "apply",
    "action-status",
];

#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    code: u8,
    stdout: String,
    stderr: String,
}

fn run(args: &[String]) -> Outcome {
    let version = env!("CARGO_PKG_VERSION");
    let ok = |stdout: String| Outcome {
        code: SUCCESS,
        stdout,
        stderr: String::new(),
    };
    let fail = |code: u8, stderr: String| Outcome {
        code,
        stdout: String::new(),
        stderr,
    };
    match args.first().map(String::as_str) {
        None | Some("--help" | "-h" | "help") => ok(format!(
            "agent-doctor-rs {version} (Rust migration skeleton, phase 0)\n\
             No command is ported yet. Use the Go `agent-doctor` for scans and reports.\n"
        )),
        Some("version" | "--version") => ok(format!("{version}\n")),
        Some("plan" | "apply") => match ad_actions::availability() {
            Ok(()) => fail(
                UNSUPPORTED,
                "internal error: actions enabled without a port\n".into(),
            ),
            Err(why) => fail(UNSUPPORTED, format!("{why}\n")),
        },
        Some(cmd) if GO_COMMANDS.contains(&cmd) => fail(
            UNSUPPORTED,
            format!(
                "`{cmd}` is not ported to Rust yet; use the Go `agent-doctor`. Nothing was scanned or changed.\n"
            ),
        ),
        Some(other) => fail(INVALID_ARGUMENTS, format!("unknown command: {other}\n")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let outcome = run(&args);
    // A closed pipe must not turn into a panic; the exit code still reports the outcome.
    let _ = std::io::stdout().write_all(outcome.stdout.as_bytes());
    let _ = std::io::stderr().write_all(outcome.stderr.as_bytes());
    ExitCode::from(outcome.code)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn help_succeeds_without_side_effects() {
        let out = run(&args(&[]));
        assert_eq!(out.code, SUCCESS);
        assert!(out.stdout.contains("No command is ported yet"));
    }

    #[test]
    fn plan_and_apply_refuse() {
        for cmd in ["plan", "apply"] {
            let out = run(&args(&[cmd, "--enable-actions"]));
            assert_eq!(out.code, UNSUPPORTED, "{cmd}");
            assert!(out.stderr.contains("no file or app was changed"), "{cmd}");
        }
    }

    #[test]
    fn unported_go_command_is_unsupported() {
        let out = run(&args(&["scan", "--feature", "junk"]));
        assert_eq!(out.code, UNSUPPORTED);
        assert!(out.stderr.contains("Nothing was scanned"));
    }

    #[test]
    fn unknown_command_is_invalid() {
        assert_eq!(run(&args(&["bogus"])).code, INVALID_ARGUMENTS);
    }
}
