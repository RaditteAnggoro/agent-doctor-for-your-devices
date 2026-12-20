//! Differential harness for the Rust migration.
//!
//! It builds a synthetic fixture tree in a fresh private temporary folder, runs a
//! CLI binary through a fixed list of cases, normalizes values that change from
//! run to run, and either writes golden files or compares against them. `check`
//! also loads every saved session document into the `ad-model` types (see `model`).
//!
//! ```text
//! cargo run -p parity -- generate --bin /path/to/agent-doctor   # Go reference
//! cargo run -p parity -- check    --bin /path/to/agent-doctor   # Go or Rust
//! cargo run -p parity -- cli-diff --bin /path/to/agent-doctor --rust /path/to/agent-doctor-rs
//! cargo run -p parity -- scan-diff --bin /path/to/agent-doctor  # Go vs Rust crates
//! cargo run -p parity -- report-diff --bin /path/to/agent-doctor # same reports, same text
//! ```
//!
//! Only synthetic files are scanned. Cases never pass `--enable-actions`, never use
//! `--all` (which would read device-wide application and process data) and never
//! scan outside the fixture root.

mod cases;
mod fixture;
mod model;
mod normalize;
mod report_diff;
mod scan_diff;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("golden")
        .join(std::env::consts::OS)
}

fn usage() -> ExitCode {
    eprintln!("usage: parity <generate|check|scan-diff|report-diff> --bin <path-to-agent-doctor>");
    eprintln!(
        "       parity cli-diff --bin <path-to-agent-doctor> --rust <path-to-agent-doctor-rs>"
    );
    ExitCode::from(64)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let resolve = |bin: &str| {
        fs::canonicalize(bin)
            .map(scan_diff::plain)
            .map_err(|e| format!("binary {bin}: {e}"))
    };
    if let [mode, go_flag, go, rust_flag, rust] = args.as_slice()
        && (mode.as_str(), go_flag.as_str(), rust_flag.as_str()) == ("cli-diff", "--bin", "--rust")
    {
        return report(resolve(go).and_then(|go| cli_diff(&go, &resolve(rust)?)));
    }
    let (mode, bin) = match args.as_slice() {
        [mode, flag, bin] if flag == "--bin" => (mode.as_str(), bin),
        _ => return usage(),
    };
    if !matches!(mode, "generate" | "check" | "scan-diff" | "report-diff") {
        return usage();
    }
    report(resolve(bin).and_then(|bin| match mode {
        "scan-diff" => scan_diff::run(&bin),
        "report-diff" => report_diff::run(&bin),
        _ => run(mode, &bin),
    }))
}

fn report(outcome: Result<bool, String>) -> ExitCode {
    match outcome {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("parity: {err}");
            ExitCode::from(2)
        }
    }
}

/// Runs every case with both CLIs on the same synthetic files. Unlike `check` it
/// needs no golden files, so it covers every OS the two binaries build on.
fn cli_diff(go: &Path, rust: &Path) -> Result<bool, String> {
    let fixture = fixture::Fixture::create().map_err(|e| format!("fixture: {e}"))?;
    let wanted = cases::run_all(go, &fixture)?;
    fixture.reset().map_err(|e| format!("fixture: {e}"))?;
    let actual = cases::run_all(rust, &fixture)?;
    let mut different = 0;
    for ((name, want), (_, got)) in wanted.iter().zip(&actual) {
        let got = as_go(got);
        if *want != got {
            different += 1;
            eprintln!("DIFFERENT {name}\n{}", first_difference(want, &got));
        }
    }
    println!(
        "cli-diff: {} of {} cases identical between Go and Rust",
        wanted.len() - different,
        wanted.len()
    );
    Ok(different == 0 && wanted.len() == actual.len())
}

fn run(mode: &str, bin: &Path) -> Result<bool, String> {
    let fixture = fixture::Fixture::create().map_err(|e| format!("fixture: {e}"))?;
    let results = cases::run_all(bin, &fixture);
    // Read the saved session documents before the fixture folder is removed.
    let model = (mode == "check").then(|| model::check_saved_documents(&fixture.data));
    drop(fixture);
    let results = results?;

    let dir = golden_dir();
    if mode == "generate" {
        fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for stale in golden_files(&dir)? {
            fs::remove_file(&stale).map_err(|e| format!("{}: {e}", stale.display()))?;
        }
        for (name, text) in &results {
            let path = dir.join(format!("{name}.golden"));
            fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        println!("wrote {} golden files to {}", results.len(), dir.display());
        return Ok(true);
    }

    let mut ok = true;
    let mut expected: Vec<PathBuf> = golden_files(&dir)?;
    for (name, actual) in &results {
        let actual = &as_go(actual);
        let path = dir.join(format!("{name}.golden"));
        expected.retain(|p| p != &path);
        match fs::read_to_string(&path) {
            Ok(golden) if golden == *actual => {}
            Ok(golden) => {
                ok = false;
                eprintln!("MISMATCH {name}\n{}", first_difference(&golden, actual));
            }
            Err(_) => {
                ok = false;
                eprintln!("MISSING golden file for case {name}");
            }
        }
    }
    for stale in expected {
        ok = false;
        eprintln!("STALE golden file without a case: {}", stale.display());
    }
    match model {
        Some(Ok(count)) => println!(
            "model: {count} saved documents round-trip unchanged; Rust reproduces their decisions"
        ),
        Some(Err(problems)) => {
            ok = false;
            for problem in problems {
                eprintln!("{problem}");
            }
        }
        None => {}
    }
    println!(
        "{} {} cases against {}",
        if ok { "matched" } else { "FAILED" },
        results.len(),
        dir.display()
    );
    Ok(ok)
}

/// How Go ends a Markdown plan. The Rust build cannot apply one and says so.
const GO_NEXT_STEP: &str = "\
No target changed. Review the entire plan, then explicitly approve its hash using:
agent-doctor apply --enable-actions --plan plan-<ID> --approve <HASH>
Use the same --data-dir as this plan when overriding the default storage.
";

/// Removes the deliberate differences of a Rust build from its output: its
/// version, the help line that names the build, the plan schema and the last
/// line of a plan. Go output has none of them.
fn as_go(text: &str) -> String {
    text.split_inclusive('\n')
        .filter(|line| !line.starts_with("Rust migration build: "))
        .map(|line| {
            if line.starts_with("No target changed. This Rust build cannot apply") {
                GO_NEXT_STEP
            } else {
                line
            }
        })
        .collect::<String>()
        .replace("0.3.0-rust", "0.3.0")
        .replace("\"schema_version\": \"2.0\"", "\"schema_version\": \"1.0\"")
}

fn golden_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().is_some_and(|ext| ext == "golden") {
            out.push(path);
        }
    }
    out.sort();
    Ok(out)
}

pub(crate) fn first_difference(expected: &str, actual: &str) -> String {
    let mut exp = expected.lines();
    let mut act = actual.lines();
    for line in 1.. {
        match (exp.next(), act.next()) {
            (None, None) => return "  (difference only in trailing newline)".into(),
            (e, a) if e != a => {
                return format!(
                    "  line {line}\n  golden: {}\n  actual: {}",
                    e.unwrap_or("<end>"),
                    a.unwrap_or("<end>")
                );
            }
            _ => {}
        }
    }
    String::new()
}
