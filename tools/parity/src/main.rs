//! Recorded behaviour: what the command line prints, what scans of synthetic trees
//! find and how reports are written must stay as `golden/` says, unless a change is
//! made on purpose and its golden diff reviewed.
//!
//! The first records came from the Go CLI v0.3.0, which this project replaced
//! (ADR 0010), so they also keep the promise that Rust behaves the same.
//!
//! ```text
//! cargo test -p parity                                    # scans and reports, every OS
//! cargo run -p parity -- check  --bin target/debug/agent-doctor   # also the CLI, macOS
//! cargo run -p parity -- update --bin target/debug/agent-doctor   # after an intended change
//! ```
//!
//! Only synthetic files are scanned. No case uses `--all`, which would read
//! device-wide application and process data, scans outside its own temporary folder
//! or applies a plan.

mod cases;
mod fixture;
mod model;
mod normalize;
mod reports;
mod scans;
mod schemas;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Record name (its file name) and text.
type Records = Vec<(String, String)>;

fn golden(kind: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("golden")
        .join(kind)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mode, bin) = match args.as_slice() {
        [mode, flag, bin] if flag == "--bin" => (mode.as_str(), bin),
        _ => ("", &String::new()),
    };
    if !matches!(mode, "check" | "update") {
        eprintln!("usage: parity <check|update> --bin <path-to-agent-doctor>");
        return ExitCode::from(64);
    }
    match run(mode == "update", bin) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("parity: {err}");
            ExitCode::from(2)
        }
    }
}

fn run(update: bool, bin: &str) -> Result<bool, String> {
    let bin = fs::canonicalize(bin)
        .map(scans::plain)
        .map_err(|e| format!("binary {bin}: {e}"))?;
    // CLI output names the OS it runs on, so its records are kept per OS.
    let cli = golden(std::env::consts::OS);
    if !update && !cli.is_dir() {
        return Err(format!(
            "no command-line records for {}",
            std::env::consts::OS
        ));
    }
    let fixture = fixture::Fixture::create().map_err(|e| format!("fixture: {e}"))?;
    let results = cases::run_all(&bin, &fixture);
    // Read the saved session documents before the fixture folder is removed.
    let model = model::check_saved_documents(&fixture.data);
    drop(fixture);
    let mut ok = true;
    match model {
        Ok(count) => println!("model: {count} saved documents round-trip unchanged"),
        Err(problems) => {
            ok = false;
            for problem in problems {
                eprintln!("{problem}");
            }
        }
    }
    for (dir, records) in [
        (cli, results?),
        (golden("scans"), scans::run_all()?),
        (golden("reports"), reports::run_all()?),
    ] {
        if update {
            write(&dir, &records)?;
            println!("wrote {} records to {}", records.len(), dir.display());
        } else {
            let problems = compare(&dir, &records)?;
            ok &= problems.is_empty();
            for problem in &problems {
                eprintln!("{problem}");
            }
            println!(
                "{} of {} records match {}",
                records.len().saturating_sub(problems.len()),
                records.len(),
                dir.display()
            );
        }
    }
    Ok(ok)
}

fn write(dir: &Path, records: &Records) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for stale in golden_files(dir)? {
        fs::remove_file(&stale).map_err(|e| format!("{}: {e}", stale.display()))?;
    }
    for (name, text) in records {
        let path = dir.join(name);
        fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

/// What differs from the records in `dir`, including records no case makes any more.
fn compare(dir: &Path, records: &Records) -> Result<Vec<String>, String> {
    let mut problems = Vec::new();
    let mut unused = golden_files(dir)?;
    for (name, actual) in records {
        let path = dir.join(name);
        unused.retain(|p| p != &path);
        match fs::read_to_string(&path) {
            Ok(golden) if golden == *actual => {}
            Ok(golden) => problems.push(format!(
                "MISMATCH {name}\n{}",
                first_difference(&golden, actual)
            )),
            Err(e) => problems.push(format!("MISSING record {name}: {e}")),
        }
    }
    for path in unused {
        problems.push(format!("STALE record without a case: {}", path.display()));
    }
    Ok(problems)
}

fn golden_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.is_file() {
            out.push(path);
        }
    }
    out.sort();
    Ok(out)
}

fn first_difference(expected: &str, actual: &str) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(kind: &str, records: Result<Records, String>) {
        let records = records.unwrap_or_else(|e| panic!("{e}"));
        assert!(!records.is_empty());
        let mut problems = compare(&golden(kind), &records).unwrap_or_else(|e| panic!("{e}"));
        // Links and permissions cannot be made the same way on Windows.
        if cfg!(not(unix)) {
            problems.retain(|p| {
                !(p.starts_with("STALE") && scans::UNIX_ONLY.iter().any(|name| p.contains(name)))
            });
        }
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }

    #[test]
    fn scans_find_what_is_recorded() {
        matches("scans", scans::run_all());
    }

    #[test]
    fn reports_read_as_recorded() {
        matches("reports", reports::run_all());
    }

    #[test]
    fn a_changed_missing_or_extra_record_is_a_problem() {
        let dir = std::env::temp_dir().join(format!("agent-doctor-records-{}", std::process::id()));
        let record = |name: &str, text: &str| (name.to_owned(), text.to_owned());
        let wrote = write(&dir, &vec![record("a", "1\n"), record("b", "2\n")]);
        let found = compare(
            &dir,
            &vec![record("a", "1\n"), record("b", "3\n"), record("c", "")],
        );
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(wrote, Ok(()));
        let found = found.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].starts_with("MISMATCH b") && found[1].starts_with("MISSING record c"));
    }
}
