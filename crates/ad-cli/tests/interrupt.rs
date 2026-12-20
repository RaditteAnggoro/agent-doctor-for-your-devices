//! The built `agent-doctor-rs` and a real Ctrl+C, on synthetic files.
#![cfg(unix)]

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

struct Temp(PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A folder for files and, next to it, one for sessions.
fn temp(name: &str) -> (Temp, PathBuf, PathBuf) {
    let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|e| panic!("{e}"));
    let root = base.join(format!("ad-cli-interrupt-{}-{name}", std::process::id()));
    let files = root.join("files");
    fs::create_dir_all(&files).unwrap_or_else(|e| panic!("{e}"));
    let sessions = root.join("sessions");
    (Temp(root), files, sessions)
}

/// A large file that takes no space, but takes a while to read.
fn large(path: &Path, gib: u64) -> File {
    let file = File::create(path).unwrap_or_else(|e| panic!("{e}"));
    file.set_len(gib << 30).unwrap_or_else(|e| panic!("{e}"));
    file
}

fn command(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_agent-doctor-rs"));
    command.args(args).stdin(Stdio::null());
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    command
}

fn start(args: &[&str]) -> Child {
    command(args).spawn().unwrap_or_else(|e| panic!("{e}"))
}

fn signal(child: &Child, name: &str) {
    let sent = Command::new("kill")
        .args([name, &child.id().to_string()])
        .status();
    assert!(sent.is_ok_and(|s| s.success()));
}

fn locks(sessions: &Path) -> Vec<String> {
    let entries = fs::read_dir(sessions).into_iter().flatten().flatten();
    entries
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".lock-"))
        .collect()
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap_or_else(|| panic!("path"))
}

#[test]
fn an_interrupted_scan_still_prints_and_saves_what_it_read() {
    let (_temp, files, sessions) = temp("scan");
    large(&files.join("a.bin"), 8);
    large(&files.join("b.bin"), 8);
    let mut child = start(&[
        "scan",
        "--feature",
        "duplicates",
        "--scope",
        text(&files),
        "--max-bytes",
        "68719476736",
        "--timeout",
        "2m",
        "--format",
        "json",
        "--store",
        "--data-dir",
        text(&sessions),
    ]);
    let mut err = BufReader::new(child.stderr.take().unwrap_or_else(|| panic!("stderr")));
    let mut line = String::new();
    err.read_line(&mut line).unwrap_or_else(|e| panic!("{e}"));
    assert!(line.starts_with("Scanning"), "{line}");
    std::thread::sleep(Duration::from_millis(200));
    let asked = Instant::now();
    signal(&child, "-INT");
    let Output { status, stdout, .. } = child.wait_with_output().unwrap_or_else(|e| panic!("{e}"));
    // Not because its own time was over.
    assert!(asked.elapsed() < Duration::from_secs(60));
    let mut rest = String::new();
    let _ = err.read_to_string(&mut rest);
    let report = String::from_utf8_lossy(&stdout);
    assert_eq!(status.code(), Some(130), "{rest}");
    assert!(report.contains("\"CANCELLED\""), "{report}");
    assert!(rest.contains("Saved local report"), "{rest}");
    assert!(locks(&sessions).is_empty());
}

#[test]
fn a_question_ends_at_once() {
    let mut child = command(&["scan", "--interactive"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("{e}"));
    let mut err = child.stderr.take().unwrap_or_else(|| panic!("stderr"));
    let mut first = [0; 1];
    err.read_exact(&mut first).unwrap_or_else(|e| panic!("{e}"));
    signal(&child, "-TERM");
    // `wait` would close the input, which is an answer too.
    let status = loop {
        if let Some(status) = child.try_wait().unwrap_or_else(|e| panic!("{e}")) {
            break status;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(status.code(), Some(143));
}

/// Only macOS has a native Trash. The file is still being read when the signal
/// comes, so nothing ever reaches it.
#[cfg(target_os = "macos")]
#[test]
fn an_interrupted_apply_moves_nothing_and_leaves_no_lock() {
    use std::time::SystemTime;

    let (_temp, files, sessions) = temp("apply");
    let target = files.join("old.tmp");
    large(&target, 1)
        .set_modified(SystemTime::now() - Duration::from_secs(400 * 86_400))
        .unwrap_or_else(|e| panic!("{e}"));
    let json = |args: &[&str]| {
        let out = command(args).output().unwrap_or_else(|e| panic!("{e}"));
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        serde_json::from_slice::<serde_json::Value>(&out.stdout)
            .unwrap_or_else(|e| panic!("{e}: {err}"))
    };
    let store = ["--format", "json", "--data-dir", text(&sessions)];
    let scope = [
        "scan",
        "--feature",
        "junk",
        "--scope",
        text(&files),
        "--store",
    ];
    let report = json(&[&scope[..], &store[..]].concat());
    let word = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_owned();
    let scan = word(&report["scan_id"]);
    let finding = word(&report["results"][0]["findings"][0]["id"]);
    let plan = [
        "plan",
        "--enable-actions",
        "--scan",
        &scan,
        "--finding",
        &finding,
        "--action",
        "trash",
        "--target",
        text(&target),
        "--backup-reviewed",
        "--max-bytes",
        "4294967296",
        "--timeout",
        "5m",
    ];
    let plan = json(&[&plan[..], &store[..]].concat());
    let (id, hash) = (word(&plan["id"]), word(&plan["approval_hash"]));
    let apply = [
        "apply",
        "--enable-actions",
        "--plan",
        &id,
        "--approve",
        &hash,
        "--timeout",
        "5m",
    ];
    let child = start(&[&apply[..], &store[..]].concat());
    let started = Instant::now();
    while locks(&sessions).len() < 2 && started.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(locks(&sessions).len(), 2);
    signal(&child, "-INT");
    let out = child.wait_with_output().unwrap_or_else(|e| panic!("{e}"));
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(130), "{err}");
    assert!(err.contains("interrupted; nothing was changed"), "{err}");
    assert!(target.exists() && locks(&sessions).is_empty());
}
