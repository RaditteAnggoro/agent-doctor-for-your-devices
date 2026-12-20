//! The built `agent-doctor-ui`: deleting exists only with `--enable-actions`, and that
//! flag never hands the sign-in link to another program.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

struct Program(Child, PathBuf);

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

fn run(name: &str, args: &[&str]) -> Program {
    let dir = std::env::temp_dir().join(format!("ad-ui-program-{}-{name}", std::process::id()));
    let child = Command::new(env!("CARGO_BIN_EXE_agent-doctor-ui"))
        .args(["--port", "0", "--data-dir"])
        .arg(&dir)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("{e}"));
    Program(child, dir)
}

/// Everything printed up to the last line, and the one-time link in it.
fn started(program: &mut Program) -> (String, String) {
    let out = program.0.stdout.take().unwrap_or_else(|| panic!("stdout"));
    let mut printed = String::new();
    for line in BufReader::new(out).lines().map_while(Result::ok) {
        printed.push_str(&line);
        printed.push('\n');
        if line.contains("Press Ctrl+C") {
            break;
        }
    }
    let link = printed
        .lines()
        .find_map(|line| line.trim().strip_prefix("http://"))
        .unwrap_or_else(|| panic!("no link in {printed}"))
        .to_owned();
    (printed, link)
}

fn get(host: &str, path: &str, cookie: &str) -> String {
    let mut stream = TcpStream::connect(host).unwrap_or_else(|e| panic!("{e}"));
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{cookie}Connection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .unwrap_or_else(|e| panic!("{e}"));
    let mut reply = String::new();
    stream
        .read_to_string(&mut reply)
        .unwrap_or_else(|e| panic!("{e}"));
    reply
}

/// What a signed-in browser gets at the address of the confirmation.
fn clean_route(link: &str) -> String {
    let (host, path) = link.split_once('/').unwrap_or_default();
    let reply = get(host, &format!("/{path}"), "");
    let cookie = reply
        .lines()
        .find_map(|line| line.strip_prefix("set-cookie: "))
        .and_then(|line| line.split(';').next())
        .unwrap_or_else(|| panic!("no cookie in {reply}"));
    get(host, "/clean", &format!("Cookie: {cookie}\r\n"))
}

#[test]
fn deleting_does_not_exist_without_the_flag() {
    let mut program = run("off", &["--no-open"]);
    let (printed, link) = started(&mut program);
    assert!(printed.contains("nothing is deleted"), "{printed}");
    let reply = clean_route(&link);
    assert!(reply.ends_with("\r\n\r\nnot found"), "{reply}");
}

#[test]
fn the_flag_needs_a_native_trash_and_opens_no_browser() {
    // Without `--no-open` on purpose.
    let mut program = run("on", &["--enable-actions"]);
    if cfg!(not(target_os = "macos")) {
        let status = program.0.wait().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(status.code(), Some(3));
        return;
    }
    let (printed, link) = started(&mut program);
    assert!(
        printed.contains("Open this one-time link") && !printed.contains("is opening"),
        "{printed}"
    );
    let reply = clean_route(&link);
    assert!(
        reply.starts_with("HTTP/1.1 303") && reply.contains("location: /\r\n"),
        "{reply}"
    );
}

/// Ctrl+C and `kill` end an idle server cleanly, with a browser still connected.
#[cfg(unix)]
#[test]
fn signals_end_the_server() {
    for signal in ["-INT", "-TERM"] {
        let mut program = run(&format!("signal{signal}"), &["--no-open"]);
        let (_, link) = started(&mut program);
        let host = link.split('/').next().unwrap_or_default();
        let _open = TcpStream::connect(host).unwrap_or_else(|e| panic!("{e}"));
        let sent = Command::new("kill")
            .args([signal, &program.0.id().to_string()])
            .status();
        assert!(sent.is_ok_and(|s| s.success()));
        let status = program.0.wait().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(status.code(), Some(0), "{signal}");
    }
}
