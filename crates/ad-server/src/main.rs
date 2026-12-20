//! `agent-doctor-ui`: browser view of saved Agent Doctor sessions that can also
//! start a read-only scan of a folder the user chooses (stage U1) and record
//! review decisions (stage U2, ADR 0005). With `--enable-actions` it can also
//! save action plans (stage U3) and move the one file of an approved plan to the
//! Trash (stage U4). Without that flag it changes no file, app, setting or process.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;

const HELP: &str = "\
agent-doctor-ui: scan folders and review Agent Doctor sessions in your browser

Usage: agent-doctor-ui [--data-dir PATH] [--port N] [--no-open] [--enable-actions]

  --data-dir PATH  session folder (default: the Go CLI's session folder)
  --port N         loopback port (default: 7878, or a free port if it is taken)
  --no-open        only print the link; do not open the browser
  --enable-actions experimental, macOS only: also prepare a plan to move one exact
                   file to Trash, and carry it out after you approve that plan.
                   The browser is not opened for you, so the sign-in link stays
                   in this terminal.

The server listens on 127.0.0.1 only, opens your browser with a one-time
sign-in link and prints the same link. A scan reads only the folder you choose
in the page and saves its report as a private session; review decisions are
saved in that session. Without --enable-actions nothing changes any file, app,
setting or process. Nothing is ever deleted permanently. Press Ctrl+C to stop.
";

fn main() -> ExitCode {
    let mut data_dir: Option<PathBuf> = None;
    let mut port: Option<u16> = None;
    let mut open = true;
    let mut actions = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" | "-help" | "help" => {
                print!("{HELP}");
                return ExitCode::SUCCESS;
            }
            "--data-dir" | "-data-dir" => match args.next() {
                Some(value) => data_dir = Some(PathBuf::from(value)),
                None => return usage("flag needs an argument: --data-dir"),
            },
            "--port" | "-port" => match args.next().map(|v| v.parse::<u16>()) {
                Some(Ok(value)) => port = Some(value),
                _ => return usage("--port needs a number from 0 to 65535"),
            },
            "--no-open" | "-no-open" => open = false,
            "--enable-actions" | "-enable-actions" => actions = true,
            other => return usage(&format!("unknown argument: {other}")),
        }
    }
    if actions {
        if let Err(e) = ad_actions::native_trash() {
            eprintln!("agent-doctor-ui: {e}");
            return ExitCode::from(3);
        }
        // Another process could read the link from the opener's arguments.
        open = false;
    }
    let dir = match data_dir.map_or_else(ad_session::default_dir, Ok) {
        Ok(dir) => dir,
        Err(e) => return fail(&e.to_string()),
    };
    let store = ad_session::SessionStore::new(dir);
    let addr = |p| SocketAddr::from((Ipv4Addr::LOCALHOST, p));
    let bound = match port {
        Some(p) => ad_server::bind(addr(p), store).map(|ui| (ui, false)),
        None => ad_server::bind_or_any(addr(ad_server::DEFAULT_PORT), store),
    };
    let (mut ui, fell_back) = match bound {
        Ok(bound) => bound,
        Err(e) => return fail(&e.to_string()),
    };
    if actions {
        ui = ui.enable_actions();
    }
    let home = ui
        .local_addr()
        .map(|a| format!("http://{a}/"))
        .unwrap_or_default();
    let scope = if actions {
        "scans only read; a file moves to Trash only after you approve its plan"
    } else {
        "scans only read; nothing is deleted"
    };
    println!("Agent Doctor UI is running at {home} ({scope})");
    if fell_back {
        println!(
            "  Port {} was busy (another agent-doctor-ui may still be running), so a free port is used.",
            ad_server::DEFAULT_PORT
        );
    }
    let opened = open && ad_server::open_browser(ui.launch_url()).is_ok();
    if opened {
        println!("Your browser is opening and signing you in.");
        println!("If it did not open, use this one-time link instead:");
    } else {
        println!("Open this one-time link in your browser:");
    }
    println!("  {}", ui.launch_url());
    println!("After signing in, {home} keeps working in that browser until you stop the server.");
    println!("Press Ctrl+C to stop.");
    match ui.serve() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&e.to_string()),
    }
}

fn usage(message: &str) -> ExitCode {
    eprintln!("agent-doctor-ui: {message}\n\n{HELP}");
    ExitCode::from(64)
}

fn fail(message: &str) -> ExitCode {
    eprintln!("agent-doctor-ui: {message}");
    ExitCode::from(1)
}
