//! `agent-doctor-ui`: scan a folder in the browser and see what could be deleted.
//! Scans only read. With `--enable-actions` the files the user picks and confirms
//! move to the Trash (ADR 0009). Without that flag it changes no file, app,
//! setting or process.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;

const HELP: &str = "\
agent-doctor-ui: find old and duplicate files in your browser

Usage: agent-doctor-ui [--data-dir PATH] [--port N] [--no-open] [--enable-actions]

  --data-dir PATH  session folder (default: the Go CLI's session folder)
  --port N         loopback port (default: 7878, or a free port if it is taken)
  --no-open        only print the link; do not open the browser
  --enable-actions experimental, macOS only: also delete the files you pick, after
                   you confirm the list. They go to the Trash. The browser is
                   not opened for you, so the sign-in link stays in this
                   terminal.

The server listens on 127.0.0.1 only, opens your browser with a one-time
sign-in link and prints the same link. A scan reads only the folder you choose
in the page and saves its report as a private session. Without
--enable-actions nothing changes any file, app, setting or process. Nothing is ever deleted permanently. Press Ctrl+C to stop.
";

fn main() -> ExitCode {
    let interrupt = match ad_platform::Interrupt::listen() {
        Ok(interrupt) => interrupt,
        Err(e) => return fail(&format!("cannot handle Ctrl+C: {e}")),
    };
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
        "scans only read; files move to the Trash only after you confirm"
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
    match ui.serve_until(&interrupt) {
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
