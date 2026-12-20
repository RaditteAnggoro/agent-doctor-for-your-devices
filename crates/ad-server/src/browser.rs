//! Hands the one-time launch link to the desktop's default browser.
//!
//! The link is passed as a single argument to the platform's own opener
//! (`/usr/bin/open`, `xdg-open`, `rundll32 url.dll`), never through a shell. The
//! opener runs as the same user for a moment, so the token is briefly visible in
//! that user's process list; the token works once, and a stolen first use shows
//! up as "already used" in the real browser. `--no-open` avoids this on shared
//! machines.

use std::io;
use std::process::{Command, Stdio};

/// The command that opens `url` in the default browser, or `None` where there is
/// no desktop session to open it in (for example over SSH on Linux).
pub fn opener(url: &str) -> Option<Command> {
    platform_opener(url)
}

#[cfg(target_os = "macos")]
fn platform_opener(url: &str) -> Option<Command> {
    let mut command = Command::new("/usr/bin/open");
    command.arg(url);
    Some(command)
}

#[cfg(windows)]
fn platform_opener(url: &str) -> Option<Command> {
    let root = std::env::var_os("SystemRoot")?;
    let mut program = std::path::PathBuf::from(root);
    program.push("System32");
    program.push("rundll32.exe");
    let mut command = Command::new(program);
    command.arg("url.dll,FileProtocolHandler").arg(url);
    Some(command)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn platform_opener(url: &str) -> Option<Command> {
    let set = |name: &str| std::env::var_os(name).is_some_and(|v| !v.is_empty());
    if !set("DISPLAY") && !set("WAYLAND_DISPLAY") {
        return None;
    }
    let mut command = Command::new("xdg-open");
    command.arg(url);
    Some(command)
}

#[cfg(not(any(unix, windows)))]
fn platform_opener(_url: &str) -> Option<Command> {
    None
}

/// Starts the opener for `url` without waiting for the browser.
pub fn open_browser(url: &str) -> io::Result<()> {
    let mut command = opener(url).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "no desktop browser is available here",
        )
    })?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    // Reap the short-lived opener so it does not linger as a zombie.
    std::thread::spawn(move || child.wait());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::opener;

    #[test]
    fn link_is_one_untouched_argument() {
        let url = "http://127.0.0.1:7878/auth?t=abc&x=1 \"$(id)\"";
        let Some(command) = opener(url) else {
            return; // no desktop here (headless Linux CI)
        };
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(args.last().and_then(|a| a.to_str()), Some(url));
        let program = std::path::Path::new(command.get_program());
        assert!(
            !program.ends_with("sh") && !program.ends_with("cmd.exe"),
            "{program:?}"
        );
        #[cfg(target_os = "macos")]
        assert_eq!(program, std::path::Path::new("/usr/bin/open"));
    }
}
