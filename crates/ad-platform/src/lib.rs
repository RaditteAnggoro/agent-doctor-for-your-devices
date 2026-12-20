//! Bounded native commands with trusted executable paths and fixed argument
//! arrays, and filesystem capacity.
//!
//! Ported in Phases 3-5 from `internal/platforms`.
//! UI stage U1 ported the probe helpers and environment detection
//! (`internal/core/discovery`); Phase 4 adds cancellation and disk capacity.

mod interrupt;

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ad_model::{Environment, List};

pub use interrupt::{Hold, Interrupt};

/// Go's `MaxProbeBytes`.
pub const MAX_PROBE_BYTES: u64 = 4 << 20;
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);

/// Go's `platforms.Tool`: a system executable from a fixed set of folders, never
/// the current directory or arbitrary `PATH` entries.
pub fn tool(name: &str) -> Option<PathBuf> {
    if name.contains(['/', '\\']) {
        return None;
    }
    if cfg!(windows) {
        let root = std::env::var_os("SystemRoot")
            .filter(|v| !v.is_empty())
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        if name == "powershell" {
            let path = root
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe");
            return regular(&path).then_some(path);
        }
        return None;
    }
    ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|path| regular(path))
}

fn regular(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file())
}

/// [`run_until`] that nothing cancels.
pub fn run(name: &str, args: &[&str]) -> io::Result<Vec<u8>> {
    run_until(name, args, &|| false)
}

/// Go's `platforms.Run`: no shell, `LC_ALL=C`, stderr discarded (it may hold
/// private details), stdout capped at [`MAX_PROBE_BYTES`], killed after 4 s or as
/// soon as `stop` says so. Error texts match Go's, since a report may quote them.
pub fn run_until(name: &str, args: &[&str], stop: &dyn Fn() -> bool) -> io::Result<Vec<u8>> {
    run_for(name, args, PROBE_TIMEOUT, stop)
}

/// [`run_until`] with its own time limit instead of 4 s.
pub fn run_for(
    name: &str,
    args: &[&str],
    limit: Duration,
    stop: &dyn Fn() -> bool,
) -> io::Result<Vec<u8>> {
    let path = tool(name).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "executable file not found in $PATH",
        )
    })?;
    if stop() {
        return Err(stopped());
    }
    let mut command = Command::new(path);
    // In a group of its own, so Ctrl+C in the terminal reaches only this program,
    // which then decides: a half-done move to the Trash must not be cut off.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let mut child = command
        .args(args)
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdout = child.stdout.take();
    let (send, output) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let read = match stdout {
            Some(stdout) => stdout.take(MAX_PROBE_BYTES + 1).read_to_end(&mut out),
            None => Ok(0),
        };
        let _ = send.send(read.map(|_| out));
    });
    let deadline = Instant::now() + limit;
    // Most probes end within a few milliseconds and some run once per app, so
    // the wait starts short and grows.
    let mut pause = Duration::from_millis(1);
    let status = loop {
        let failed = match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline || stop() => stopped(),
            Ok(None) => {
                std::thread::sleep(pause);
                pause = (pause * 2).min(Duration::from_millis(10));
                continue;
            }
            Err(e) => e,
        };
        let _ = child.kill();
        let _ = child.wait();
        return Err(failed);
    };
    // Something the program started may still hold its output open: do not wait
    // for that past the limit.
    let left = deadline.saturating_duration_since(Instant::now());
    let out = output.recv_timeout(left).map_err(|_| stopped())??;
    if out.len() as u64 > MAX_PROBE_BYTES {
        return Err(io::Error::other("native metadata output exceeded limit"));
    }
    if !status.success() {
        return Err(io::Error::other(status.to_string()));
    }
    Ok(out)
}

/// Go's `context.DeadlineExceeded` text.
fn stopped() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "context deadline exceeded")
}

/// Go's `platforms.Disk`: total and available bytes of the filesystem holding
/// `path`, not of a whole disk. Both unknown where the platform has no adapter
/// (Windows), as in Go.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn disk(path: &Path) -> (Option<i64>, Option<i64>) {
    let Ok(stat) = rustix::fs::statfs(path) else {
        return (None, None);
    };
    let block = i128::from(stat.f_bsize);
    let bytes = |blocks: i128| i64::try_from(blocks * block).ok();
    (
        bytes(i128::from(stat.f_blocks)),
        bytes(i128::from(stat.f_bavail)),
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn disk(_path: &Path) -> (Option<i64>, Option<i64>) {
    (None, None)
}

/// Go's `os.UserHomeDir`: `$HOME`, or `%USERPROFILE%` on Windows.
pub fn home() -> Option<PathBuf> {
    let name = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Go's `platforms.ReadSmall`.
pub fn read_small(path: &str, limit: u64) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    std::fs::File::open(path)?
        .take(limit + 1)
        .read_to_end(&mut out)?;
    if out.len() as u64 > limit {
        return Err(io::Error::other("native metadata output exceeded limit"));
    }
    Ok(out)
}

/// Go's `runtime.GOOS` for this build.
pub fn go_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

/// Go's `runtime.GOARCH` for this build.
pub fn go_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        "x86" => "386",
        "powerpc64" => "ppc64",
        other => other,
    }
}

/// Facts gathered by [`detect`]; split out so the rules are testable.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub os: String,
    pub arch: String,
    pub version: String,
    pub release: String,
    pub cgroup: String,
    pub wsl: bool,
    pub chrome: bool,
    pub container: bool,
    pub remote: bool,
}

/// Go's `discovery.detect`: which environment this is, and what it cannot see.
pub fn classify(f: &Facts) -> Environment {
    let mut e = Environment {
        os: f.os.clone(),
        host_os: f.os.clone(),
        architecture: f.arch.clone(),
        kind: "native".into(),
        remote: f.remote,
        os_version: f.version.clone(),
        // Go starts with empty lists, not null ones.
        tools: List::empty(),
        limitations: List::empty(),
    };
    let linux = f.os == "linux";
    if linux && (f.wsl || f.version.to_lowercase().contains("microsoft")) {
        e.kind = "wsl".into();
        e.host_os = "windows".into();
        e.limitations.push("Linux subsystem only; native Windows is not inspected and /mnt drives are excluded by default.".into());
    } else if linux && f.chrome {
        e.kind = "crostini".into();
        e.host_os = "chromeos".into();
        e.limitations.push("Linux container and explicitly shared folders only; no ChromeOS host, Android apps or host startup/performance visibility.".into());
    } else if f.container
        || ["docker", "kubepods", "containerd"]
            .iter()
            .any(|k| f.cgroup.contains(k))
    {
        e.kind = "container".into();
        e.host_os = "unknown".into();
        e.limitations.push(
            "Container namespace only; underlying host OS and host metrics are unknown.".into(),
        );
    }
    if f.remote {
        if e.kind == "native" {
            e.kind = "remote".into();
        }
        e.limitations.push(
            "SSH/remote execution detected; this environment may not be the device in front of the user."
                .into(),
        );
    }
    if linux
        && let Some(name) = f
            .release
            .split('\n')
            .find_map(|line| line.strip_prefix("PRETTY_NAME="))
    {
        e.os_version = name.trim_matches('"').to_owned();
    }
    e
}

/// Go's `discovery.Detect`.
pub fn detect() -> Environment {
    let read = |p: &str| {
        read_small(p, 64 << 10)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default()
    };
    let exists = |p: &str| Path::new(p).exists();
    let env_set = |name: &str| std::env::var_os(name).is_some_and(|v| !v.is_empty());
    let mut f = Facts {
        os: go_os().into(),
        arch: go_arch().into(),
        version: "unknown".into(),
        remote: env_set("SSH_CONNECTION") || env_set("SSH_TTY"),
        ..Facts::default()
    };
    match f.os.as_str() {
        "linux" => {
            f.version = read("/proc/sys/kernel/osrelease");
            f.release = read("/etc/os-release");
            f.cgroup = read("/proc/1/cgroup");
            f.wsl = env_set("WSL_INTEROP") || env_set("WSL_DISTRO_NAME");
            f.chrome = exists("/dev/.cros_milestone")
                || read("/run/host/os-release").contains("Chrome OS");
            f.container = exists("/.dockerenv")
                || exists("/run/.containerenv")
                || env_set("container")
                || !read("/run/systemd/container").trim().is_empty();
        }
        "darwin" => {
            if let Ok(out) = run("sw_vers", &["-productVersion"]) {
                f.version = String::from_utf8_lossy(&out).trim().to_owned();
            }
        }
        "windows" => {
            if let Ok(out) = run(
                "powershell",
                &[
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "[System.Environment]::OSVersion.Version.ToString()",
                ],
            ) {
                f.version = String::from_utf8_lossy(&out).trim().to_owned();
            }
        }
        _ => {}
    }
    let mut e = classify(&f);
    for name in [
        "ps",
        "sysctl",
        "vm_stat",
        "dpkg-query",
        "rpm",
        "pacman",
        "flatpak",
        "snap",
        "systemctl",
        "powershell",
    ] {
        if tool(name).is_some() {
            e.tools.push(name.into());
        }
    }
    e
}

/// The local time zone's abbreviation, like Go's `time.Now().Zone()` name, read
/// with `date +%Z`. `UTC` when it cannot be read (and on Windows).
pub fn zone_abbreviation() -> String {
    run("date", &["+%Z"])
        .ok()
        .map(|out| String::from_utf8_lossy(&out).trim().to_owned())
        .filter(|zone| !zone.is_empty() && zone.len() <= 64 && !zone.contains(char::is_control))
        .unwrap_or_else(|| "UTC".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A background process that keeps the output open does not outlast the limit.
    #[cfg(unix)]
    #[test]
    fn a_held_output_does_not_outlast_the_limit() {
        let start = Instant::now();
        let limit = Duration::from_millis(500);
        let out = run_for("sh", &["-c", "sleep 5 & echo done"], limit, &|| false);
        assert!(out.is_err_and(|e| e.kind() == io::ErrorKind::TimedOut));
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    /// Ctrl+C in a terminal goes to every program of one group.
    #[cfg(unix)]
    #[test]
    fn programs_run_in_a_group_of_their_own() {
        let out = run("ps", &["-axo", "ppid=,pid=,pgid="]).unwrap_or_else(|e| panic!("{e}"));
        let out = String::from_utf8_lossy(&out).into_owned();
        let own = std::process::id().to_string();
        let mut children = out
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .filter(|row| row.first() == Some(&own.as_str()))
            .peekable();
        assert!(children.peek().is_some());
        assert!(children.all(|row| row[1] == row[2]), "{out}");
    }

    fn facts(os: &str) -> Facts {
        Facts {
            os: os.into(),
            arch: "amd64".into(),
            version: "1".into(),
            ..Facts::default()
        }
    }

    #[test]
    fn classifies_like_go_discovery() {
        let native = classify(&facts("darwin"));
        assert_eq!(
            (native.kind.as_str(), native.host_os.as_str()),
            ("native", "darwin")
        );
        assert!(native.limitations.is_empty());

        let mut wsl = facts("linux");
        wsl.version = "5.15.0-microsoft-standard-WSL2".into();
        let wsl = classify(&wsl);
        assert_eq!(
            (wsl.kind.as_str(), wsl.host_os.as_str()),
            ("wsl", "windows")
        );

        let mut docker = facts("linux");
        docker.cgroup = "0::/docker/abc".into();
        assert_eq!(classify(&docker).kind, "container");

        let mut crostini = facts("linux");
        crostini.chrome = true;
        crostini.container = true;
        let crostini = classify(&crostini);
        assert_eq!(
            (crostini.kind.as_str(), crostini.host_os.as_str()),
            ("crostini", "chromeos")
        );

        let mut container = facts("linux");
        container.container = true;
        let container = classify(&container);
        assert_eq!(
            (container.kind.as_str(), container.host_os.as_str()),
            ("container", "unknown")
        );

        let mut remote = facts("darwin");
        remote.remote = true;
        let remote = classify(&remote);
        assert_eq!(remote.kind, "remote");
        assert_eq!(remote.limitations.len(), 1);

        let mut pretty = facts("linux");
        pretty.release = "NAME=x\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n".into();
        assert_eq!(classify(&pretty).os_version, "Ubuntu 24.04 LTS");
    }

    #[test]
    fn output_and_small_files_are_bounded() {
        let path = std::env::temp_dir().join(format!("ad-platform-small-{}", std::process::id()));
        assert!(std::fs::write(&path, "123456").is_ok());
        let name = path.to_string_lossy().into_owned();
        let (fits, over) = (read_small(&name, 6), read_small(&name, 5));
        let _ = std::fs::remove_file(&path);
        assert_eq!(fits.ok(), Some(b"123456".to_vec()));
        assert!(over.is_err_and(|e| e.to_string().contains("exceeded limit")));
        #[cfg(unix)]
        {
            let bytes = |n: u64| run("head", &["-c", &n.to_string(), "/dev/zero"]);
            let full = bytes(MAX_PROBE_BYTES).map(|out| out.len() as u64);
            assert_eq!(full.ok(), Some(MAX_PROBE_BYTES));
            let over = bytes(MAX_PROBE_BYTES + 1);
            assert!(over.is_err_and(|e| e.to_string().contains("exceeded limit")));
        }
    }

    #[test]
    fn tools_never_come_from_relative_or_slashed_names() {
        assert!(tool("../sh").is_none());
        assert!(tool("bin/sh").is_none() && tool("/bin/sh").is_none());
        assert!(tool(r"..\powershell").is_none());
        assert!(tool("no-such-tool-xyz").is_none());
        assert!(run("no-such-tool-xyz", &[]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_stopped_probe_is_killed_and_reported() {
        let started = Instant::now();
        let stop = || started.elapsed() > Duration::from_millis(50);
        let err = run_until("sleep", &["3"], &stop).err();
        assert_eq!(err.map(|e| e.kind()), Some(io::ErrorKind::TimedOut));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn disk_capacity_is_measured_or_unknown() {
        let (total, available) = disk(&std::env::temp_dir());
        if cfg!(any(target_os = "linux", target_os = "macos")) {
            assert!(total.is_some_and(|t| t > 0));
            assert!(available.is_some_and(|a| a >= 0 && Some(a) <= total));
            assert_eq!(disk(Path::new("/no/such/folder")), (None, None));
        } else {
            assert_eq!((total, available), (None, None));
        }
    }

    #[cfg(unix)]
    #[test]
    fn runs_fixed_arguments_without_a_shell() -> io::Result<()> {
        // `echo` gets the text as one argument; a shell would expand it.
        // A busy CI machine once needed more than the usual 4 s to start it.
        let limit = Duration::from_secs(60);
        let out = run_for("echo", &["$(id) ; *"], limit, &|| false)?;
        assert_eq!(out, b"$(id) ; *\n");
        Ok(())
    }
}
