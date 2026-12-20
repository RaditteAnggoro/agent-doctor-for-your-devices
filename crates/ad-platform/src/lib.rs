//! Bounded native metadata probes with trusted executable paths and fixed
//! argument arrays, filesystem capacity and the native Trash backend.
//!
//! Ported in Phases 3-5 from `internal/platforms` and `internal/core/actions/native.go`.
//! UI stage U1 ports the probe helpers and environment detection
//! (`internal/core/discovery`).

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ad_model::{Environment, List};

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

/// Go's `platforms.Run`: no shell, `LC_ALL=C`, stderr discarded (it may hold
/// private details), stdout capped at [`MAX_PROBE_BYTES`], killed after 4 s.
pub fn run(name: &str, args: &[&str]) -> io::Result<Vec<u8>> {
    let path = tool(name).ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
    let mut child = Command::new(path)
        .args(args)
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdout = child.stdout.take();
    let reader = std::thread::spawn(move || -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        if let Some(stdout) = stdout {
            stdout.take(MAX_PROBE_BYTES + 1).read_to_end(&mut out)?;
        }
        Ok(out)
    });
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(io::ErrorKind::TimedOut, "probe timed out"));
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let out = reader
        .join()
        .map_err(|_| io::Error::other("probe reader failed"))??;
    if out.len() as u64 > MAX_PROBE_BYTES {
        return Err(io::Error::other("native metadata output exceeded limit"));
    }
    if !status.success() {
        return Err(io::Error::other(format!("probe exited with {status}")));
    }
    Ok(out)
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
        tools: List::default(),
        limitations: List::default(),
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
    fn tools_never_come_from_relative_or_slashed_names() {
        assert!(tool("../sh").is_none());
        assert!(tool("bin/sh").is_none());
        assert!(tool("no-such-tool-xyz").is_none());
        assert!(run("no-such-tool-xyz", &[]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn runs_fixed_arguments_without_a_shell() -> io::Result<()> {
        // `echo` gets the text as one argument; a shell would expand it.
        let out = run("echo", &["$(id) ; *"])?;
        assert_eq!(out, b"$(id) ; *\n");
        Ok(())
    }
}
