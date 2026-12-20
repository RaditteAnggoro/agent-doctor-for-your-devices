//! Linux package managers and the Windows uninstall registry.

use ad_model::FeatureResult;
use ad_scan::Cancel;
use serde::Deserialize;

use super::{App, MAX_APPS, NOT_MEASURED, text};
use crate::{Runner, json_rows};

type Parse = fn(&str) -> Vec<App>;

/// Go's `linuxApps`. `has_tool` says whether a trusted system tool exists.
pub(super) fn linux(
    cancel: &Cancel,
    r: &mut FeatureResult,
    run: Runner<'_>,
    has_tool: &dyn Fn(&str) -> bool,
) -> Vec<App> {
    let probes: [(&str, &[&str], Parse); 4] = [
        (
            "dpkg-query",
            &[
                "-W",
                "-f=${binary:Package}\t${Version}\t${db:Status-Abbrev}\t${Installed-Size}\n",
            ],
            dpkg,
        ),
        (
            "rpm",
            &["-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{SIZE}\n"],
            rpm,
        ),
        ("pacman", &["-Q"], pacman),
        (
            "flatpak",
            &[
                "list",
                "--app",
                "--columns=application,version,installation",
            ],
            flatpak,
        ),
    ];
    let mut apps = Vec::new();
    let mut found = false;
    for (name, args, parse) in probes {
        if cancel.is_done() {
            break;
        }
        if !has_tool(name) {
            continue;
        }
        found = true;
        let Ok(out) = text(run(cancel, name, args)) else {
            r.errors.push(format!(
                "{name} metadata probe failed or exceeded its budget."
            ));
            continue;
        };
        apps.extend(parse(&out));
        if apps.len() >= MAX_APPS {
            break;
        }
    }
    if !found {
        r.support = "UNSUPPORTED".into();
        r.coverage.status = "UNSUPPORTED".into();
        r.warnings
            .push("No supported installed-package metadata tool found.".into());
    }
    r.warnings.push("Linux inventory supports available dpkg/rpm/pacman/Flatpak metadata; Snap, AppImage and manual installs are not inventoried. Package records are not all standalone apps.".into());
    apps
}

fn records(out: &str, parse: impl Fn(&str) -> Option<App>) -> Vec<App> {
    out.split('\n').filter_map(parse).take(MAX_APPS).collect()
}

/// Kibibytes as bytes, within Go's `0 <= n < 1<<50`.
fn kib(n: i64) -> Option<i64> {
    (0..1 << 50).contains(&n).then(|| n * 1024)
}

pub(super) fn dpkg(out: &str) -> Vec<App> {
    records(out, |line| {
        let f: Vec<&str> = line.split('\t').collect();
        let [name, version, status, size] = f[..] else {
            return None;
        };
        status.starts_with("ii").then(|| App {
            name: name.into(),
            version: version.into(),
            source: "dpkg",
            size: size.parse().ok().and_then(kib),
            size_method: "package metadata Installed-Size, KiB (logical estimate)",
            ..App::default()
        })
    })
}

pub(super) fn rpm(out: &str) -> Vec<App> {
    records(out, |line| {
        let f: Vec<&str> = line.split('\t').collect();
        let [name, version, size] = f[..] else {
            return None;
        };
        Some(App {
            name: name.into(),
            version: version.into(),
            source: "rpm",
            size: size.parse().ok().filter(|n: &i64| *n >= 0),
            size_method: "RPM SIZE metadata, bytes (logical estimate)",
            ..App::default()
        })
    })
}

pub(super) fn pacman(out: &str) -> Vec<App> {
    records(out, |line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        let [name, version] = f[..] else { return None };
        Some(App {
            name: name.into(),
            version: version.into(),
            source: "pacman",
            size_method: NOT_MEASURED,
            ..App::default()
        })
    })
}

pub(super) fn flatpak(out: &str) -> Vec<App> {
    records(out, |line| {
        let mut f = line.split('\t');
        let (name, version) = (f.next()?, f.next()?);
        Some(App {
            name: name.into(),
            version: version.into(),
            source: "Flatpak",
            size_method: NOT_MEASURED,
            ..App::default()
        })
    })
}

/// Registry uninstall entries are read as metadata. `UninstallString` is
/// deliberately not requested, displayed, interpreted or executed, and
/// `Win32_Product` is not used.
const REGISTRY_SCRIPT: &str = r"$ErrorActionPreference='Stop'; $paths=@('HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'); @(foreach ($p in $paths) { Get-ItemProperty -Path $p -ErrorAction SilentlyContinue | Where-Object {$_.DisplayName} | Select-Object DisplayName,DisplayVersion,InstallLocation,EstimatedSize }) | ConvertTo-Json -Compress";

/// Go's `windowsApps`.
pub(super) fn windows(cancel: &Cancel, r: &mut FeatureResult, run: Runner<'_>) -> Vec<App> {
    let Ok(out) = text(run(
        cancel,
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", REGISTRY_SCRIPT],
    )) else {
        r.errors
            .push("Windows registry metadata probe failed or exceeded its budget.".into());
        return Vec::new();
    };
    let apps = registry(&out).unwrap_or_else(|_| {
        r.errors
            .push("Windows registry metadata could not be parsed.".into());
        Vec::new()
    });
    r.warnings.push("Windows inventory contains standard HKCU/HKLM uninstall metadata only; Store apps, portable apps, missing entries and registry duplicates may be absent or ambiguous.".into());
    apps
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Row {
    display_name: Option<String>,
    display_version: Option<String>,
    install_location: Option<String>,
    estimated_size: Option<i64>,
}

pub(super) fn registry(out: &str) -> Result<Vec<App>, serde_json::Error> {
    let rows: Vec<Row> = json_rows(out)?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let name = row.display_name.filter(|n| !n.is_empty())?;
            let size = row.estimated_size.and_then(kib);
            Some(App {
                name,
                version: row.display_version.unwrap_or_default(),
                location: row.install_location.unwrap_or_default(),
                source: "Windows registry uninstall metadata",
                size,
                size_method: if size.is_some() {
                    "registry EstimatedSize KiB (vendor estimate)"
                } else {
                    NOT_MEASURED
                },
                ..App::default()
            })
        })
        .take(MAX_APPS)
        .collect())
}
