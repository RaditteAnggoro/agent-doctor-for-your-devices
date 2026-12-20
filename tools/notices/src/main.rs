//! Writes the licence texts of every third-party package that goes into
//! `agent-doctor` and `agent-doctor-ui` for one target, for the release archive:
//!
//! ```text
//! cargo run -p notices -- x86_64-unknown-linux-musl > dist/LICENSES-DEPENDENCIES.txt
//! ```
//!
//! A package without a licence text stops the release.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::process::{Command, ExitCode};

use serde_json::Value;

/// The packages whose programs are released.
const SHIPPED: [&str; 2] = ["ad-cli", "ad-server"];

fn main() -> ExitCode {
    let Some(target) = std::env::args().nth(1) else {
        eprintln!("usage: notices <rust-target>");
        return ExitCode::from(64);
    };
    match metadata(&target).and_then(|meta| notices(&meta)) {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("notices: {why}");
            ExitCode::FAILURE
        }
    }
}

fn metadata(target: &str) -> Result<Value, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = Command::new(cargo)
        .args(["metadata", "--locked", "--format-version", "1"])
        .args(["--filter-platform", target])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .map_err(|e| format!("cargo metadata: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    serde_json::from_slice(&out.stdout).map_err(|e| format!("cargo metadata: {e}"))
}

/// Everything the shipped packages need at run time, with its licence texts.
fn notices(meta: &Value) -> Result<String, String> {
    let packages: BTreeMap<&str, &Value> = list(&meta["packages"])
        .iter()
        .map(|p| (text(&p["id"]), p))
        .collect();
    let nodes: BTreeMap<&str, &Value> = list(&meta["resolve"]["nodes"])
        .iter()
        .map(|n| (text(&n["id"]), n))
        .collect();
    let mut open: Vec<&str> = packages
        .iter()
        .filter(|(_, p)| p["source"].is_null() && SHIPPED.contains(&text(&p["name"])))
        .map(|(id, _)| *id)
        .collect();
    if open.len() != SHIPPED.len() {
        return Err("the shipped packages were not found".into());
    }
    let mut needed = BTreeSet::new();
    while let Some(id) = open.pop() {
        if !needed.insert(id) {
            continue;
        }
        let node = nodes.get(id).ok_or_else(|| format!("{id} has no node"))?;
        // A null kind is a normal dependency; "dev" and "build" are not shipped.
        let normal = |dep: &&Value| list(&dep["dep_kinds"]).iter().any(|k| k["kind"].is_null());
        open.extend(
            list(&node["deps"])
                .iter()
                .filter(normal)
                .map(|d| text(&d["pkg"])),
        );
    }
    let mut out = String::from(
        "Licences of the third-party Rust packages in agent-doctor and agent-doctor-ui.\n",
    );
    let mut third_party: Vec<&Value> = needed
        .iter()
        .filter_map(|id| packages.get(id).copied())
        .filter(|p| !p["source"].is_null())
        .collect();
    third_party.sort_by_key(|p| (text(&p["name"]), text(&p["version"])));
    for package in third_party {
        let name = format!("{} {}", text(&package["name"]), text(&package["version"]));
        let folder = Path::new(text(&package["manifest_path"])).parent();
        let texts = match folder {
            Some(folder) => licences(folder).map_err(|e| format!("{name}: {e}"))?,
            None => BTreeMap::new(),
        };
        // A copyright or notice file alone does not say what is allowed.
        if !texts.keys().any(|file| is_licence(file)) {
            return Err(format!("{name} has no licence text"));
        }
        let (licence, home) = (text(&package["license"]), text(&package["repository"]));
        let _ = write!(out, "\n{}\n{name}\n{licence}\n{home}\n", "=".repeat(78));
        for (file, body) in texts {
            let _ = write!(out, "\n--- {file}\n\n{}\n", body.trim_end());
        }
    }
    Ok(out)
}

fn is_licence(file: &str) -> bool {
    let file = file.to_lowercase();
    ["license", "licence", "copying", "unlicense"]
        .iter()
        .any(|name| file.starts_with(name))
}

/// The licence, copyright and notice files in a package's folder, by name.
fn licences(folder: &Path) -> std::io::Result<BTreeMap<String, String>> {
    let mut texts = BTreeMap::new();
    for entry in std::fs::read_dir(folder)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let lower = name.to_lowercase();
        let wanted =
            is_licence(&name) || lower.starts_with("copyright") || lower.starts_with("notice");
        if wanted && entry.file_type()?.is_file() {
            let body = std::fs::read_to_string(entry.path())?.replace("\r\n", "\n");
            if !body.trim().is_empty() {
                texts.insert(name, body);
            }
        }
    }
    Ok(texts)
}

fn list(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host() -> String {
        let out = Command::new("rustc").arg("-vV").output();
        let out = out.map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
        let host = out.unwrap_or_default();
        let host = host.lines().find_map(|l| l.strip_prefix("host: "));
        host.unwrap_or_default().to_owned()
    }

    #[test]
    fn every_shipped_package_has_its_licence() {
        let meta = metadata(&host()).unwrap_or_else(|e| panic!("{e}"));
        let text = notices(&meta).unwrap_or_else(|e| panic!("{e}"));
        for name in ["axum ", "cap-std ", "serde_json ", "sha2 ", "tokio "] {
            assert!(text.contains(&format!("\n{name}")), "{name}");
        }
        assert!(
            !text.contains("\nad-"),
            "our own packages are not third party"
        );
    }

    #[test]
    fn a_package_without_a_licence_stops_the_release() {
        let mut meta = metadata(&host()).unwrap_or_else(|e| panic!("{e}"));
        for package in meta["packages"].as_array_mut().into_iter().flatten() {
            if package["name"] == "sha2" {
                // A folder that has no licence file.
                let source = concat!(env!("CARGO_MANIFEST_DIR"), "/src/Cargo.toml");
                package["manifest_path"] = source.into();
            }
        }
        let refused = notices(&meta).err().unwrap_or_default();
        assert!(refused.starts_with("sha2 ") && refused.contains("no licence"));
        assert!(licences(Path::new("/does-not-exist")).is_err());
        assert!(is_licence("LICENSE-MIT") && !is_licence("NOTICE") && !is_licence("COPYRIGHT"));
    }
}
