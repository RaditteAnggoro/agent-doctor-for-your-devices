//! Reads each `crates/*/Cargo.toml` and checks the dependency boundaries from the
//! migration ADR. Plain text parsing keeps this tool free of dependencies.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Crate name -> names of its normal, build and dev dependencies.
pub type Graph = BTreeMap<String, Vec<String>>;

/// Crates that do no I/O and may only depend on other pure crates.
pub const PURE: &[&str] = &["ad-model", "ad-decision", "ad-lang"];
/// Crates on the read-only scan path. They must never reach actions, the server or the UI.
pub const SCAN_PATH: &[&str] = &[
    "ad-model",
    "ad-decision",
    "ad-lang",
    "ad-platform",
    "ad-safety",
    "ad-scan",
    "ad-features",
    "ad-report",
    "ad-session",
];
/// The only crates allowed to talk over a network: the loopback server and the UI that calls it.
pub const NETWORK_ALLOWED: &[&str] = &["ad-server", "ad-web"];
/// The plan/apply boundary (AGENTS.md, ADR 0005): the CLI, and the UI server
/// when it is started with `--enable-actions`.
pub const ACTIONS_ALLOWED: &[&str] = &["ad-cli", "ad-server"];
/// Crate names that open sockets or make HTTP requests.
pub const NETWORK_CRATES: &[&str] = &[
    "actix-web",
    "axum",
    "curl",
    "gloo-net",
    "hyper",
    "isahc",
    "reqwest",
    "rocket",
    "surf",
    "tiny_http",
    "tokio",
    "ureq",
    "warp",
];

/// Parses every crate manifest under `crates_dir`.
pub fn load(crates_dir: &Path) -> std::io::Result<Graph> {
    let mut graph = Graph::new();
    for entry in fs::read_dir(crates_dir)? {
        let manifest = entry?.path().join("Cargo.toml");
        if !manifest.is_file() {
            continue;
        }
        let text = fs::read_to_string(&manifest)?;
        let (name, deps) = parse(&text);
        if let Some(name) = name {
            graph.insert(name, deps);
        }
    }
    Ok(graph)
}

/// Extracts the package name and dependency names from one manifest.
pub fn parse(text: &str) -> (Option<String>, Vec<String>) {
    let mut section = String::new();
    let mut name = None;
    let mut deps = Vec::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = line
                .trim_matches(|c| c == '[' || c == ']')
                .trim()
                .to_owned();
            // `[dependencies.foo]` style tables name the dependency in the header.
            for table in ["dependencies.", "dev-dependencies.", "build-dependencies."] {
                if let Some(dep) = section.strip_prefix(table) {
                    deps.push(dep.trim_matches('"').to_owned());
                }
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().trim_matches('"');
        if section == "package" && key == "name" {
            name = Some(value.trim().trim_matches('"').to_owned());
        } else if is_dependency_section(&section) {
            deps.push(key.split('.').next().unwrap_or(key).to_owned());
        }
    }
    (name, deps)
}

fn is_dependency_section(section: &str) -> bool {
    let tail = section.rsplit('.').next().unwrap_or(section);
    matches!(
        tail,
        "dependencies" | "dev-dependencies" | "build-dependencies"
    )
}

/// Returns every broken boundary; empty means the workspace follows the ADR.
pub fn violations(graph: &Graph) -> Vec<String> {
    let mut out = Vec::new();
    for (krate, deps) in graph {
        for dep in deps {
            if PURE.contains(&krate.as_str())
                && dep.starts_with("ad-")
                && !PURE.contains(&dep.as_str())
            {
                out.push(format!("{krate} is pure and must not depend on {dep}"));
            }
            if SCAN_PATH.contains(&krate.as_str())
                && matches!(
                    dep.as_str(),
                    "ad-actions" | "ad-server" | "ad-web" | "ad-cli"
                )
            {
                out.push(format!(
                    "{krate} is on the read-only scan path and must not depend on {dep}"
                ));
            }
            if dep == "ad-actions" && !ACTIONS_ALLOWED.contains(&krate.as_str()) {
                out.push(format!(
                    "{krate} must not depend on ad-actions; only the plan/apply boundary may"
                ));
            }
            if NETWORK_CRATES.contains(&dep.as_str()) && !NETWORK_ALLOWED.contains(&krate.as_str())
            {
                out.push(format!("{krate} must not use the network crate {dep}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph(edges: &[(&str, &[&str])]) -> Graph {
        edges
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.iter().map(|d| (*d).to_owned()).collect()))
            .collect()
    }

    #[test]
    fn parses_inline_and_table_dependencies() {
        let text = "[package]\nname = \"ad-x\" # comment\n[dependencies]\nad-model = { path = \"../ad-model\" }\nserde.workspace = true\n[dependencies.tokio]\nversion = \"1\"\n[target.'cfg(unix)'.dependencies]\nrustix = \"1\"\n[dev-dependencies]\ntempfile = \"3\"\n";
        let (name, deps) = parse(text);
        assert_eq!(name.as_deref(), Some("ad-x"));
        assert_eq!(deps, ["ad-model", "serde", "tokio", "rustix", "tempfile"]);
    }

    #[test]
    fn flags_each_forbidden_edge() {
        let bad = graph(&[
            ("ad-model", &["ad-platform"]),
            ("ad-web", &["ad-actions"]),
            ("ad-scan", &["ad-server"]),
            ("ad-session", &["ad-actions"]),
            ("ad-features", &["reqwest"]),
        ]);
        assert_eq!(violations(&bad).len(), 6);
    }

    #[test]
    fn allows_the_planned_graph() {
        let ok = graph(&[
            ("ad-decision", &["ad-model"]),
            ("ad-server", &["ad-actions", "ad-model", "axum"]),
            ("ad-cli", &["ad-actions", "ad-server"]),
        ]);
        assert!(violations(&ok).is_empty());
    }
}
