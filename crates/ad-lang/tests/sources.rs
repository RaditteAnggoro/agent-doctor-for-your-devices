//! Every sentence the collectors, plans and sessions can write must have an
//! Indonesian version. Reads the sources, so a new message cannot be forgotten.

use std::fs;
use std::path::{Path, PathBuf};

use ad_lang::Lang;

/// Literals with a space that no reader sees as a sentence of their own, by start.
const NOT_SENTENCES: &[&str] = &[
    "$ErrorActionPreference",
    "use framework ",
    "/time machine/",
    "Agent Doctor For Your Devices",
    "Mach Virtual Memory Statistics: ",
    "Pages free",
    "Pages occupied by compressor",
    "Chrome OS",
    "Library/Application Support",
    "system extensions",
    "SHA-256: {}",
    "{} {}: {}",
    " (os error ",
];

/// String literals of the code before its test module, with `{name:…}` as `{}`.
fn literals(source: &str) -> Vec<String> {
    let code = source.split("#[cfg(test)]").next().unwrap_or_default();
    let chars: Vec<char> = code.chars().collect();
    let starts = |at: usize, text: &str| {
        text.chars()
            .enumerate()
            .all(|(i, c)| chars.get(at + i) == Some(&c))
    };
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if starts(i, "//") {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if chars[i] == '\'' {
            // A char literal, or a lifetime.
            i += match (chars.get(i + 1), chars.get(i + 2)) {
                (Some('\\'), _) => chars[i + 3..]
                    .iter()
                    .position(|c| *c == '\'')
                    .map_or(1, |n| n + 4),
                (_, Some('\'')) => 3,
                _ => 1,
            };
        } else if chars[i] == '"' {
            let hashes = chars[..i].iter().rev().take_while(|c| **c == '#').count();
            let raw = i > hashes && chars[i - hashes - 1] == 'r';
            let end = format!("\"{}", "#".repeat(if raw { hashes } else { 0 }));
            let mut text = String::new();
            i += 1;
            while i < chars.len() && !starts(i, &end) {
                if chars[i] == '\\' && !raw {
                    i += 1;
                    if chars.get(i) == Some(&'\n') {
                        while chars.get(i).is_some_and(|c| c.is_whitespace()) {
                            i += 1;
                        }
                        continue;
                    }
                }
                text.push(chars[i]);
                i += 1;
            }
            out.push(holes(&text));
        }
        i += 1;
    }
    out
}

fn holes(text: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for c in text.chars() {
        match c {
            '{' => {
                inside = true;
                out.push_str("{}");
            }
            '}' => inside = false,
            c if !inside => out.push(c),
            _ => {}
        }
    }
    out
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    for entry in entries {
        let path = entry.unwrap_or_else(|e| panic!("{e}")).path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs")
            && !path.ends_with("tests.rs")
            && !path.ends_with("test_dir.rs")
        {
            out.push(path);
        }
    }
}

#[test]
fn every_sentence_has_an_indonesian_version() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for name in [
        "ad-actions",
        "ad-decision",
        "ad-features",
        "ad-platform",
        "ad-safety",
        "ad-scan",
        "ad-session",
    ] {
        sources(&crates.join(name).join("src"), &mut files);
    }
    let mut checked = 0;
    let mut missing = Vec::new();
    for file in &files {
        let source = fs::read_to_string(file).unwrap_or_else(|e| panic!("{e}"));
        for literal in literals(&source) {
            let text = literal.trim();
            if !text.contains(' ') || NOT_SENTENCES.iter().any(|s| literal.starts_with(s)) {
                continue;
            }
            checked += 1;
            if Lang::Id.sentence(&text.replace("{}", "7")) == text.replace("{}", "7") {
                missing.push(format!("{}: {literal:?}", file.display()));
            }
        }
    }
    assert!(checked > 250, "the scan for sentences found only {checked}");
    assert!(
        missing.is_empty(),
        "no Indonesian version:\n{}",
        missing.join("\n")
    );
}
