//! Feature collectors: junk, duplicates, applications, performance.
//!
//! Phase 3 ported `junk` and `duplicates` from `internal/features`; Phase 4 adds
//! `applications` and `performance`. Collectors only read: they never act on what
//! they find. [`run`] assembles a full scan report from them, as Go's `scan`
//! command does.

pub mod applications;
pub mod duplicates;
pub mod junk;
pub mod performance;
pub mod run;
#[cfg(test)]
mod test_dir;

use std::io;

use ad_model::List;
use ad_scan::Cancel;
use serde::de::DeserializeOwned;

/// A native metadata probe: tool name and fixed arguments in, stdout out. Tests
/// pass their own, so no test reads this device.
type Runner<'a> = &'a dyn Fn(&Cancel, &str, &[&str]) -> io::Result<Vec<u8>>;

/// The real probe: a trusted system tool, without a shell, until `cancel` is done.
fn native_run(cancel: &Cancel, name: &str, args: &[&str]) -> io::Result<Vec<u8>> {
    ad_platform::run_until(name, args, &|| cancel.is_done())
}

fn strings(items: &[&str]) -> List<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// Rows from PowerShell's `ConvertTo-Json`, which writes a single row as a bare
/// object instead of a list.
fn json_rows<T: DeserializeOwned>(text: &str) -> serde_json::Result<Vec<T>> {
    let text = text.trim();
    if text.starts_with('{') {
        serde_json::from_str(text).map(|row| vec![row])
    } else {
        serde_json::from_str(text)
    }
}
