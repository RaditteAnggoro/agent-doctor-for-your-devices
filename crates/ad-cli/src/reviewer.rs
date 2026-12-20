//! Checks a stored finding's files again from metadata and names the folders to
//! open by hand (Go's `internal/core/reviewer`). It never opens a target's
//! contents, starts a program or alters an item.

use std::collections::HashMap;
use std::path::Path;

use ad_model::{File, Finding, Report, Timestamp};
use ad_safety::{excluded, identity, no_symlink, open_metadata_directory, protected, within};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct ItemStatus {
    pub path: String,
    pub status: &'static str,
    pub reason: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Inspection {
    pub finding: Finding,
    pub items: Vec<ItemStatus>,
}

pub fn find<'a>(report: &'a Report, id: &str) -> Result<&'a Finding, String> {
    report
        .results
        .iter()
        .flat_map(|r| r.findings.iter())
        .find(|f| f.id == id)
        .ok_or_else(|| "finding is not in this scan".into())
}

pub fn inspect(report: &Report, id: &str) -> Result<Inspection, String> {
    let finding = find(report, id)?;
    let junk = finding.junk.iter().map(|j| &j.file);
    let members = finding.duplicate.iter().flat_map(|d| d.members.iter());
    let expected: HashMap<&str, &File> = junk
        .chain(members)
        .map(|file| (file.path.as_str(), file))
        .collect();
    let items = finding
        .paths
        .iter()
        .map(|path| {
            let (status, reason) = status(report, path, expected.get(path.as_str()).copied());
            ItemStatus {
                path: path.clone(),
                status,
                reason,
            }
        })
        .collect();
    Ok(Inspection {
        finding: finding.clone(),
        items,
    })
}

fn status(report: &Report, path: &str, old: Option<&File>) -> (&'static str, &'static str) {
    let outside = (
        "REJECTED",
        "path is outside the approved filesystem roots or is protected",
    );
    if protected(path) || excluded(path, &report.scope.exclusions) || !Path::new(path).is_absolute()
    {
        return outside;
    }
    let Some(root) = report.scope.roots.iter().find(|root| within(root, path)) else {
        return outside;
    };
    if !std::fs::symlink_metadata(root).is_ok_and(|m| m.is_dir()) {
        return outside;
    }
    if let Err(e) = no_symlink(path) {
        let status = if e.is_not_found() {
            "MISSING"
        } else {
            "REJECTED"
        };
        return (
            status,
            "path is inaccessible, missing, or has a link component",
        );
    }
    // Opening also refuses a root that changed since the check above.
    let Ok(dir) = open_metadata_directory(Path::new(root)) else {
        return ("REJECTED", "approved root is inaccessible");
    };
    let Ok(relative) = Path::new(path).strip_prefix(root) else {
        return outside;
    };
    let relative = if relative.as_os_str().is_empty() {
        Path::new(".")
    } else {
        relative
    };
    let Ok(meta) = dir.symlink_metadata(relative) else {
        return ("MISSING", "item no longer exists or is inaccessible");
    };
    if !meta.is_file() {
        return ("REJECTED", "item is not a regular file");
    }
    let Some(old) = old else {
        return (
            "UNVERIFIED",
            "scan has no file identity to compare; metadata only",
        );
    };
    let now = identity(&meta);
    let differs = |stored: &str, current: Option<&str>| {
        !stored.is_empty() && current.unwrap_or_default() != stored
    };
    let modified = meta
        .modified()
        .map(|t| Timestamp::from_system_time(t.into_std()));
    if i64::try_from(meta.len()).ok() != Some(old.size)
        || (!old.modified.is_zero() && !modified.is_ok_and(|t| t.same_instant(&old.modified)))
        || differs(&old.identity, now.as_ref().map(|n| n.id.as_str()))
        || differs(&old.device, now.as_ref().map(|n| n.device.as_str()))
    {
        return (
            "CHANGED",
            "identity, size, or modification time differs from the scan; rescan before drawing conclusions",
        );
    }
    (
        "CURRENT",
        "metadata is readable; contents were not opened or revalidated",
    )
}

/// The containing folders of items that still match the scan, as text only.
pub fn reveal(report: &Report, id: &str) -> Result<Vec<String>, String> {
    let mut folders: Vec<String> = Vec::new();
    for item in inspect(report, id)?.items {
        let parent = Path::new(&item.path)
            .parent()
            .map(|p| p.to_string_lossy().into_owned());
        if let Some(parent) = parent.filter(|p| item.status == "CURRENT" && !folders.contains(p)) {
            folders.push(parent);
        }
    }
    if folders.is_empty() {
        return Err("no current approved file location available; inspect the stored finding for manual guidance".into());
    }
    Ok(folders)
}
