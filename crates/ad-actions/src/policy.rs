//! Paths and apps that a plan never accepts, whatever the scan found.

use std::io::ErrorKind;
use std::path::Path;

use ad_model::lower_slash;
use ad_safety::{in_trash, no_symlink, open_metadata_directory, protected};

/// Go's `filePolicy`, for a target and for a copy that stays.
pub(crate) fn file(path: &str) -> Result<(), String> {
    if protected(path) {
        return Err("protected or cloud path cannot be trashed".into());
    }
    // Not in Go: a copy in the Trash would be lost when the Trash is emptied.
    if in_trash(path) {
        return Err("file is already in a Trash folder; choose a copy outside it".into());
    }
    let slashed = format!("/{}/", lower_slash(path));
    if [
        "/uploads/",
        "/src/",
        "/node_modules/",
        "/backup/",
        "/backups/",
    ]
    .iter()
    .any(|hint| slashed.contains(hint))
    {
        return Err(
            "project, managed upload or backup path requires manual owner-aware cleanup".into(),
        );
    }
    // An enclosing repository means a live project even if the scan skipped `.git`.
    // Go takes an unreadable `.git` as absent; this refuses.
    for dir in Path::new(path).ancestors().skip(1) {
        match std::fs::symlink_metadata(dir.join(".git")) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Ok(_) => {
                return Err("working repository requires manual project-aware cleanup".into());
            }
            Err(_) => return Err("working repository check was inaccessible".into()),
        }
    }
    Ok(())
}

/// Go's `appPolicy`: apps with helpers, services or a security role go through
/// their vendor.
pub(crate) fn app(path: &str) -> Result<(), String> {
    let parent = Path::new(path)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !path.to_lowercase().ends_with(".app") || protected(&parent) {
        return Err("protected or non-application target".into());
    }
    no_symlink(path).map_err(|e| e.to_string())?;
    let bundle = open_metadata_directory(Path::new(path)).map_err(|e| e.to_string())?;
    for part in [
        "SystemExtensions",
        "LaunchServices",
        "LoginItems",
        "LaunchDaemons",
        "LaunchAgents",
    ] {
        match bundle.symlink_metadata(Path::new("Contents/Library").join(part)) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Ok(_) => {
                return Err(
                    "application has integration components; use vendor uninstall flow".into(),
                );
            }
            Err(_) => return Err("application integration checks were inaccessible".into()),
        }
    }
    // A conservative deny hint, not a judgement about the product.
    let name = Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if [
        "mcafee",
        "antivirus",
        "security",
        "vpn",
        "tunnelblick",
        "orbstack",
        "uninstall",
        "helper",
        "systemextension",
    ]
    .iter()
    .any(|hint| name.contains(hint))
    {
        return Err(
            "integration/security/helper app requires official vendor uninstall flow".into(),
        );
    }
    Ok(())
}
