//! The native macOS Trash (Go's `native.go`) and the process list.

use std::path::Path;
use std::time::Duration;

use ad_model::Fingerprint;

use crate::Refusal;
use crate::execute::Backend;

/// Loading Foundation can be slow on a busy Mac. Killing the helper after it was
/// started leaves an unknown result, so it gets longer than a metadata probe.
const TRASH_LIMIT: Duration = Duration::from_secs(30);

/// Foundation's `trashItemAtURL`, which has no permanent-delete fallback. The path
/// is passed as argument data, never put into the script. A file-reference URL
/// keeps naming the same item if its path changes, and the item's `device:inode`
/// must be the planned one.
pub(crate) const TRASH_SCRIPT: &str = r#"use framework "Foundation"
on run argv
 if (count of argv) is not 2 then error "Expected path and filesystem identity"
 set manager to current application's NSFileManager's defaultManager()
 set fileURL to current application's NSURL's fileURLWithPath:(item 1 of argv)
 set referenceURL to fileURL's fileReferenceURL()
 if referenceURL is missing value then error "File-reference URL unavailable"
 set {attributes, attributesError} to manager's attributesOfItemAtPath:(referenceURL's |path|()) |error|:(reference)
 if attributes is missing value then error "Target attributes unavailable"
 set deviceNumber to ((attributes's objectForKey:(current application's NSFileSystemNumber))'s stringValue()) as text
 set inodeNumber to ((attributes's objectForKey:(current application's NSFileSystemFileNumber))'s stringValue()) as text
 if (deviceNumber & ":" & inodeNumber) is not (item 2 of argv) then error "Target identity changed; no action"
 set {succeeded, resultingURL, trashError} to manager's trashItemAtURL:referenceURL resultingItemURL:(reference) |error|:(reference)
 if not (succeeded as boolean) then error "Native Trash refused operation"
 return (resultingURL's |path|()) as text
end run"#;

pub(crate) struct Native;

impl Backend for Native {
    fn available(&self) -> Result<(), Refusal> {
        crate::native_trash()
    }

    fn processes(&self, stop: &dyn Fn() -> bool) -> Result<String, String> {
        let list =
            ad_platform::run_until("ps", &["-axo", "comm="], stop).map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&list).into_owned())
    }

    fn trash(&self, target: &Fingerprint) -> Result<String, String> {
        self.available().map_err(|e| e.to_string())?;
        let args = ["-e", TRASH_SCRIPT, &target.path, &target.identity];
        // Once started it is never cancelled: that would only make the result unknown.
        let out = ad_platform::run_for("osascript", &args, TRASH_LIMIT, &|| false)
            .map_err(|e| e.to_string())?;
        let text = String::from_utf8(out).map_err(|_| "invalid native Trash destination")?;
        let destination = text.strip_suffix('\n').unwrap_or(&text);
        if !Path::new(destination).is_absolute() || destination == target.path {
            return Err("invalid native Trash destination".into());
        }
        Ok(destination.to_owned())
    }
}
