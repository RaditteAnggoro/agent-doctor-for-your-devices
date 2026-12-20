//! A session saved by the Go CLI v0.3.0 (synthetic files, recorded just before Go
//! was removed, ADR 0010) must open, keep its decisions and accept new ones.

use std::fs;
use std::path::{Path, PathBuf};

use ad_session::SessionStore;
use serde_json::Value;

const ID: &str = "scan-e85fea0f6fadb1e5643d4eb7";

struct Temp(PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The recorded session in a private folder, as Go left it.
fn copied() -> std::io::Result<Temp> {
    let base = fs::canonicalize(std::env::temp_dir())?;
    let base = base.to_string_lossy();
    let dir = PathBuf::from(base.strip_prefix(r"\\?\").unwrap_or(&base))
        .join(format!("ad-session-go-{}", std::process::id()));
    fs::create_dir_all(&dir)?;
    let temp = Temp(dir);
    let recorded = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/go-v0.3.0");
    for name in [format!("{ID}.json"), format!("{ID}.review.json")] {
        fs::copy(recorded.join(&name), temp.0.join(&name))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let private =
            |path: &Path, mode| fs::set_permissions(path, fs::Permissions::from_mode(mode));
        for entry in fs::read_dir(&temp.0)? {
            private(&entry?.path(), 0o600)?;
        }
        private(&temp.0, 0o700)?;
    }
    Ok(temp)
}

#[test]
fn sessions_from_go_open_and_update_without_loss() -> Result<(), Box<dyn std::error::Error>> {
    let temp = copied()?;
    let read = |name: &str| fs::read_to_string(temp.0.join(format!("{ID}{name}")));
    let store = SessionStore::new(&temp.0);
    assert_eq!(store.list()?, [ID]);

    let report = store.load(ID)?;
    assert_eq!(report.version, "0.3.0");
    let recorded: Value = serde_json::from_str(&read(".json")?)?;
    assert_eq!(serde_json::to_value(&report)?, recorded);

    let before = store.state(ID)?;
    assert_eq!(before.decisions["D-000001"].note, "two copies on purpose");
    assert_eq!(before.decisions["J-000001"].decision, "review-later");
    let saved = read(".json")?;
    store.review(ID, "J-000001", "keep", "still needed")?;
    let after = store.state(ID)?;
    assert_eq!(after.decisions["D-000001"], before.decisions["D-000001"]);
    assert_eq!(after.decisions["J-000001"].decision, "keep");
    assert_eq!(
        read(".json")?,
        saved,
        "the report itself is never rewritten"
    );
    Ok(())
}
