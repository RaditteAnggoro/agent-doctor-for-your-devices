//! Private session store: `0700` directory, `0600` files, compatible with sessions
//! saved by the Go CLI (`internal/core/session`).
//!
//! Reading never creates, writes, locks or deletes anything. [`SessionStore::save`]
//! is the first write (UI stage U1, ADR 0005): it creates missing folders as
//! `0700`, takes Go's `.lock-<id>` file, refuses an existing scan ID, and writes
//! through a `0600` temporary file that is synced, renamed into place, followed
//! by a sync of the folder, exactly as Go's `atomicWrite`. Since stage U2,
//! [`SessionStore::review`] and [`SessionStore::cancel`] write the
//! `<id>.review.json` file the same way, under the same lock, with Go's checks
//! and messages, so the Go CLI and the UI can take turns on one folder.
//!
//! The folder is opened one component at a time from the volume root through
//! directory handles. Every component must be a real directory (no symlink or
//! reparse point), on Unix it must be the same directory that was checked, and
//! the final folder must be private. Files must be private regular files of at
//! most 128 MiB holding exactly one JSON document. Error texts match Go's.
//!
//! On Windows, identity and mode checks are skipped as in Go (mode bits do not
//! apply, and handle identity needs an open file); refusing links rests on
//! opening each component without following links. Phase 3 verifies this on a
//! Windows runner.

use std::ffi::OsStr;
use std::fmt;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use ad_model::{Report, ReviewDecision, ReviewState, Timestamp};
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::ambient_authority;
use cap_std::fs::{Dir, Metadata, OpenOptions};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// Go's `maxStoredBytes`.
pub const MAX_STORED_BYTES: u64 = 128 << 20;
/// Longest accepted review note, in bytes.
pub const MAX_NOTE_BYTES: usize = 8192;
/// Go's accepted review decisions, in its order.
pub const DECISIONS: [&str; 4] = ["keep", "review-later", "skip", "mark-reviewed"];

#[derive(Debug)]
pub enum SessionError {
    InvalidId,
    VolumeRoot,
    LinkOrNonDirectory,
    DirectoryChanged,
    DirectoryNotPrivate,
    NotBoundedRegularFile,
    FileChanged,
    FileNotPrivate,
    TrailingData,
    InvalidReport,
    InvalidReviewState,
    InvalidStoredDecision,
    ScanExists,
    PlanExists,
    AlreadyAttempted,
    /// The lock file that is in the way.
    Busy(PathBuf),
    Lock(PathBuf, io::Error),
    ReplaceSpecial,
    Rename(io::Error),
    Random,
    InvalidDecision,
    NoteTooLong,
    FindingNotInScan,
    Cancelled,
    NoConfigDir(&'static str),
    Io(io::Error),
    Json(serde_json::Error),
}

impl SessionError {
    /// The folder or file does not exist (Go's `fs.ErrNotExist`).
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::Io(e) if e.kind() == io::ErrorKind::NotFound)
    }
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidId => "invalid scan or finding ID",
            Self::VolumeRoot => "session directory cannot be a volume root",
            Self::LinkOrNonDirectory => "session directory contains a link or non-directory",
            Self::DirectoryChanged => "session directory changed while opening",
            Self::DirectoryNotPrivate => "session directory must be private (mode 0700)",
            Self::NotBoundedRegularFile => "session must be a bounded regular file",
            Self::FileChanged => "session file changed while opening",
            Self::FileNotPrivate => "session file must be private (mode 0600)",
            Self::TrailingData => "session has trailing data",
            Self::InvalidReport => "stored scan ID or schema version is invalid",
            Self::InvalidReviewState => "invalid review state",
            Self::InvalidStoredDecision => "invalid stored review decision",
            Self::ScanExists => "scan ID already exists",
            Self::PlanExists => "action plan already exists or cannot be inspected",
            Self::AlreadyAttempted => {
                "plan already attempted; inspect the action journal and original/Trash locations before creating a new plan"
            }
            Self::Busy(path) => {
                return write!(
                    f,
                    "session is busy or has a stale lock (check other running instances): {} exists. If no agent-doctor, agent-doctor-ui or osascript is running, a stopped run left it behind and you can delete that file",
                    path.display()
                );
            }
            Self::Lock(path, e) => {
                return write!(f, "cannot create the lock file {}: {e}", path.display());
            }
            Self::ReplaceSpecial => "refusing to replace linked or special session file",
            Self::Rename(e) => return write!(f, "save session: {e}"),
            Self::Random => "the operating system random source failed",
            Self::InvalidDecision => "decision must be keep, review-later, skip, or mark-reviewed",
            Self::NoteTooLong => "review note exceeds 8192 bytes",
            Self::FindingNotInScan => "finding is not in this scan",
            Self::Cancelled => {
                "session is cancelled; findings remain available for inspection and export"
            }
            Self::NoConfigDir(message) => message,
            Self::Io(e) => return e.fmt(f),
            Self::Json(e) => return e.fmt(f),
        })
    }
}

impl std::error::Error for SessionError {}

impl From<io::Error> for SessionError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// `^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$`, the Go store's scan and finding IDs.
pub fn valid_id(id: &str) -> bool {
    let b = id.as_bytes();
    (1..=96).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
}

fn check_id(id: &str) -> Result<(), SessionError> {
    if valid_id(id) {
        Ok(())
    } else {
        Err(SessionError::InvalidId)
    }
}

/// The Go CLI's default folder: `os.UserConfigDir()` + `agent-doctor/sessions`.
pub fn default_dir() -> Result<PathBuf, SessionError> {
    Ok(user_config_dir()?.join("agent-doctor").join("sessions"))
}

/// Go's `os.UserConfigDir`.
fn user_config_dir() -> Result<PathBuf, SessionError> {
    let var = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty());
    if cfg!(windows) {
        var("AppData")
            .map(PathBuf::from)
            .ok_or(SessionError::NoConfigDir("%AppData% is not defined"))
    } else if cfg!(target_os = "macos") {
        var("HOME")
            .map(|home| PathBuf::from(home).join("Library/Application Support"))
            .ok_or(SessionError::NoConfigDir("$HOME is not defined"))
    } else {
        match var("XDG_CONFIG_HOME").map(PathBuf::from) {
            Some(dir) if dir.is_absolute() => Ok(dir),
            Some(_) => Err(SessionError::NoConfigDir(
                "path in $XDG_CONFIG_HOME is relative",
            )),
            None => var("HOME")
                .map(|home| PathBuf::from(home).join(".config"))
                .ok_or(SessionError::NoConfigDir("$HOME is not defined")),
        }
    }
}

/// Read-only view of one session folder.
#[derive(Debug, Clone)]
pub struct SessionStore {
    dir: PathBuf,
}

impl SessionStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Saved scan IDs, sorted. A missing folder has no sessions.
    pub fn list(&self) -> Result<Vec<String>, SessionError> {
        let dir = match self.open() {
            Err(e) if e.is_not_found() => return Ok(Vec::new()),
            other => other?,
        };
        let mut ids = Vec::new();
        for entry in dir.entries()? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.ends_with(".review.json") || !entry.file_type()?.is_file() {
                continue;
            }
            if let Some(id) = name.strip_suffix(".json")
                && valid_id(id)
            {
                ids.push(id.to_owned());
            }
        }
        ids.sort();
        Ok(ids)
    }

    /// The saved report for `id`.
    pub fn load(&self, id: &str) -> Result<Report, SessionError> {
        check_id(id)?;
        let dir = self.open()?;
        let report: Report = read_json(&dir, &format!("{id}.json"))?;
        if report.scan_id != id || report.schema_version != "1.0" {
            return Err(SessionError::InvalidReport);
        }
        Ok(report)
    }

    /// Review choices for `id`; an active, empty state if none were saved.
    pub fn state(&self, id: &str) -> Result<ReviewState, SessionError> {
        self.load(id)?;
        let dir = self.open()?;
        let state: ReviewState = match read_json(&dir, &format!("{id}.review.json")) {
            Err(e) if e.is_not_found() => {
                return Ok(ReviewState {
                    schema_version: "1.0".into(),
                    scan_id: id.into(),
                    status: "ACTIVE".into(),
                    ..ReviewState::default()
                });
            }
            other => other?,
        };
        if state.scan_id != id
            || state.schema_version != "1.0"
            || !matches!(state.status.as_str(), "ACTIVE" | "CANCELLED")
        {
            return Err(SessionError::InvalidReviewState);
        }
        for (finding, decision) in &state.decisions {
            let known = DECISIONS.contains(&decision.decision.as_str());
            if !valid_id(finding) || !known || decision.note.len() > MAX_NOTE_BYTES {
                return Err(SessionError::InvalidStoredDecision);
            }
        }
        Ok(state)
    }

    /// Saves a new scan report (Go `Store.Save`). Missing folders are created
    /// private; an existing report with the same ID is never replaced.
    pub fn save(&self, report: &Report) -> Result<(), SessionError> {
        check_id(&report.scan_id)?;
        let dir = self.open_dir(true)?;
        let _lock = self.lock(&dir, &report.scan_id)?;
        let name = format!("{}.json", report.scan_id);
        match dir.symlink_metadata(&name) {
            Ok(_) => return Err(SessionError::ScanExists),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        atomic_write(&dir, &name, report)
    }

    /// Records one review decision (Go `Store.Review`): checks in Go's order,
    /// then, under the scan's lock, the finding must be in the report and the
    /// session must not be cancelled. Only `<id>.review.json` changes.
    pub fn review(
        &self,
        scan_id: &str,
        finding_id: &str,
        decision: &str,
        note: &str,
    ) -> Result<(), SessionError> {
        check_id(finding_id)?;
        if !DECISIONS.contains(&decision) {
            return Err(SessionError::InvalidDecision);
        }
        if note.len() > MAX_NOTE_BYTES {
            return Err(SessionError::NoteTooLong);
        }
        check_id(scan_id)?;
        let dir = self.open()?;
        let _lock = self.lock(&dir, scan_id)?;
        let report = self.load(scan_id)?;
        let found = report
            .results
            .iter()
            .flat_map(|r| r.findings.iter())
            .any(|f| f.id == finding_id);
        if !found {
            return Err(SessionError::FindingNotInScan);
        }
        let mut state = self.state(scan_id)?;
        if state.status == "CANCELLED" {
            return Err(SessionError::Cancelled);
        }
        state.decisions.insert(
            finding_id.to_owned(),
            ReviewDecision {
                decision: decision.to_owned(),
                note: note.to_owned(),
                updated_at: Timestamp::from_system_time(std::time::SystemTime::now()),
            },
        );
        atomic_write(&dir, &format!("{scan_id}.review.json"), &state)
    }

    /// Closes the review of a session (Go `Store.Cancel`). Decisions and the
    /// report stay readable; further decisions are refused. Go offers no way
    /// back, and neither does this.
    pub fn cancel(&self, id: &str) -> Result<(), SessionError> {
        check_id(id)?;
        let dir = self.open()?;
        let _lock = self.lock(&dir, id)?;
        let mut state = self.state(id)?;
        "CANCELLED".clone_into(&mut state.status);
        atomic_write(&dir, &format!("{id}.review.json"), &state)
    }

    /// Writes a new private, immutable action plan (Go `SaveActionPlan`). It is
    /// generic because scan-path crates never depend on `ad-actions`.
    pub fn save_plan<T: Serialize>(&self, id: &str, plan: &T) -> Result<(), SessionError> {
        check_id(id)?;
        let dir = self.open_dir(true)?;
        let _lock = self.lock(&dir, id)?;
        let name = format!("{id}.plan.json");
        match dir.symlink_metadata(&name) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            _ => return Err(SessionError::PlanExists),
        }
        atomic_write(&dir, &name, plan)
    }

    /// A plan saved by [`SessionStore::save_plan`]; the caller validates it.
    pub fn load_plan<T: DeserializeOwned>(&self, id: &str) -> Result<T, SessionError> {
        check_id(id)?;
        read_json(&self.open()?, &format!("{id}.plan.json"))
    }

    /// The journal entry of a plan (Go `LoadActionOutcome`).
    pub fn load_outcome<T: DeserializeOwned>(&self, id: &str) -> Result<T, SessionError> {
        check_id(id)?;
        read_json(&self.open()?, &format!("{id}.outcome.json"))
    }

    /// IDs of the plans that have a journal entry, sorted.
    pub fn outcomes(&self) -> Result<Vec<String>, SessionError> {
        let dir = match self.open() {
            Err(e) if e.is_not_found() => return Ok(Vec::new()),
            other => other?,
        };
        let mut ids = Vec::new();
        for entry in dir.entries()? {
            let name = entry?.file_name();
            let id = name.to_str().and_then(|n| n.strip_suffix(".outcome.json"));
            ids.extend(id.filter(|id| valid_id(id)).map(str::to_owned));
        }
        ids.sort();
        Ok(ids)
    }

    /// Writes or replaces the journal entry of a plan (Go `SaveActionOutcome`).
    /// The caller holds [`SessionStore::lock_actions`].
    pub fn save_outcome<T: Serialize>(&self, id: &str, outcome: &T) -> Result<(), SessionError> {
        check_id(id)?;
        atomic_write(&self.open()?, &format!("{id}.outcome.json"), outcome)
    }

    /// Syncs a marker that this plan is being attempted (Go `ClaimAction`). It is
    /// never removed, so a plan cannot be attempted twice, whatever happens next.
    pub fn claim_action(&self, id: &str, approval_hash: &str) -> Result<(), SessionError> {
        check_id(id)?;
        let dir = self.open()?;
        let mut file = create_private(&dir, &format!(".attempt-{id}")).map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                SessionError::AlreadyAttempted
            } else {
                SessionError::Io(e)
            }
        })?;
        let claim =
            std::collections::BTreeMap::from([("plan_id", id), ("approval_hash", approval_hash)]);
        let mut line = serde_json::to_vec(&claim).map_err(SessionError::Json)?;
        line.push(b'\n');
        file.write_all(&line)?;
        file.sync_all()?;
        sync_dir(&dir)
    }

    /// Whether [`SessionStore::claim_action`] was ever called for this plan.
    pub fn attempted(&self, id: &str) -> Result<bool, SessionError> {
        check_id(id)?;
        match self.open()?.symlink_metadata(format!(".attempt-{id}")) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Lets one action at a time use this folder (Go `AcquireActionLock`).
    pub fn lock_actions(&self) -> Result<StoreLock, SessionError> {
        self.lock(&self.open()?, "action-execution")
    }

    /// Keeps a scan's review from being changed or closed (Go `AcquireScanLock`).
    pub fn lock_scan(&self, id: &str) -> Result<StoreLock, SessionError> {
        check_id(id)?;
        self.lock(&self.open()?, id)
    }

    fn lock(&self, dir: &Dir, id: &str) -> Result<StoreLock, SessionError> {
        let name = format!(".lock-{id}");
        let dir = dir.try_clone()?;
        create_private(&dir, &name).map_err(|e| {
            let path = self.dir.join(&name);
            if e.kind() == io::ErrorKind::AlreadyExists {
                SessionError::Busy(path)
            } else {
                SessionError::Lock(path, e)
            }
        })?;
        Ok(StoreLock { dir, name })
    }

    fn open(&self) -> Result<Dir, SessionError> {
        self.open_dir(false)
    }

    fn open_dir(&self, create: bool) -> Result<Dir, SessionError> {
        let path = clean_absolute(&self.dir)?;
        let mut base = PathBuf::new();
        let mut parts: Vec<&OsStr> = Vec::new();
        for component in path.components() {
            match component {
                Component::Prefix(p) => base.push(p.as_os_str()),
                Component::RootDir => base.push(Component::RootDir.as_os_str()),
                Component::Normal(part) => parts.push(part),
                Component::CurDir | Component::ParentDir => {}
            }
        }
        if parts.is_empty() {
            return Err(SessionError::VolumeRoot);
        }
        let mut dir = Dir::open_ambient_dir(&base, ambient_authority())?;
        let last = parts.len() - 1;
        for (i, part) in parts.into_iter().enumerate() {
            let checked = match dir.symlink_metadata(part) {
                Err(e) if create && e.kind() == io::ErrorKind::NotFound => {
                    dir.create_dir_with(part, &private_dir_builder())?;
                    sync_dir(&dir)?;
                    dir.symlink_metadata(part)?
                }
                other => other?,
            };
            if !checked.is_dir() || checked.file_type().is_symlink() {
                return Err(SessionError::LinkOrNonDirectory);
            }
            let next = dir
                .open_dir_nofollow(part)
                .map_err(|_| SessionError::LinkOrNonDirectory)?;
            let opened = next.dir_metadata()?;
            if !same_file(&checked, &opened) {
                return Err(SessionError::DirectoryChanged);
            }
            if i == last && !private(&opened, 0o077) {
                return Err(SessionError::DirectoryNotPrivate);
            }
            dir = next;
        }
        Ok(dir)
    }
}

/// A builder for `0700` folders (Unix; Windows uses its default ACL as Go does).
fn private_dir_builder() -> cap_std::fs::DirBuilder {
    #[cfg(unix)]
    {
        use cap_std::fs::DirBuilderExt;
        let mut builder = cap_std::fs::DirBuilder::new();
        builder.mode(0o700);
        builder
    }
    #[cfg(not(unix))]
    {
        cap_std::fs::DirBuilder::new()
    }
}

/// Go's `.lock-<id>`: created exclusively, removed when dropped. A process that
/// is killed leaves it behind; a person must check that no writer is active.
#[derive(Debug)]
pub struct StoreLock {
    dir: Dir,
    name: String,
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        let _ = self.dir.remove_file(&self.name);
    }
}

/// Creates `name` exclusively, without following links, as a `0600` file.
fn create_private(dir: &Dir, name: &str) -> io::Result<cap_std::fs::File> {
    let mut options = OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    dir.open_with(name, &options)
}

/// Go's `atomicWrite`: indented JSON plus a newline, through a synced private
/// temporary file renamed over `name`, then a folder sync. The temporary file is
/// removed on every path.
fn atomic_write<T: Serialize>(dir: &Dir, name: &str, value: &T) -> Result<(), SessionError> {
    match dir.symlink_metadata(name) {
        Ok(meta) if !meta.is_file() => return Err(SessionError::ReplaceSpecial),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let mut random = [0u8; 12];
    getrandom::fill(&mut random).map_err(|_| SessionError::Random)?;
    let tmp: String = std::iter::once(".tmp-".to_owned())
        .chain(random.iter().map(|b| format!("{b:02x}")))
        .collect();
    let mut bytes = serde_json::to_vec_pretty(value).map_err(SessionError::Json)?;
    bytes.push(b'\n');
    let mut file = create_private(dir, &tmp)?;
    let cleanup = RemoveOnDrop { dir, name: &tmp };
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    dir.rename(&tmp, dir, name).map_err(SessionError::Rename)?;
    drop(cleanup);
    sync_dir(dir)
}

struct RemoveOnDrop<'a> {
    dir: &'a Dir,
    name: &'a str,
}

impl Drop for RemoveOnDrop<'_> {
    fn drop(&mut self) {
        // After a successful rename the name is gone and this fails harmlessly.
        let _ = self.dir.remove_file(self.name);
    }
}

/// Syncs the folder entry (Go `syncDirectory`; skipped on Windows as in Go).
#[cfg(unix)]
fn sync_dir(dir: &Dir) -> Result<(), SessionError> {
    dir.open(".")?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_dir(_: &Dir) -> Result<(), SessionError> {
    Ok(())
}

/// Go's `filepath.Abs`: joined with the working directory, then `..` and `.`
/// removed lexically (links are not resolved; the walk refuses them anyway).
fn clean_absolute(path: &Path) -> Result<PathBuf, SessionError> {
    let absolute = std::path::absolute(path)?;
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                }
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    Ok(out)
}

fn read_json<T: DeserializeOwned>(dir: &Dir, name: &str) -> Result<T, SessionError> {
    let checked = dir.symlink_metadata(name)?;
    if !checked.is_file() || checked.len() > MAX_STORED_BYTES {
        return Err(SessionError::NotBoundedRegularFile);
    }
    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    let file = dir
        .open_with(name, &options)
        .map_err(|_| SessionError::FileChanged)?;
    let opened = file.metadata()?;
    if !same_file(&checked, &opened) || !opened.is_file() {
        return Err(SessionError::FileChanged);
    }
    if !private(&opened, 0o077) {
        return Err(SessionError::FileNotPrivate);
    }
    let mut bytes = Vec::new();
    file.take(MAX_STORED_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STORED_BYTES {
        return Err(SessionError::NotBoundedRegularFile);
    }
    let mut de = serde_json::Deserializer::from_slice(&bytes);
    let value = T::deserialize(&mut de).map_err(SessionError::Json)?;
    de.end().map_err(|_| SessionError::TrailingData)?;
    Ok(value)
}

#[cfg(unix)]
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    use cap_std::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(_: &Metadata, _: &Metadata) -> bool {
    true
}

#[cfg(unix)]
fn private(meta: &Metadata, forbidden: u32) -> bool {
    use cap_std::fs::PermissionsExt;
    meta.permissions().mode() & forbidden == 0
}

#[cfg(not(unix))]
fn private(_: &Metadata, _: u32) -> bool {
    true
}

#[cfg(all(test, unix))]
mod tests;
