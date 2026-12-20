//! Scope rules: protected, cloud, link and mount exclusions, file identity and
//! rooted filesystem access that refuses symlink and reparse-point escapes.
//!
//! Ported in Phase 3 from `internal/core/safety`. Error texts match Go's, because
//! they appear in report warnings.

mod text;

use std::fmt;
use std::path::Path;

use ad_model::clean_path;
pub use ad_model::protected;
pub use text::{go_path_error, go_quote};

/// A refused scope or path, with Go's message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyError {
    message: String,
    missing: bool,
}

impl SafetyError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            missing: false,
        }
    }

    /// The path or an ancestor does not exist (Go's `fs.ErrNotExist`).
    pub fn is_not_found(&self) -> bool {
        self.missing
    }
}

impl fmt::Display for SafetyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SafetyError {}

/// Go's `filepath.Abs`: clean an absolute path, or join a relative one to the
/// working directory.
pub fn absolute(path: &str) -> Result<String, SafetyError> {
    if Path::new(path).is_absolute() {
        return Ok(clean_path(path));
    }
    let cwd = std::env::current_dir()
        .map_err(|e| SafetyError::new(format!("getwd: {}", text::errno_text(&e))))?;
    Ok(clean_path(&cwd.join(path).to_string_lossy()))
}

/// Reports a symlink, or on Windows any reparse point (stricter than Go, which
/// reports only some reparse points as irregular).
pub fn is_link(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

/// [`is_link`] for metadata read through a directory handle.
pub fn is_link_cap(meta: &cap_std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use cap_std::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

/// The operation Go names when `os.Stat` or `os.Lstat` fails: on Windows, the
/// system call it was in.
fn stat_op(unix: &'static str, err: &std::io::Error) -> &'static str {
    if !cfg!(windows) {
        unix
    } else if err.kind() == std::io::ErrorKind::NotFound {
        "GetFileAttributesEx"
    } else {
        "CreateFile"
    }
}

/// Go's `NoSymlink`: refuses `path` if it or any ancestor is a link.
pub fn no_symlink(path: &str) -> Result<(), SafetyError> {
    let abs = absolute(path)?;
    for p in Path::new(&abs).ancestors() {
        let shown = p.to_string_lossy();
        let meta = std::fs::symlink_metadata(p).map_err(|e| SafetyError {
            message: go_path_error(stat_op("lstat", &e), &shown, &e),
            missing: e.kind() == std::io::ErrorKind::NotFound,
        })?;
        if is_link(&meta) {
            return Err(SafetyError::new(format!(
                "link or irregular path rejected: {}",
                go_quote(&shown)
            )));
        }
    }
    Ok(())
}

/// Go's `platforms.OpenMetadataDirectory`: opens a fixed metadata folder after
/// refusing a link or non-directory in every component of its path. Later reads
/// stay below the returned handle. Unlike Go, the opened folder must also be the
/// one that was checked.
pub fn open_metadata_directory(path: &Path) -> std::io::Result<cap_std::fs::Dir> {
    let refused = || std::io::Error::other("linked or non-directory metadata path");
    if !path.is_absolute() {
        return Err(std::io::Error::other("metadata directory must be absolute"));
    }
    for p in path.ancestors() {
        let meta = std::fs::symlink_metadata(p)?;
        if !meta.is_dir() || is_link(&meta) {
            return Err(refused());
        }
    }
    let dir = cap_std::fs::Dir::open_ambient_dir(path, cap_std::ambient_authority())?;
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt as _;
        use std::os::unix::fs::MetadataExt as _;
        let (checked, opened) = (std::fs::symlink_metadata(path)?, dir.dir_metadata()?);
        if (checked.dev(), checked.ino()) != (opened.dev(), opened.ino()) {
            return Err(refused());
        }
    }
    Ok(dir)
}

/// Go's `filepath.Base`, enough to recognise a final `..`.
fn base(path: &str) -> &str {
    let separators: &[char] = if cfg!(windows) { &['/', '\\'] } else { &['/'] };
    let trimmed = path.trim_end_matches(separators);
    if path.is_empty() {
        return ".";
    }
    trimmed.rsplit(separators).next().unwrap_or(trimmed)
}

/// Go's `Root`: validates an explicit scan root and returns it absolute and
/// clean. Refuses parent traversal, the whole volume, protected paths, links
/// anywhere on the path, and anything but a directory.
pub fn root(path: &str) -> Result<String, SafetyError> {
    let slashed = if cfg!(windows) {
        path.replace('\\', "/")
    } else {
        path.to_owned()
    };
    if slashed.contains("../") || base(path) == ".." {
        return Err(SafetyError::new("parent traversal rejected"));
    }
    let abs = absolute(path)?;
    if Path::new(&abs).parent().is_none() || protected(&abs) {
        return Err(SafetyError::new(format!(
            "protected or whole-volume scope rejected: {}",
            go_quote(&abs)
        )));
    }
    no_symlink(&abs)?;
    let meta = std::fs::metadata(&abs)
        .map_err(|e| SafetyError::new(go_path_error(stat_op("stat", &e), &abs, &e)))?;
    if !meta.is_dir() {
        return Err(SafetyError::new("scope must be a directory"));
    }
    Ok(abs)
}

fn components(path: &str) -> Vec<&str> {
    let separators: &[char] = if cfg!(windows) { &['/', '\\'] } else { &['/'] };
    path.split(separators)
        .filter(|c| !c.is_empty() && *c != ".")
        .collect()
}

fn same_component(a: &str, b: &str) -> bool {
    // Go's filepath.Rel compares with strings.EqualFold on Windows.
    if cfg!(windows) {
        a.to_lowercase() == b.to_lowercase()
    } else {
        a == b
    }
}

/// Go's `Within`: `filepath.Rel(root, path)` succeeds and does not climb out.
/// Purely lexical, like Go.
pub fn within(root: &str, path: &str) -> bool {
    let (r, p) = (clean_path(root), clean_path(path));
    if Path::new(&r).is_absolute() != Path::new(&p).is_absolute() {
        return false;
    }
    let (rc, pc) = (components(&r), components(&p));
    if rc.len() > pc.len() || !rc.iter().zip(&pc).all(|(a, b)| same_component(a, b)) {
        return false;
    }
    // rel = pc[rc.len()..]; it climbs out only if it starts with "..".
    pc.get(rc.len()).is_none_or(|first| *first != "..")
}

/// Whether a path is inside a desktop Trash. Such a copy is already on its way
/// out, so it never counts as the one that is kept.
pub fn in_trash(path: &str) -> bool {
    let slashed = format!("{}/", ad_model::lower_slash(path));
    [
        "/.trash/",
        "/.trashes/",
        // `.Trash-1000` and the like, which Linux creates on removable drives.
        "/.trash-",
        "/.local/share/trash/",
        "/$recycle.bin/",
    ]
    .iter()
    .any(|dir| slashed.contains(dir))
}

/// Whether this process has administrator (root) rights.
#[cfg(unix)]
pub fn superuser() -> bool {
    rustix::process::geteuid().is_root()
}

/// Not measured: no action runs on these platforms.
#[cfg(not(unix))]
pub fn superuser() -> bool {
    false
}

/// Go's `Excluded`: `path` is inside one of `exclusions`.
pub fn excluded(path: &str, exclusions: &[String]) -> bool {
    exclusions.iter().any(|e| within(e, path))
}

/// Device and file identity of a regular file or directory (Go's `Identity`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    /// Decimal device number, as Go prints it.
    pub device: String,
    /// `device:inode`.
    pub id: String,
    pub hardlink: bool,
    /// Fewer allocated bytes than logical bytes.
    pub sparse: bool,
}

/// `None` where the platform gives no identity from metadata (Windows), as in Go.
#[cfg(unix)]
pub fn identity(meta: &cap_std::fs::Metadata) -> Option<Identity> {
    use cap_std::fs::MetadataExt;
    // Go prints darwin's signed 32-bit st_dev; cap-std widens it to u64.
    #[cfg(target_os = "macos")]
    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    let dev = i64::from(meta.dev() as i32).to_string();
    #[cfg(not(target_os = "macos"))]
    let dev = meta.dev().to_string();
    let size = i128::from(meta.len());
    Some(Identity {
        id: format!("{dev}:{}", meta.ino()),
        device: dev,
        hardlink: meta.nlink() > 1,
        sparse: i128::from(meta.blocks()) * 512 < size,
    })
}

#[cfg(not(unix))]
pub fn identity(_meta: &cap_std::fs::Metadata) -> Option<Identity> {
    None
}

/// Go's `Owned`: the file belongs to the effective user. Windows relies on the
/// user's access token, so every readable file counts, as in Go.
#[cfg(unix)]
pub fn owned(meta: &cap_std::fs::Metadata) -> bool {
    use cap_std::fs::MetadataExt;
    meta.uid() == rustix::process::geteuid().as_raw()
}

#[cfg(not(unix))]
pub fn owned(_meta: &cap_std::fs::Metadata) -> bool {
    true
}

/// The folder of an action target: the user's own, and writable by nobody else,
/// so no other account can swap the target.
#[cfg(unix)]
pub fn private_parent(meta: &cap_std::fs::Metadata) -> bool {
    use cap_std::fs::MetadataExt;
    owned(meta) && meta.mode() & 0o022 == 0
}

/// Actions are not supported here, so no folder qualifies.
#[cfg(not(unix))]
pub fn private_parent(_meta: &cap_std::fs::Metadata) -> bool {
    false
}

/// Go's `TrustedSystemParent`: only for the root-owned `/Applications` folder.
#[cfg(unix)]
pub fn trusted_system_parent(meta: &cap_std::fs::Metadata) -> bool {
    use cap_std::fs::MetadataExt;
    meta.uid() == 0 && meta.mode() & 0o002 == 0
}

#[cfg(not(unix))]
pub fn trusted_system_parent(_meta: &cap_std::fs::Metadata) -> bool {
    false
}

#[cfg(test)]
mod tests;
