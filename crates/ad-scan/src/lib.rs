//! Bounded read-only walker with file, depth, byte and time limits.
//!
//! Ported in Phase 3 from `internal/core/scanner`. Every directory is opened
//! through the handle of its parent with links refused, and every name is looked
//! up in that handle, so a link swapped in mid-walk cannot lead outside the root.
//! Counters, warnings and their order follow Go exactly.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use ad_model::{Coverage, File, Scope, Timestamp};
use ad_safety::{excluded, go_quote, identity, is_link_cap, owned, protected};
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::ambient_authority;
use cap_std::fs::{Dir, Metadata, OpenOptions};

/// Cancellation and time budget, like a Go `context.Context`.
#[derive(Clone, Debug, Default)]
pub struct Cancel {
    flag: Arc<AtomicBool>,
    deadline: Option<Instant>,
}

impl Cancel {
    /// Never done unless [`Cancel::cancel`] is called.
    pub fn new() -> Self {
        Self::default()
    }

    /// Done after `budget`, or when cancelled.
    pub fn with_timeout(budget: Duration) -> Self {
        Self {
            flag: Arc::default(),
            deadline: Instant::now().checked_add(budget),
        }
    }

    /// Done after `budget`, when cancelled, or when `flag` is set elsewhere.
    pub fn with_flag(flag: Arc<AtomicBool>, budget: Duration) -> Self {
        Self {
            flag,
            ..Self::with_timeout(budget)
        }
    }

    /// A budget within this one, like Go's `context.WithTimeout(ctx, budget)`:
    /// done when the parent is, or after `budget` if that comes first.
    #[must_use]
    pub fn child(&self, budget: Duration) -> Self {
        let own = Instant::now().checked_add(budget);
        Self {
            flag: Arc::clone(&self.flag),
            deadline: match (self.deadline, own) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            },
        }
    }

    /// Sleeps for `duration`; `false` if cancelled or out of time first.
    pub fn wait(&self, duration: Duration) -> bool {
        let end = Instant::now() + duration;
        while !self.is_done() {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return true;
            }
            std::thread::sleep(left.min(Duration::from_millis(20)));
        }
        false
    }

    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }

    pub fn is_done(&self) -> bool {
        self.flag.load(Ordering::SeqCst) || self.deadline.is_some_and(|d| Instant::now() >= d)
    }
}

/// What was seen of a file at discovery, to detect a later change.
#[derive(Clone, Debug)]
struct Seen {
    key: Option<(u64, u64)>,
    len: u64,
    modified: Option<SystemTime>,
}

#[cfg(unix)]
fn key(meta: &Metadata) -> Option<(u64, u64)> {
    use cap_std::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}

/// Windows gives no file ID through a directory lookup; see [`Entry::file_key`].
#[cfg(not(unix))]
fn key(_meta: &Metadata) -> Option<(u64, u64)> {
    None
}

/// A regular file found by [`walk`], with the rooted handle needed to reopen it.
#[derive(Clone, Debug)]
pub struct Entry {
    pub file: File,
    /// `None` for entries built from metadata alone.
    root: Option<Arc<Dir>>,
    rel: Vec<OsString>,
    seen: Seen,
}

/// Why [`Entry::open`] refused.
#[derive(Debug)]
pub enum OpenError {
    Protected,
    Changed,
    Io(std::io::Error),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protected => f.write_str("protected path"),
            Self::Changed => f.write_str("file changed since discovery"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for OpenError {}

impl Entry {
    /// For tests and collectors that work from metadata only (Go builds such
    /// entries with just a `File`). [`Entry::open`] on it always fails.
    pub fn from_file(file: File) -> Self {
        Self {
            file,
            root: None,
            rel: Vec::new(),
            seen: Seen {
                key: None,
                len: 0,
                modified: None,
            },
        }
    }

    /// Reopens the file read-only, walking down from the scan root one handle at
    /// a time with links refused, and checks it is still the same unchanged file
    /// (Go's `Entry.Open`).
    pub fn open(&self) -> Result<cap_std::fs::File, OpenError> {
        if protected(&self.file.path) {
            return Err(OpenError::Protected);
        }
        let (Some(root), Some((name, dirs))) = (self.root.as_deref(), self.rel.split_last()) else {
            return Err(OpenError::Changed);
        };
        let mut held: Option<Dir> = None;
        for dir in dirs {
            let next = held
                .as_ref()
                .unwrap_or(root)
                .open_dir_nofollow(dir)
                .map_err(OpenError::Io)?;
            held = Some(next);
        }
        let mut options = OpenOptions::new();
        options.read(true).follow(FollowSymlinks::No);
        let file = held
            .as_ref()
            .unwrap_or(root)
            .open_with(name, &options)
            .map_err(OpenError::Io)?;
        if !self.unchanged(&file) {
            return Err(OpenError::Changed);
        }
        Ok(file)
    }

    /// The open file is still the discovered one, same size and modification time.
    pub fn unchanged(&self, file: &cap_std::fs::File) -> bool {
        file.metadata().is_ok_and(|meta| {
            meta.is_file()
                && key(&meta) == self.seen.key
                && meta.len() == self.seen.len
                && meta
                    .modified()
                    .ok()
                    .map(cap_std::time::SystemTime::into_std)
                    == self.seen.modified
        })
    }

    /// A key equal for two names of the same file (hardlinks), like Go's
    /// `os.SameFile`. On Windows it opens the file to read its volume and file ID.
    pub fn file_key(&self) -> Option<(u64, u64)> {
        #[cfg(unix)]
        {
            self.seen.key
        }
        #[cfg(not(unix))]
        {
            use cap_fs_ext::MetadataExt;
            let meta = self.open().ok()?.metadata().ok()?;
            Some((meta.dev(), meta.ino()))
        }
    }
}

/// Files found within a scope, with coverage and warnings (Go's `Inventory`).
#[derive(Debug, Default)]
pub struct Inventory {
    pub entries: Vec<Entry>,
    pub coverage: Coverage,
    pub warnings: Vec<String>,
}

struct Walker<'a> {
    scope: &'a Scope,
    cancel: &'a Cancel,
    inv: Inventory,
    seen: HashSet<String>,
}

fn join(abs: &str, rel: &[OsString]) -> String {
    let mut path = PathBuf::from(abs);
    path.extend(rel);
    path.to_string_lossy().into_owned()
}

#[cfg(unix)]
fn same_dir(a: &Metadata, b: &Metadata) -> bool {
    key(a) == key(b)
}

/// Windows: the directory was opened without following links; its ID is not
/// available from the earlier lookup to compare.
#[cfg(not(unix))]
fn same_dir(_a: &Metadata, b: &Metadata) -> bool {
    b.is_dir()
}

impl Walker<'_> {
    fn incomplete(&mut self, message: impl Into<String>) {
        self.inv.coverage.status = "PARTIAL".into();
        self.inv.warnings.push(message.into());
    }

    fn cancelled(&mut self) -> bool {
        let done = self.cancel.is_done();
        if done {
            self.inv.coverage.status = "CANCELLED".into();
        }
        done
    }

    fn over_budget(&mut self) -> bool {
        let over = self.inv.coverage.visited >= self.scope.max_files;
        if over {
            self.incomplete("entry budget reached");
        }
        over
    }

    /// Go's `walk(sub, depth)` for a subdirectory: recheck, open, compare, read.
    fn enter(
        &mut self,
        parent: &Dir,
        root: &Arc<Dir>,
        abs: &str,
        rel: &[OsString],
        depth: i64,
        dev: &str,
    ) {
        if self.cancelled() || self.over_budget() {
            return;
        }
        let Some(name) = rel.last() else { return };
        let before = match parent.symlink_metadata(name) {
            Ok(meta) if !is_link_cap(&meta) => meta,
            _ => {
                self.inv.coverage.skipped += 1;
                self.incomplete("directory changed or became a link");
                return;
            }
        };
        let Ok(dir) = parent.open_dir_nofollow(name) else {
            self.inv.coverage.inaccessible += 1;
            self.incomplete(format!(
                "directory inaccessible: {}",
                go_quote(&join(abs, rel))
            ));
            return;
        };
        match dir.dir_metadata() {
            Ok(current) if same_dir(&before, &current) => {}
            _ => {
                self.inv.coverage.skipped += 1;
                self.incomplete("directory identity changed");
                return;
            }
        }
        self.read(&dir, root, abs, rel, depth, dev);
    }

    fn read(
        &mut self,
        dir: &Dir,
        root: &Arc<Dir>,
        abs: &str,
        rel: &[OsString],
        depth: i64,
        dev: &str,
    ) {
        let Ok(entries) = dir.entries() else {
            // On Linux cap-std may open directories without read access and fail
            // here instead; Go fails at open with the same message.
            self.inv.coverage.inaccessible += 1;
            self.incomplete(format!(
                "directory inaccessible: {}",
                go_quote(&join(abs, rel))
            ));
            return;
        };
        for item in entries {
            let Ok(entry) = item else {
                self.inv.coverage.inaccessible += 1;
                self.incomplete("directory read failed");
                break;
            };
            if self.cancelled() || self.over_budget() {
                return;
            }
            self.inv.coverage.visited += 1;
            let name = entry.file_name();
            let mut sub = rel.to_vec();
            sub.push(name.clone());
            let full = join(abs, &sub);
            if !self.seen.insert(full.clone()) {
                continue;
            }
            let listed_link = entry.file_type().is_ok_and(|t| t.is_symlink());
            if protected(&full) || excluded(&full, &self.scope.exclusions) || listed_link {
                self.inv.coverage.skipped += 1;
                continue;
            }
            let Ok(meta) = dir.symlink_metadata(&name) else {
                self.inv.coverage.inaccessible += 1;
                self.incomplete(format!("metadata inaccessible: {}", go_quote(&full)));
                continue;
            };
            if !owned(&meta) || is_link_cap(&meta) {
                self.inv.coverage.skipped += 1;
                continue;
            }
            let id = identity(&meta);
            let device = id.as_ref().map(|i| i.device.as_str()).unwrap_or_default();
            if !dev.is_empty() && device != dev {
                self.inv.coverage.skipped += 1;
                self.incomplete("mount boundary skipped");
                continue;
            }
            if meta.is_dir() {
                if depth >= self.scope.max_depth {
                    self.inv.coverage.skipped += 1;
                    self.incomplete("depth limit reached");
                    continue;
                }
                self.enter(dir, root, abs, &sub, depth + 1, dev);
            } else if meta.is_file() {
                self.push(&meta, id, full, root, sub);
            } else {
                self.inv.coverage.skipped += 1;
            }
        }
    }

    fn push(
        &mut self,
        meta: &Metadata,
        id: Option<ad_safety::Identity>,
        full: String,
        root: &Arc<Dir>,
        rel: Vec<OsString>,
    ) {
        let modified = meta
            .modified()
            .ok()
            .map(cap_std::time::SystemTime::into_std);
        let file = File {
            path: full,
            size: i64::try_from(meta.len()).unwrap_or(i64::MAX),
            modified: modified.map_or(Timestamp::ZERO, Timestamp::from_system_time),
            device: id.as_ref().map(|i| i.device.clone()).unwrap_or_default(),
            identity: id.as_ref().map(|i| i.id.clone()).unwrap_or_default(),
            hardlink: id.as_ref().map(|i| i.hardlink),
            sparse: id.as_ref().map(|i| i.sparse),
            ..File::default()
        };
        self.inv.entries.push(Entry {
            file,
            root: Some(Arc::clone(root)),
            rel,
            seen: Seen {
                key: key(meta),
                len: meta.len(),
                modified,
            },
        });
    }
}

/// Walks every root of `scope` read-only (Go's `scanner.Walk`).
///
/// Roots are revalidated with [`ad_safety::root`]. Links, protected and
/// excluded paths, other users' files, other devices and non-regular files are
/// skipped and counted; budgets, depth and cancellation stop the walk with an
/// honest `PARTIAL` or `CANCELLED` status rather than an empty success.
pub fn walk(cancel: &Cancel, scope: &Scope) -> Inventory {
    let mut w = Walker {
        scope,
        cancel,
        inv: Inventory {
            coverage: Coverage {
                status: "COMPLETED".into(),
                ..Coverage::default()
            },
            ..Inventory::default()
        },
        seen: HashSet::new(),
    };
    for path in scope.roots.iter() {
        if cancel.is_done() {
            w.inv.coverage.status = "CANCELLED".into();
            break;
        }
        let abs = match ad_safety::root(path) {
            Ok(abs) => abs,
            Err(e) => {
                w.incomplete(e.to_string());
                w.inv.coverage.inaccessible += 1;
                continue;
            }
        };
        // On Linux cap-std opens a folder it cannot list, so listing is tried
        // here, where Go's open already fails.
        let opened = Dir::open_ambient_dir(&abs, ambient_authority())
            .and_then(|dir| dir.entries().map(|_| dir));
        let Ok(dir) = opened else {
            w.incomplete(format!("root inaccessible: {}", go_quote(&abs)));
            w.inv.coverage.inaccessible += 1;
            continue;
        };
        let root = Arc::new(dir);
        let Ok(meta) = root.dir_metadata() else {
            w.incomplete("root metadata unavailable");
            continue;
        };
        let dev = identity(&meta).map(|i| i.device).unwrap_or_default();
        if w.cancelled() || w.over_budget() {
            continue;
        }
        w.read(&root, &root, &abs, &[], 0, &dev);
    }
    let mut inv = w.inv;
    inv.entries.sort_by(|a, b| a.file.path.cmp(&b.file.path));
    if inv.coverage.status == "PARTIAL" && inv.entries.is_empty() && inv.coverage.inaccessible > 0 {
        inv.coverage.status = "PERMISSION_DENIED".into();
    }
    let mut unique: Vec<String> = Vec::new();
    for warning in inv.warnings.drain(..) {
        if !unique.contains(&warning) {
            unique.push(warning);
        }
    }
    inv.warnings = unique;
    inv
}

#[cfg(test)]
mod tests;
