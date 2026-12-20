//! Reads one file or app bundle through handles opened below its approved root,
//! with links refused at every step, and hashes what it is right now.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::Path;

use ad_model::{Fingerprint, Timestamp};
use ad_safety::{
    Identity, identity, is_link_cap, no_symlink, open_metadata_directory, owned, private_parent,
    trusted_system_parent, within,
};
use ad_scan::Cancel;
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, Metadata, OpenOptions};
use sha2::{Digest, Sha256};

const MAX_BUNDLE_DEPTH: usize = 48;
const MAX_BUNDLE_ENTRIES: usize = 10_000;

/// Go's `context.DeadlineExceeded`; a plan has no other way to be stopped.
fn alive(cancel: &Cancel) -> Result<(), String> {
    if cancel.is_done() {
        return Err("context deadline exceeded".into());
    }
    Ok(())
}

fn io(e: std::io::Error) -> String {
    e.to_string()
}

pub(crate) fn hex(digest: impl AsRef<[u8]>) -> String {
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn size(meta: &Metadata) -> i64 {
    i64::try_from(meta.len()).unwrap_or(i64::MAX)
}

fn modified(meta: &Metadata) -> Result<Timestamp, String> {
    let time = meta.modified().map_err(io)?;
    Ok(Timestamp::from_system_time(time.into_std()))
}

/// The same item, unchanged in size and modification time.
fn unchanged(before: &Metadata, after: &Metadata) -> bool {
    identity(before).map(|i| i.id) == identity(after).map(|i| i.id)
        && before.is_file() == after.is_file()
        && before.len() == after.len()
        && matches!((modified(before), modified(after)), (Ok(a), Ok(b)) if a == b)
}

/// Feeds an open file to `hash`, at most `limit` bytes; returns the bytes read.
fn feed(
    cancel: &Cancel,
    file: &mut cap_std::fs::File,
    hash: &mut Sha256,
    limit: i64,
    over: &str,
) -> Result<i64, String> {
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total = 0i64;
    loop {
        alive(cancel)?;
        let n = match file.read(&mut buffer) {
            Ok(0) => return Ok(total),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io(e)),
        };
        total = total.saturating_add(i64::try_from(n).unwrap_or(i64::MAX));
        if total > limit {
            return Err(over.into());
        }
        hash.update(&buffer[..n]);
    }
}

fn open_file(dir: &Dir, name: &OsStr) -> Result<cap_std::fs::File, String> {
    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    dir.open_with(name, &options).map_err(io)
}

/// Go's `fingerprint`: checks ownership, the parent folder, the mount and link
/// count, then hashes the content. Unlike Go, every folder between the root and
/// the target is opened from its parent's handle without following links.
pub(crate) fn fingerprint(
    cancel: &Cancel,
    path: &str,
    root: &str,
    directory: bool,
    max: i64,
) -> Result<Fingerprint, String> {
    alive(cancel)?;
    if !Path::new(root).is_absolute() || !within(root, path) || root == path {
        return Err("invalid action root".into());
    }
    no_symlink(path).map_err(|e| e.to_string())?;
    let base = open_metadata_directory(Path::new(root)).map_err(io)?;
    let base_meta = base.dir_metadata().map_err(io)?;
    let rel = Path::new(path)
        .strip_prefix(root)
        .map_err(|_| "invalid action root")?;
    let name = rel.file_name().ok_or("invalid action root")?;
    let mut parent = base;
    for part in rel.parent().into_iter().flat_map(Path::components) {
        parent = parent.open_dir_nofollow(part.as_os_str()).map_err(io)?;
    }
    let parent_meta = parent.dir_metadata().map_err(io)?;
    let system = directory
        && Path::new(path).parent() == Some(Path::new("/Applications"))
        && trusted_system_parent(&parent_meta);
    if !private_parent(&parent_meta) && !system {
        return Err("action parent must be user-owned and not group/world writable, or the trusted system Applications directory".into());
    }
    let meta = parent.symlink_metadata(name).map_err(io)?;
    let expected = if directory {
        meta.is_dir()
    } else {
        meta.is_file()
    };
    if !expected || is_link_cap(&meta) || !owned(&meta) {
        return Err("unexpected target type or ownership".into());
    }
    let root_device = identity(&base_meta).map(|i| i.device);
    let Some(Identity { device, id, .. }) = identity(&meta)
        .filter(|i| Some(&i.device) == root_device.as_ref() && (directory || !i.hardlink))
    else {
        return Err("unknown identity, mount boundary or shared hardlink rejected".into());
    };

    let (sha256, logical_bytes) = if directory {
        let mut bundle = Bundle {
            cancel,
            device: &device,
            hash: Sha256::new(),
            remaining: max,
            logical: 0,
            entries: 0,
            seen: HashSet::new(),
        };
        bundle.visit(&parent, name, &mut Vec::new(), 0)?;
        (hex(bundle.hash.finalize()), bundle.logical)
    } else {
        if size(&meta) > max {
            return Err("target exceeds action hash budget; increase --max-bytes deliberately or use manual review".into());
        }
        let mut file = open_file(&parent, name)?;
        if !file
            .metadata()
            .is_ok_and(|opened| unchanged(&meta, &opened))
        {
            return Err("target changed while opening".into());
        }
        let mut hash = Sha256::new();
        let read = feed(
            cancel,
            &mut file,
            &mut hash,
            max,
            "action hash budget exceeded",
        )?;
        if read != size(&meta) || !file.metadata().is_ok_and(|after| unchanged(&meta, &after)) {
            return Err("target changed during fingerprinting".into());
        }
        (hex(hash.finalize()), read)
    };
    Ok(Fingerprint {
        path: path.to_owned(),
        device,
        identity: id,
        size: size(&meta),
        modified: modified(&meta)?,
        sha256,
        logical_bytes,
        directory,
    })
}

/// `device:inode` of the item at `path` itself, links not followed.
pub(crate) fn identity_at(path: &Path) -> std::io::Result<String> {
    let (_, id) = look(path)?;
    Ok(id)
}

fn look(path: &Path) -> std::io::Result<(Metadata, String)> {
    let unknown = || std::io::Error::other("no file identity");
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(unknown());
    };
    let meta = open_metadata_directory(parent)?.symlink_metadata(name)?;
    let id = identity(&meta).ok_or_else(unknown)?.id;
    Ok((meta, id))
}

/// A cheap last look: still the same item with the same size and time. It does not
/// replace hashing the content.
pub(crate) fn untouched(f: &Fingerprint) -> bool {
    look(Path::new(&f.path)).is_ok_and(|(meta, id)| {
        id == f.identity
            && meta.is_dir() == f.directory
            && size(&meta) == f.size
            && modified(&meta).is_ok_and(|at| at == f.modified)
    })
}

/// Go's `bundleDigest`: every entry's name, identity, mode, size and time, every
/// regular file's bytes once, and every link's target without following it. Any
/// later change inside the bundle changes the digest.
struct Bundle<'a> {
    cancel: &'a Cancel,
    device: &'a str,
    hash: Sha256,
    remaining: i64,
    logical: i64,
    entries: usize,
    seen: HashSet<String>,
}

impl Bundle<'_> {
    /// Length-prefixed, so two different trees never feed the same bytes.
    fn field(&mut self, bytes: &[u8]) {
        self.hash.update((bytes.len() as u64).to_be_bytes());
        self.hash.update(bytes);
    }

    fn visit(
        &mut self,
        parent: &Dir,
        name: &OsStr,
        path: &mut Vec<OsString>,
        depth: usize,
    ) -> Result<(), String> {
        alive(self.cancel)?;
        if depth > MAX_BUNDLE_DEPTH {
            return Err("bundle action depth limit reached".into());
        }
        let meta = parent.symlink_metadata(name).map_err(io)?;
        let Some(own) = identity(&meta).filter(|i| i.device == self.device) else {
            return Err("bundle identity or mount boundary unsupported".into());
        };
        self.entries += 1;
        if self.entries > MAX_BUNDLE_ENTRIES {
            return Err("bundle action entry limit reached; use vendor/manual uninstall".into());
        }
        path.push(name.to_owned());
        self.field(&(path.len() as u64).to_be_bytes());
        for part in path.iter() {
            self.field(part.as_encoded_bytes());
        }
        let line = format!(
            "{}:{:o}:{}:{}",
            own.id,
            mode(&meta),
            meta.len(),
            modified(&meta)?
        );
        self.field(line.as_bytes());

        if is_link_cap(&meta) {
            let target = parent.read_link_contents(name).map_err(io)?;
            self.field(target.as_os_str().as_encoded_bytes());
        } else if meta.is_file() {
            if self.seen.insert(own.id) {
                self.content(parent, name, &meta)?;
            }
        } else if meta.is_dir() {
            let dir = parent.open_dir_nofollow(name).map_err(io)?;
            if identity(&dir.dir_metadata().map_err(io)?).map(|i| i.id)
                != identity(&meta).map(|i| i.id)
            {
                return Err("bundle changed during directory open".into());
            }
            let mut children = Vec::new();
            for entry in dir.entries().map_err(io)? {
                children.push(entry.map_err(io)?.file_name());
                if children.len() > MAX_BUNDLE_ENTRIES - self.entries {
                    return Err("bundle action entry limit reached".into());
                }
            }
            children.sort();
            for child in &children {
                self.visit(&dir, child, path, depth + 1)?;
            }
        }
        path.pop();
        Ok(())
    }

    fn content(&mut self, parent: &Dir, name: &OsStr, meta: &Metadata) -> Result<(), String> {
        let logical = self
            .logical
            .checked_add(size(meta))
            .ok_or("bundle logical size overflow")?;
        if size(meta) > self.remaining {
            return Err("bundle exceeds action read budget; increase --max-bytes deliberately or use vendor/manual uninstall".into());
        }
        let mut file = open_file(parent, name)?;
        if !file.metadata().is_ok_and(|opened| unchanged(meta, &opened)) {
            return Err("bundle file changed while opening".into());
        }
        let read = feed(
            self.cancel,
            &mut file,
            &mut self.hash,
            self.remaining,
            "bundle action read budget exceeded",
        )?;
        if read != size(meta) || !file.metadata().is_ok_and(|after| unchanged(meta, &after)) {
            return Err("bundle file changed during fingerprinting".into());
        }
        self.remaining -= read;
        self.logical = logical;
        Ok(())
    }
}

#[cfg(unix)]
fn mode(meta: &Metadata) -> u32 {
    use cap_std::fs::MetadataExt;
    meta.mode()
}

/// Never reached: without an identity every target is refused first.
#[cfg(not(unix))]
fn mode(_meta: &Metadata) -> u32 {
    0
}
