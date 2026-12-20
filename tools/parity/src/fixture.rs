//! Synthetic fixture tree. Every file is generated here; nothing is copied from
//! the device. Modification times are relative to now so ages stay stable.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// About 400 days and 6 hours: far from the 30-day junk threshold and from a day boundary.
const OLD: Duration = Duration::from_secs((400 * 24 + 6) * 3600);

#[derive(Debug)]
pub struct Fixture {
    base: PathBuf,
    /// Scan scope containing the synthetic files.
    pub root: PathBuf,
    /// Private session folder for `--store` / `--data-dir`.
    pub data: PathBuf,
    /// Destination folder for exports.
    pub out: PathBuf,
}

impl Fixture {
    pub fn create() -> io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!(
            "agent-doctor-parity-{}-{nanos}",
            std::process::id()
        ));
        private_dir(&base)?;
        let base = crate::scan_diff::plain(fs::canonicalize(&base)?);
        let fixture = Fixture {
            root: base.join("root"),
            data: base.join("data"),
            out: base.join("out"),
            base,
        };
        for dir in [&fixture.root, &fixture.data, &fixture.out] {
            private_dir(dir)?;
        }
        fixture.populate()?;
        Ok(fixture)
    }

    /// Empties the session and export folders, so another binary can run the same
    /// cases on the same scanned files.
    pub fn reset(&self) -> io::Result<()> {
        for dir in [&self.data, &self.out] {
            fs::remove_dir_all(dir)?;
            private_dir(dir)?;
        }
        Ok(())
    }

    /// Puts a private file into the session folder, as a command would have.
    pub fn save_private(&self, name: &str, body: &str) -> io::Result<()> {
        let path = self.data.join(name);
        fs::write(&path, body)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    fn populate(&self) -> io::Result<()> {
        let r = &self.root;
        // Exact duplicates plus a same-size file with different content.
        write(r, "dup/a.txt", "synthetic duplicate content\n", None)?;
        write(r, "dup/b.txt", "synthetic duplicate content\n", None)?;
        write(r, "dup/c.txt", "synthetic different content\n", None)?;
        // Junk candidates: recognized category and old enough.
        write(r, "old.tmp", "temp\n", Some(OLD))?;
        write(r, "logs/service.log", "line 1\nline 2\n", Some(OLD))?;
        write(
            r,
            "installers/setup.dmg",
            "not a real disk image\n",
            Some(OLD),
        )?;
        // Recognized category but recent: must not be flagged.
        write(r, "fresh.tmp", "temp\n", None)?;
        // Old but unrecognized category: must not be flagged.
        write(r, "notes.txt", "keep me\n", Some(OLD))?;
        // Protected folder name: must be excluded from the scan.
        write(r, ".ssh/id_synthetic.tmp", "not a key\n", Some(OLD))?;
        fs::create_dir_all(r.join("empty"))?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(r.join("dup/a.txt"), r.join("link-to-a.txt"))?;
        Ok(())
    }

    /// Run-specific strings to replace in output, longest first: fixture paths (also
    /// in their Markdown-escaped form) and the `device:inode` identities and device
    /// numbers of the fixture files.
    pub fn replacements(&self) -> Vec<(String, &'static str)> {
        let mut list = Vec::new();
        for (path, token) in [
            (&self.root, "<ROOT>"),
            (&self.data, "<DATA>"),
            (&self.out, "<OUT>"),
            (&self.base, "<BASE>"),
        ] {
            let plain = path.display().to_string();
            let escaped = plain.replace('_', "\\_");
            if escaped != plain {
                list.push((escaped, token));
            }
            list.push((plain, token));
        }
        list.extend(identities(&self.root));
        list.sort_by_key(|(text, _)| std::cmp::Reverse(text.len()));
        list.dedup();
        list
    }
}

/// `device:inode` and device strings as the Go CLI prints them on Unix.
#[cfg(unix)]
fn identities(root: &Path) -> Vec<(String, &'static str)> {
    use std::os::unix::fs::MetadataExt;
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(meta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        out.push((format!("{}:{}", meta.dev(), meta.ino()), "<IDENT>"));
        out.push((meta.dev().to_string(), "<DEV>"));
        if meta.is_dir()
            && let Ok(entries) = fs::read_dir(&dir)
        {
            stack.extend(entries.flatten().map(|e| e.path()));
        }
    }
    out
}

#[cfg(not(unix))]
fn identities(_root: &Path) -> Vec<(String, &'static str)> {
    Vec::new()
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Only the folder this fixture created; a failure leaves synthetic data in temp.
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

fn write(root: &Path, rel: &str, contents: &str, age: Option<Duration>) -> io::Result<()> {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        private_dir(parent)?;
    }
    fs::write(&path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    if let Some(age) = age {
        let when = SystemTime::now()
            .checked_sub(age)
            .ok_or_else(|| io::Error::other("clock before fixture age"))?;
        File::options()
            .write(true)
            .open(&path)?
            .set_modified(when)?;
    }
    Ok(())
}
