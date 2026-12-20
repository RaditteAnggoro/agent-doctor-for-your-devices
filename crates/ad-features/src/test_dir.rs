//! A private temporary folder for tests, removed when dropped.

use std::path::{Path, PathBuf};

pub struct TempDir(pub PathBuf);

/// Windows canonical paths start with `\\?\`, a form the scope rules refuse.
fn plain(path: PathBuf) -> PathBuf {
    path.to_string_lossy()
        .strip_prefix(r"\\?\")
        .map(PathBuf::from)
        .unwrap_or(path)
}

impl TempDir {
    pub fn new(tag: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let base =
            std::env::temp_dir().join(format!("ad-features-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap_or_else(|e| panic!("{e}"));
        Self(plain(
            std::fs::canonicalize(&base).unwrap_or_else(|e| panic!("{e}")),
        ))
    }

    pub fn path(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }

    /// `rel` uses `/`; the result has the platform's separators.
    pub fn join(&self, rel: &str) -> String {
        let path = rel.split('/').fold(self.0.clone(), |p, part| p.join(part));
        path.to_string_lossy().into_owned()
    }

    pub fn file(&self, rel: &str, contents: &str) -> String {
        let p = PathBuf::from(self.join(rel));
        std::fs::create_dir_all(p.parent().unwrap_or(Path::new("")))
            .unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(&p, contents).unwrap_or_else(|e| panic!("{e}"));
        p.to_string_lossy().into_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
