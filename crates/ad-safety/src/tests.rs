//! Ports of `internal/core/safety/scope_test.go` plus the scope part of
//! `tests/safety`, on synthetic temporary folders.

use std::path::{MAIN_SEPARATOR_STR as SEP, PathBuf};

/// Windows canonical paths start with `\\?\`, a form the scope rules refuse.
fn plain(path: PathBuf) -> PathBuf {
    path.to_string_lossy()
        .strip_prefix(r"\\?\")
        .map(PathBuf::from)
        .unwrap_or(path)
}

#[cfg(unix)]
use super::no_symlink;
use super::{excluded, go_quote, protected, root, within};

/// A canonical, private, synthetic temporary folder removed on drop.
pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new(tag: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let base = std::env::temp_dir().join(format!("ad-safety-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap_or_else(|e| panic!("{e}"));
        let path = plain(std::fs::canonicalize(&base).unwrap_or_else(|e| panic!("{e}")));
        Self(path)
    }
    pub(crate) fn path(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
    pub(crate) fn file(&self, name: &str, contents: &str) -> String {
        let p = self.0.join(name);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap_or_else(|e| panic!("{e}"));
        }
        std::fs::write(&p, contents).unwrap_or_else(|e| panic!("{e}"));
        p.to_string_lossy().into_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn join(parts: &[&str]) -> String {
    parts.join(SEP)
}

#[test]
fn within_and_excluded() {
    let root = join(&["", "synthetic", "root"]);
    let parent = join(&["", "synthetic"]);
    for (name, path, want) in [
        ("root itself", root.clone(), true),
        ("direct child", join(&[&root, "a"]), true),
        ("nested child", join(&[&root, "a", "b"]), true),
        ("prefix sibling", format!("{root}ed"), false),
        ("parent", parent, false),
        ("traversal", join(&[&root, "..", "other"]), false),
        ("relative path", "relative".into(), false),
    ] {
        assert_eq!(within(&root, &path), want, "{name}: {path}");
    }
    assert!(excluded(&join(&[&root, "a", "b"]), &[join(&[&root, "a"])]));
    assert!(!excluded(&join(&[&root, "other"]), &[join(&[&root, "a"])]));
    // Relative forms follow Go's filepath.Rel.
    assert!(within(".", "x") && !within(".", "..") && within("../a", "../a/b"));
    assert!(within(SEP, &join(&["", "a"])));
}

#[test]
fn protected_classifies_sensitive_and_system_paths() {
    for (path, want) in [
        (join(&["home", "u", ".ssh", "id_ed25519"]), true),
        (join(&["repo", ".git", "config"]), true),
        (join(&["home", "u", ".env.local"]), true),
        (join(&["home", "u", "server.pem"]), true),
        (join(&["home", "u", "notes.db"]), true),
        (join(&["home", "u", "OneDrive", "doc.txt"]), true),
        (join(&["Applications", "Synthetic.app"]), true),
        (join(&["", "usr", "bin", "tool"]), true),
        (join(&["home", "u", "notes.txt"]), false),
        (join(&["home", "u", "Downloads", "old.tmp"]), false),
        (join(&["home", "u", "Music", "track.mp3"]), false),
    ] {
        assert_eq!(protected(&path), want, "{path}");
    }
}

#[test]
fn root_accepts_only_a_synthetic_user_directory() {
    let dir = TempDir::new("root");
    assert_eq!(root(&dir.path()), Ok(dir.path()));
    let file = dir.file("plain.txt", "synthetic");
    assert_eq!(
        root(&file).map_err(|e| e.to_string()),
        Err("scope must be a directory".into())
    );
    assert!(root(SEP).is_err(), "whole volume");
    let ssh = join(&[&dir.path(), ".ssh", "nested"]);
    std::fs::create_dir_all(&ssh).unwrap_or_else(|e| panic!("{e}"));
    assert!(root(&ssh).is_err(), "protected");
    let traversal = format!("{}/../escape", dir.path());
    assert_eq!(
        root(&traversal).map_err(|e| e.to_string()),
        Err("parent traversal rejected".into())
    );
    assert_eq!(
        root("..").map_err(|e| e.to_string()),
        Err("parent traversal rejected".into())
    );
    for name in [
        ".ssh",
        ".env",
        "secrets.pem",
        "live.sqlite",
        "OneDrive",
        "Photos.photoslibrary",
    ] {
        assert!(root(&join(&[&dir.path(), name])).is_err(), "{name}");
    }
    let missing = join(&[&dir.path(), "missing"]);
    let err = root(&missing).map_err(|e| e.to_string());
    if cfg!(unix) {
        assert_eq!(
            err,
            Err(format!("lstat {missing}: no such file or directory"))
        );
    }
    assert!(!within(&dir.path(), &format!("{}-sibling", dir.path())));
}

#[cfg(unix)]
#[test]
fn no_symlink_rejects_link_and_link_ancestor() {
    let dir = TempDir::new("links");
    let file = dir.file("plain.txt", "synthetic");
    assert_eq!(no_symlink(&file), Ok(()));
    let link = join(&[&dir.path(), "link.txt"]);
    std::os::unix::fs::symlink(&file, &link).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        no_symlink(&link).map_err(|e| e.to_string()),
        Err(format!(
            "link or irregular path rejected: {}",
            go_quote(&link)
        ))
    );
    let real = dir.file("real/inner.txt", "synthetic");
    let link_dir = join(&[&dir.path(), "linkdir"]);
    std::os::unix::fs::symlink(join(&[&dir.path(), "real"]), &link_dir)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(no_symlink(&join(&[&link_dir, "inner.txt"])).is_err());
    assert!(no_symlink(&real).is_ok());
    assert!(root(&link_dir).is_err(), "linked root");
}

#[test]
fn quote_matches_go() {
    // Expected values printed by Go's strconv.Quote.
    for (input, want) in [
        ("/a b/日本語.txt", r#""/a b/日本語.txt""#),
        ("q\"\\", r#""q\"\\""#),
        ("tab\tnl\n\u{1}\u{7f}", "\"tab\\tnl\\n\\x01\\x7f\""),
        (
            "bidi\u{202e}zw\u{200b}nb\u{a0}",
            "\"bidi\\u202ezw\\u200bnb\\u00a0\"",
        ),
        // Known gap: Go also escapes the unassigned U+0378 (\u0378).
        (
            "\u{378} \u{2028} \u{3000} \u{fdd0} \u{1fffe}",
            "\"\u{378} \\u2028 \\u3000 \\ufdd0 \\U0001fffe\"",
        ),
        (
            "emoji \u{1f600} pua \u{e000} \u{f0000}",
            "\"emoji \u{1f600} pua \\ue000 \\U000f0000\"",
        ),
    ] {
        assert_eq!(go_quote(input), want, "{input:?}");
    }
}

#[cfg(unix)]
#[test]
fn metadata_root_rejects_links_in_any_component() {
    use super::open_metadata_directory;
    use std::path::Path;
    let dir = TempDir::new("metadata");
    let file = dir.file("target/nested/inner.txt", "synthetic");
    let nested = join(&[&dir.path(), "target", "nested"]);
    let opened = open_metadata_directory(Path::new(&nested)).unwrap_or_else(|e| panic!("{e}"));
    assert!(opened.symlink_metadata("inner.txt").is_ok());
    let linked = join(&[&dir.path(), "linked"]);
    std::os::unix::fs::symlink(join(&[&dir.path(), "target"]), &linked)
        .unwrap_or_else(|e| panic!("{e}"));
    for refused in [
        linked.clone(),
        join(&[&linked, "nested"]),
        file,
        "target".into(),
    ] {
        assert!(
            open_metadata_directory(Path::new(&refused)).is_err(),
            "{refused}"
        );
    }
    let missing = join(&[&dir.path(), "missing"]);
    let kind = open_metadata_directory(Path::new(&missing))
        .err()
        .map(|e| e.kind());
    assert_eq!(kind, Some(std::io::ErrorKind::NotFound));
}
