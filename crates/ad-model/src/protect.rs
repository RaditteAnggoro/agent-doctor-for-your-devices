//! Protected-path classification, ported from `safety.Protected` in Go.
//!
//! It is pure string logic over a path, so it lives in the model where both the
//! decision rules and the scanners can use it without filesystem access.

/// Reports whether `path` is protected: credentials, keys, databases, system and
/// application data, photo libraries, app bundles, cloud-synced and network
/// locations. Explicit scope never overrides this. It classifies paths; it does
/// not judge whether removing anything would be suitable.
pub fn protected(path: &str) -> bool {
    protected_with(path, cfg!(windows))
}

fn protected_with(path: &str, windows: bool) -> bool {
    let cleaned = if windows {
        clean_windows(path)
    } else {
        clean(path)
    };
    let p = go_lower(&cleaned);
    for part in p.split('/') {
        if matches!(
            part,
            ".git"
                | ".ssh"
                | ".gnupg"
                | ".aws"
                | ".azure"
                | ".kube"
                | ".config"
                | "credentials"
                | ".env"
                | ".netrc"
                | ".npmrc"
                | ".pypirc"
                | ".git-credentials"
                | ".gitconfig"
                | "keychains"
                | "application support"
                | "windows"
                | "system volume information"
        ) {
            return true;
        }
        if part.starts_with(".env.")
            || [
                ".pem",
                ".key",
                ".kdbx",
                ".db",
                ".sqlite",
                ".sqlite3",
                ".sqlite-wal",
                ".sqlite-shm",
                ".photoslibrary",
                ".photolibrary",
                ".app",
            ]
            .iter()
            .any(|suffix| part.ends_with(suffix))
        {
            return true;
        }
        if [
            "onedrive",
            "dropbox",
            "google drive",
            "googledrive",
            "icloud",
        ]
        .iter()
        .any(|name| part.contains(name))
            || part == "mobile documents"
            || part == "cloudstorage"
        {
            return true;
        }
    }
    let system_prefixes = [
        "/proc",
        "/sys",
        "/dev",
        "/etc",
        "/usr",
        "/bin",
        "/sbin",
        "/system",
        "/private/var/db",
        "/private/var/root",
        "/private/var/log",
        "/mnt/c",
        "/mnt/wsl",
    ];
    if system_prefixes
        .iter()
        .any(|prefix| p == *prefix || p.strip_prefix(prefix).is_some_and(|r| r.starts_with('/')))
    {
        return true;
    }
    if [
        "google/chrome",
        "mozilla/firefox",
        "microsoft/edge",
        "/network/",
        "/net/",
    ]
    .iter()
    .any(|s| p.contains(s))
    {
        return true;
    }
    p.starts_with("//")
}

/// Go's `strings.ToLower(filepath.ToSlash(path))` on this platform: the form used
/// to match path hints case-insensitively.
pub fn lower_slash(path: &str) -> String {
    if cfg!(windows) {
        go_lower(&path.replace('\\', "/"))
    } else {
        go_lower(path)
    }
}

/// Go's `filepath.Clean` on this platform, with native separators.
pub fn clean_path(path: &str) -> String {
    if cfg!(windows) {
        clean_windows(path).replace('/', "\\")
    } else {
        clean(path)
    }
}

/// Go's `strings.ToLower`: simple one-to-one case mapping per character, without
/// the context rules (final sigma) or one-to-many mappings of `str::to_lowercase`.
fn go_lower(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            // The only character whose full lowercase mapping is longer than one.
            '\u{130}' => 'i',
            _ => c.to_lowercase().next().unwrap_or(c),
        })
        .collect()
}

/// Go's `path.Clean` for `/`-separated paths, which is `filepath.Clean` on Unix.
fn clean(path: &str) -> String {
    if path.is_empty() {
        return ".".into();
    }
    let rooted = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|last| *last != "..") {
                    parts.pop();
                } else if !rooted {
                    parts.push("..");
                }
            }
            _ => parts.push(part),
        }
    }
    let body = parts.join("/");
    match (rooted, body.is_empty()) {
        (true, _) => format!("/{body}"),
        (false, true) => ".".into(),
        (false, false) => body,
    }
}

/// `filepath.ToSlash(filepath.Clean(path))` on Windows for drive-letter and UNC
/// paths. Device paths (`\\?\`, `\\.\`) and Go's colon-in-first-element rule are
/// not modelled; Windows cases get full coverage when Phase 3 runs on Windows.
fn clean_windows(path: &str) -> String {
    let slashed = path.replace('\\', "/");
    let volume_len = windows_volume_len(&slashed);
    let (volume, rest) = slashed.split_at(volume_len);
    if rest.is_empty() {
        return if volume.starts_with("//") {
            volume.to_owned()
        } else {
            format!("{volume}.")
        };
    }
    let cleaned = clean(rest);
    if volume.is_empty() {
        cleaned
    } else if cleaned == "." {
        format!("{volume}.")
    } else {
        format!("{volume}{cleaned}")
    }
}

fn windows_volume_len(path: &str) -> usize {
    let b = path.as_bytes();
    if b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
        return 2;
    }
    if b.len() > 2 && b.starts_with(b"//") && b[2] != b'/' {
        let host_end = path[2..].find('/').map_or(b.len(), |i| i + 2);
        if host_end == b.len() {
            return b.len();
        }
        return path[host_end + 1..]
            .find('/')
            .map_or(b.len(), |i| i + host_end + 1);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::{clean, clean_windows, go_lower, protected_with};

    #[test]
    fn classifies_the_go_test_cases() {
        // Mirrors TestProtectedClassifiesSensitiveAndSystemPaths in Go.
        for (path, want) in [
            ("home/u/.ssh/id_ed25519", true),
            ("repo/.git/config", true),
            ("home/u/.env.local", true),
            ("home/u/server.pem", true),
            ("home/u/notes.db", true),
            ("home/u/OneDrive/doc.txt", true),
            ("Applications/Synthetic.app", true),
            ("/usr/bin/tool", true),
            ("home/u/notes.txt", false),
            ("home/u/Downloads/old.tmp", false),
            ("home/u/Music/track.mp3", false),
        ] {
            assert_eq!(protected_with(path, false), want, "{path}");
        }
    }

    #[test]
    fn system_prefixes_need_a_whole_component() {
        assert!(protected_with("/System/Library/x", false));
        assert!(protected_with("/usr", false));
        assert!(!protected_with("/usrlocal/file", false));
        assert!(protected_with("/home/u/../../etc/passwd", false));
        assert!(protected_with(
            "/Users/u/Library/Application Support/x",
            false
        ));
        assert!(protected_with("/Users/u/Library/CloudStorage/x", false));
        assert!(!protected_with("/Users/u/Desktop/report.txt", false));
    }

    #[test]
    fn windows_paths_use_forward_slashes_and_keep_unc_roots() {
        assert!(protected_with(r"C:\Windows\System32\x.dll", true));
        assert!(protected_with(r"\\server\share\file.txt", true));
        assert!(protected_with(r"C:\Users\u\AppData\x.sqlite", true));
        assert!(!protected_with(r"C:\Users\u\Downloads\setup.exe", true));
        assert_eq!(clean_windows(r"C:\a\..\b\"), "C:/b");
        assert_eq!(clean_windows(r"\\host\share"), "//host/share");
        assert_eq!(clean_windows("C:"), "C:.");
    }

    #[test]
    fn clean_matches_go_path_clean() {
        for (input, want) in [
            ("", "."),
            ("/", "/"),
            ("a/b/../c", "a/c"),
            ("../../a", "../../a"),
            ("/../a", "/a"),
            ("a//b/./c/", "a/b/c"),
            ("//network/x", "/network/x"),
            ("a/..", "."),
        ] {
            assert_eq!(clean(input), want, "{input:?}");
        }
    }

    #[test]
    fn lowercase_is_one_to_one_like_go() {
        assert_eq!(go_lower("İSTANBUL ΣΑΣ"), "istanbul σασ");
    }
}
