//! Go's text forms for values that end up in report warnings.

use std::fmt::Write;

use ad_model::is_format;

/// Go's `strconv.Quote` (`%q`): double quotes, Go escapes, printable characters
/// kept. Go's `unicode.IsPrint` is approximated: control, format, separator
/// (other than the ASCII space), private-use and noncharacter code points are
/// escaped; unassigned code points are kept, where Go would escape them.
pub fn go_quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{b}' => out.push_str("\\v"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c if !printable(c) => {
                if (c as u32) < 0x10000 {
                    let _ = write!(out, "\\u{:04x}", c as u32);
                } else {
                    let _ = write!(out, "\\U{:08x}", c as u32);
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn printable(c: char) -> bool {
    let n = c as u32;
    if c == ' ' {
        return true;
    }
    if c.is_control() || c.is_whitespace() || is_format(c) {
        return false;
    }
    // Private use and noncharacters.
    !matches!(n,
        0xE000..=0xF8FF | 0xF0000..=0xFFFFD | 0x100000..=0x10FFFD | 0xFDD0..=0xFDEF)
        && n & 0xFFFE != 0xFFFE
}

/// The OS error text as Go's `syscall.Errno.Error` gives it: the C library
/// message, lower-cased at the start on Unix, without Rust's `(os error N)`.
pub(crate) fn errno_text(err: &std::io::Error) -> String {
    let full = err.to_string();
    let text = match (err.raw_os_error(), full.rfind(" (os error ")) {
        (Some(_), Some(at)) => &full[..at],
        _ => full.as_str(),
    };
    if cfg!(windows) {
        return text.to_owned();
    }
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_lowercase().chain(chars).collect()
    })
}

/// Go's `*os.PathError` text: `op path: message`.
pub fn go_path_error(op: &str, path: &str, err: &std::io::Error) -> String {
    format!("{op} {path}: {}", errno_text(err))
}
