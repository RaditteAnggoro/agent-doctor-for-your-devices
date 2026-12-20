//! Escaping and formatting helpers. Every value taken from a report is untrusted:
//! it is escaped for HTML, and invisible direction or format characters (which
//! can make a name ending in `gpj.exe` after U+202E look like `exe.jpg`) are
//! shown as visible codes.

use std::fmt::Write;

use ad_lang::Lang;
use ad_model::is_format;

/// Escapes text for HTML element content and double- or single-quoted attributes.
pub fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if is_format(c) => {
                let _ = write!(out, "<span class=\"ctl\">⟨U+{:04X}⟩</span>", u32::from(c));
            }
            c if c.is_control() && c != '\n' && c != '\t' => {
                let _ = write!(out, "<span class=\"ctl\">⟨U+{:04X}⟩</span>", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

/// Percent-encodes one URL path segment or query value.
pub fn url_part(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Binary units, as storage tools show them: `734003200` → `700.0 MiB`.
pub fn bytes(n: i64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if n < 0 {
        return format!("{n} B");
    }
    #[allow(clippy::cast_precision_loss)]
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// A measured number, or the honest word for a missing one.
pub fn known<T: std::fmt::Display>(lang: Lang, value: Option<T>) -> String {
    value.map_or_else(
        || lang.pick("unknown", "tidak diketahui").to_owned(),
        |v| esc(&v.to_string()),
    )
}

/// A sentence this tool wrote, in the reader's language and escaped. Names and
/// paths go through [`esc`] alone.
pub fn say(lang: Lang, text: &str) -> String {
    esc(&lang.sentence(text))
}

/// A fixed code such as `MODERATE`, in the reader's language and escaped.
pub fn code(lang: Lang, text: &str) -> String {
    let shown = lang.status(text);
    if shown.bytes().all(|b| b.is_ascii_uppercase() || b == b'_') {
        return shown.replace('_', " ");
    }
    esc(shown)
}

#[cfg(test)]
mod tests {
    use super::{bytes, esc, url_part};

    #[test]
    fn escapes_markup_quotes_and_hidden_characters() {
        assert_eq!(
            esc(r#"<script>alert("x")</script> & 'y'"#),
            "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &#39;y&#39;"
        );
        assert_eq!(
            esc("photo\u{202E}gpj.exe"),
            "photo<span class=\"ctl\">⟨U+202E⟩</span>gpj.exe"
        );
        assert!(esc("a\u{0}b").contains("U+0000"));
        assert_eq!(esc("/synthetic/資料/file.tmp"), "/synthetic/資料/file.tmp");
    }

    #[test]
    fn encodes_url_parts() {
        assert_eq!(url_part("scan-A_1"), "scan-A_1");
        assert_eq!(url_part("a/b c\"<"), "a%2Fb%20c%22%3C");
    }

    #[test]
    fn formats_bytes() {
        assert_eq!(bytes(5), "5 B");
        assert_eq!(bytes(734_003_200), "700.0 MiB");
        assert_eq!(bytes(1536), "1.5 KiB");
    }
}
