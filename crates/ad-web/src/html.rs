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

/// Escapes text for an attribute that a form sends back: hidden characters stay in
/// the value as character references.
pub fn attr(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if is_format(c) || c.is_control() => {
                let _ = write!(out, "&#x{:X};", u32::from(c));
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

/// Decimal units, as Finder shows them: `48000000` → `48 MB`, `5900000` → `5.9 MB`.
pub fn bytes(n: i64) -> String {
    const UNITS: [&str; 5] = ["KB", "MB", "GB", "TB", "PB"];
    if n < 1000 {
        return format!("{n} B");
    }
    #[allow(clippy::cast_precision_loss)]
    let mut value = n as f64 / 1000.0;
    let mut unit = 0;
    while value >= 999.5 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    if value < 9.95 {
        format!("{value:.1} {}", UNITS[unit])
    } else {
        format!("{value:.0} {}", UNITS[unit])
    }
}

/// A sentence this tool wrote, in the reader's language and escaped. Names and
/// paths go through [`esc`] alone.
pub fn say(lang: Lang, text: &str) -> String {
    esc(&lang.sentence(text))
}

#[cfg(test)]
mod tests {
    use super::{attr, bytes, esc, url_part};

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
        assert_eq!(attr("a\"<\u{202E}b"), "a&quot;&lt;&#x202E;b");
        assert_eq!(esc("/synthetic/資料/file.tmp"), "/synthetic/資料/file.tmp");
    }

    #[test]
    fn encodes_url_parts() {
        assert_eq!(url_part("scan-A_1"), "scan-A_1");
        assert_eq!(url_part("a/b c\"<"), "a%2Fb%20c%22%3C");
    }

    #[test]
    fn formats_bytes() {
        for (n, text) in [
            (5, "5 B"),
            (999, "999 B"),
            (1500, "1.5 KB"),
            (9_960, "10 KB"),
            (999_700, "1.0 MB"),
            (48_000_000, "48 MB"),
            (3_400_000_000, "3.4 GB"),
            (i64::MAX, "9223 PB"),
        ] {
            assert_eq!(bytes(n), text);
        }
    }
}
