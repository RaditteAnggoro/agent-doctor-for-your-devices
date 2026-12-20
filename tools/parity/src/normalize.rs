//! Replaces values that legitimately change between runs or machines, so the
//! golden files compare behaviour and wording instead of clocks and inode numbers.

/// JSON keys whose value is machine- or run-specific. They are matched both in
/// plain JSON (`"key": value`) and in JSON embedded in CSV cells (`""key"":value`).
const VOLATILE_KEYS: &[&str] = &[
    "elapsed_seconds",
    "os_version",
    "architecture",
    "tools",
    "approval_hash",
];
/// The same values as Markdown evidence rows (`| label | value |`).
const VOLATILE_ROWS: &[&str] = &[
    "elapsed seconds",
    "environment / architecture",
    "environment / os version",
    "environment / tools",
];

pub fn normalize(text: &str, replacements: &[(String, &'static str)]) -> String {
    let mut s = text.to_owned();
    for (from, token) in replacements {
        s = s.replace(from.as_str(), token);
    }
    s = replace_ids(&s, "scan-", 24, "<ID>");
    s = replace_ids(&s, "plan-", 24, "<ID>");
    s = replace_ids(&s, "--approve ", 64, "<HASH>");
    s = replace_timestamps(&s);
    for key in VOLATILE_KEYS {
        s = mask_key(&s, &format!("\"{key}\": "), "\"");
        s = mask_key(&s, &format!("\"\"{key}\"\":"), "\"\"");
    }
    for label in VOLATILE_ROWS {
        s = mask_row(&s, &format!("| {label} | "));
    }
    s
}

/// Replaces the cell after a Markdown row label, up to the closing ` |`.
fn mask_row(s: &str, marker: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find(marker) {
        let value_start = pos + marker.len();
        out.push_str(&rest[..value_start]);
        let value = &rest[value_start..];
        let end = value.find(" |").unwrap_or(value.len());
        out.push_str("<VOLATILE>");
        rest = &value[end..];
    }
    out.push_str(rest);
    out
}

/// Replaces the value after every `marker` with `<VOLATILE>`, keeping the quoting
/// style. Arrays are masked through their closing bracket, strings through their
/// closing quote, numbers up to the next delimiter.
fn mask_key(s: &str, marker: &str, quote: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find(marker) {
        let value_start = pos + marker.len();
        out.push_str(&rest[..value_start]);
        let value = &rest[value_start..];
        let consumed = if value.starts_with('[') {
            value.find(']').map_or(value.len(), |end| end + 1)
        } else if let Some(inner) = value.strip_prefix(quote) {
            inner
                .find(quote)
                .map_or(value.len(), |end| quote.len() + end + quote.len())
        } else {
            value.find([',', '\n', '}', '"']).unwrap_or(value.len())
        };
        out.push_str(quote);
        out.push_str("<VOLATILE>");
        out.push_str(quote);
        rest = &value[consumed..];
    }
    out.push_str(rest);
    out
}

/// `prefix` followed by exactly `digits` lowercase hex digits.
fn replace_ids(s: &str, prefix: &str, digits: usize, token: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find(prefix) {
        let after = &rest[pos + prefix.len()..];
        out.push_str(&rest[..pos + prefix.len()]);
        let n = after
            .bytes()
            .take_while(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
            .count();
        if n == digits {
            out.push_str(token);
            rest = &after[n..];
        } else {
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// RFC 3339 timestamps: `YYYY-MM-DDTHH:MM:SS`, optional fraction, then `Z` or `±HH:MM`.
fn replace_timestamps(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let mut last = 0;
    while i < bytes.len() {
        if let Some(len) = timestamp_len(&bytes[i..]) {
            out.push_str(&s[last..i]);
            out.push_str("<TIME>");
            i += len;
            last = i;
        } else {
            i += 1;
        }
    }
    out.push_str(&s[last..]);
    out
}

fn timestamp_len(b: &[u8]) -> Option<usize> {
    let shape = b"dddd-dd-ddTdd:dd:dd";
    if b.len() < shape.len() {
        return None;
    }
    for (c, want) in b.iter().zip(shape) {
        let ok = if *want == b'd' {
            c.is_ascii_digit()
        } else {
            c == want
        };
        if !ok {
            return None;
        }
    }
    let mut n = shape.len();
    if b.get(n) == Some(&b'.') {
        let digits = b[n + 1..].iter().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        n += 1 + digits;
    }
    match b.get(n) {
        Some(b'Z') => Some(n + 1),
        Some(b'+' | b'-')
            if b.len() >= n + 6
                && b[n + 1..n + 3].iter().all(u8::is_ascii_digit)
                && b[n + 3] == b':'
                && b[n + 4..n + 6].iter().all(u8::is_ascii_digit) =>
        {
            Some(n + 6)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_paths_ids_times_and_machine_values() {
        let replacements = vec![
            ("/tmp/x\\_y/root".to_owned(), "<ROOT>"),
            ("/tmp/x_y/root".to_owned(), "<ROOT>"),
            ("16777232:119013565".to_owned(), "<IDENT>"),
        ];
        let input = "{\n  \"scan_id\": \"scan-3148b29526ac12431897cd96\",\n  \"timestamp\": \"2026-12-19T08:04:07.084199Z\",\n  \"modified\": \"2024-01-01T00:00:00+07:00\",\n  \"elapsed_seconds\": 0.000586,\n  \"identity\": \"16777232:119013565\",\n  \"os_version\": \"27.2\",\n  \"tools\": [\n    \"ps\",\n    \"sysctl\"\n  ],\n  \"path\": \"/tmp/x_y/root/a.txt\"\n}\n| /tmp/x\\_y/root/a.txt |\n";
        let want = "{\n  \"scan_id\": \"scan-<ID>\",\n  \"timestamp\": \"<TIME>\",\n  \"modified\": \"<TIME>\",\n  \"elapsed_seconds\": \"<VOLATILE>\",\n  \"identity\": \"<IDENT>\",\n  \"os_version\": \"<VOLATILE>\",\n  \"tools\": \"<VOLATILE>\",\n  \"path\": \"<ROOT>/a.txt\"\n}\n| <ROOT>/a.txt |\n";
        assert_eq!(normalize(input, &replacements), want);
    }

    #[test]
    fn masks_json_embedded_in_csv_cells() {
        let input = "\"{\"\"elapsed_seconds\"\":0.0008,\"\"environment\"\":{\"\"architecture\"\":\"\"arm64\"\",\"\"tools\"\":[\"\"ps\"\"]}}\"";
        let want = "\"{\"\"elapsed_seconds\"\":\"\"<VOLATILE>\"\",\"\"environment\"\":{\"\"architecture\"\":\"\"<VOLATILE>\"\",\"\"tools\"\":\"\"<VOLATILE>\"\"}}\"";
        assert_eq!(normalize(input, &[]), want);
    }

    #[test]
    fn masks_markdown_rows() {
        let input = "| elapsed seconds | 0.000466042 |\n| environment / os version | 27.2 |\n| visited | 14 |\n";
        let want = "| elapsed seconds | <VOLATILE> |\n| environment / os version | <VOLATILE> |\n| visited | 14 |\n";
        assert_eq!(normalize(input, &[]), want);
    }

    #[test]
    fn leaves_lookalikes_alone() {
        let text = "scan-abc 2026-12-19 12:00 scan-ZZZ";
        assert_eq!(normalize(text, &[]), text);
    }
}
