//! Top-level string values of an XML property list (Go's `plistStrings`).
//!
//! A small tokenizer instead of an XML dependency: an `Info.plist` is bounded to
//! 256 KiB and only `key`/`string` pairs directly inside the outer `dict` are
//! wanted. It never resolves external entities or document types. Like Go's
//! decoder, it stops at the first malformed construct and keeps what came before;
//! a binary property list therefore yields nothing.

use std::collections::BTreeMap;

enum Token<'a> {
    Start { name: &'a str, closed: bool },
    End(&'a str),
    Text(String),
}

struct Tokens<'a> {
    rest: &'a str,
}

/// Splits after the `>` that ends a tag or declaration, ignoring quoted ones.
fn tag_end(s: &str) -> Option<(&str, &str)> {
    let mut quote = None;
    for (i, c) in s.char_indices() {
        match (quote, c) {
            (None, '>') => return Some((&s[..i], &s[i + 1..])),
            (None, '<') => return None,
            (None, '"' | '\'') => quote = Some(c),
            (Some(q), c) if c == q => quote = None,
            _ => {}
        }
    }
    None
}

/// The local part of a qualified name.
fn local(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

fn unescape(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let (entity, after) = rest[at + 1..].split_once(';')?;
        out.push(match entity {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "apos" => '\'',
            "quot" => '"',
            _ => {
                let number = entity.strip_prefix('#')?;
                let code = match number.strip_prefix('x') {
                    Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                    None => number.parse().ok()?,
                };
                char::from_u32(code).filter(|c| allowed(*c))?
            }
        });
        rest = after;
    }
    out.push_str(rest);
    Some(out)
}

/// XML 1.0 character range.
fn allowed(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..)
}

fn text(raw: &str) -> Option<String> {
    raw.chars()
        .all(allowed)
        .then(|| raw.replace("\r\n", "\n").replace('\r', "\n"))
}

impl<'a> Tokens<'a> {
    /// `None` at the end of input or at the first malformed construct.
    fn next(&mut self) -> Option<Token<'a>> {
        loop {
            let s = self.rest;
            if s.is_empty() {
                return None;
            }
            if !s.starts_with('<') {
                let end = s.find('<').unwrap_or(s.len());
                self.rest = &s[end..];
                return Some(Token::Text(unescape(&text(&s[..end])?)?));
            }
            if let Some(comment) = s.strip_prefix("<!--") {
                self.rest = comment.split_once("-->")?.1;
            } else if let Some(data) = s.strip_prefix("<![CDATA[") {
                let (data, rest) = data.split_once("]]>")?;
                self.rest = rest;
                return Some(Token::Text(text(data)?));
            } else if let Some(instruction) = s.strip_prefix("<?") {
                self.rest = instruction.split_once("?>")?.1;
            } else if let Some(declaration) = s.strip_prefix("<!") {
                self.rest = tag_end(declaration)?.1;
            } else if let Some(end) = s.strip_prefix("</") {
                let (name, rest) = tag_end(end)?;
                self.rest = rest;
                return Some(Token::End(name.trim_end()));
            } else {
                let (tag, rest) = tag_end(&s[1..])?;
                self.rest = rest;
                let (tag, closed) = tag
                    .strip_suffix('/')
                    .map_or((tag, false), |open| (open, true));
                let name = tag.split(char::is_whitespace).next()?;
                if name.is_empty() {
                    return None;
                }
                return Some(Token::Start { name, closed });
            }
        }
    }

    /// The text directly inside the element just started, through its end tag.
    fn element_text(&mut self, name: &str, closed: bool) -> Option<String> {
        let mut out = String::new();
        if closed {
            return Some(out);
        }
        let mut open = vec![name];
        loop {
            match self.next()? {
                Token::Text(t) if open.len() == 1 => out.push_str(&t),
                Token::Text(_) => {}
                Token::Start { name, closed } => {
                    if !closed {
                        open.push(name);
                    }
                }
                Token::End(name) => {
                    if open.pop() != Some(name) {
                        return None;
                    }
                    if open.is_empty() {
                        return Some(out);
                    }
                }
            }
        }
    }
}

/// Strings keyed directly inside the outermost `dict`; nested dictionaries cannot
/// override them.
pub(super) fn strings(bytes: &[u8]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    // Text before the first invalid UTF-8 byte still counts, as in Go.
    let valid = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => std::str::from_utf8(&bytes[..e.valid_up_to()]).unwrap_or_default(),
    };
    let mut tokens = Tokens {
        rest: valid.strip_prefix('\u{feff}').unwrap_or(valid),
    };
    let mut open: Vec<&str> = Vec::new();
    let mut depth = 0usize;
    let mut key = String::new();
    while let Some(token) = tokens.next() {
        match token {
            Token::Text(_) => {}
            Token::End(name) => {
                if open.pop() != Some(name) {
                    break;
                }
                if local(name) == "dict" {
                    depth = depth.saturating_sub(1);
                }
            }
            Token::Start { name, closed } => match local(name) {
                "key" if depth == 1 => match tokens.element_text(name, closed) {
                    Some(text) => key = text,
                    None => break,
                },
                "string" if depth == 1 && !key.is_empty() => {
                    let Some(text) = tokens.element_text(name, closed) else {
                        break;
                    };
                    out.insert(std::mem::take(&mut key), text);
                }
                part => {
                    if !closed {
                        open.push(name);
                        if part == "dict" {
                            depth += 1;
                        }
                    }
                }
            },
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::strings;

    fn get(xml: &str, key: &str) -> Option<String> {
        strings(xml.as_bytes()).remove(key)
    }

    #[test]
    fn nested_keys_do_not_override_bundle_metadata() {
        let xml = "<plist><dict><key>CFBundleShortVersionString</key><string>1.2</string><key>Nested</key><dict><key>CFBundleShortVersionString</key><string>bad</string></dict><key>CFBundleDisplayName</key><string>A &amp; B</string></dict></plist>";
        assert_eq!(
            get(xml, "CFBundleShortVersionString").as_deref(),
            Some("1.2")
        );
        assert_eq!(get(xml, "CFBundleDisplayName").as_deref(), Some("A & B"));
    }

    #[test]
    fn reads_a_usual_info_plist() {
        let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<!-- a <comment> --><plist version=\"1.0\">\n<dict>\n\t<key>Flag</key>\n\t<true/>\n\t<key>Empty</key><string/>\n\t<key>Name</key>\n\t<string>caf\u{e9} &#x1F600; <![CDATA[<raw>]]></string>\n</dict>\n</plist>\n";
        assert_eq!(
            get(xml, "Name").as_deref(),
            Some("caf\u{e9} \u{1f600} <raw>")
        );
        assert_eq!(get(xml, "Empty").as_deref(), Some(""));
        assert_eq!(get(xml, "Flag"), None);
    }

    #[test]
    fn malformed_input_keeps_only_what_came_before() {
        let start = "<plist><dict><key>A</key><string>1</string>";
        for tail in [
            "<key>B</key><string>2",
            "<key>B</key><string>&nope;</string>",
            "</plist><key>B</key><string>2</string>",
            "<key>B</key><string>2</key>",
            "<",
            "<!DOCTYPE \"unclosed",
            "<key>B</key><string>\u{1}</string>",
        ] {
            let got = strings(format!("{start}{tail}").as_bytes());
            assert_eq!(got.get("A").map(String::as_str), Some("1"), "{tail}");
            assert_eq!(got.get("B"), None, "{tail}");
        }
        assert!(strings(b"bplist00\xd1\x01\x02").is_empty());
        assert!(strings(b"").is_empty());
    }
}
