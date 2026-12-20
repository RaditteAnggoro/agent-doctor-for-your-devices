//! JSON text exactly as Go's `encoding/json` writes it.

use std::io::{self, Write};

use ad_model::is_format;
use serde::Serialize;
use serde_json::Value;
use serde_json::ser::{Formatter, PrettyFormatter, Serializer};

/// Go's indented output plus a final newline. Invisible format characters are
/// written as `\uXXXX`: the decoded value stays exact, but the text cannot change
/// how a terminal shows it.
pub fn json<T: Serialize + ?Sized>(value: &T) -> serde_json::Result<String> {
    let pretty = Pretty(PrettyFormatter::new());
    let mut out = Vec::new();
    value.serialize(&mut Serializer::with_formatter(&mut out, pretty))?;
    out.push(b'\n');
    Ok(into_string(out))
}

/// Go's `json.Marshal` of one value.
pub(crate) fn compact(value: &Value) -> String {
    let mut out = Vec::new();
    // Writing a `Value` to memory cannot fail: its keys are strings.
    let _ = value.serialize(&mut Serializer::with_formatter(&mut out, Compact));
    into_string(out)
}

fn into_string(bytes: Vec<u8>) -> String {
    // The serializer and the escapes below write only whole UTF-8 characters.
    String::from_utf8(bytes).unwrap_or_default()
}

struct Compact;
struct Pretty(PrettyFormatter<'static>);

/// Writes `fragment`, escaping what Go's encoder escapes for HTML safety and,
/// if `visible`, format characters too.
fn fragment<W: Write + ?Sized>(w: &mut W, fragment: &str, visible: bool) -> io::Result<()> {
    let mut start = 0;
    for (i, c) in fragment.char_indices() {
        let escape =
            matches!(c, '<' | '>' | '&' | '\u{2028}' | '\u{2029}') || (visible && is_format(c));
        if escape {
            w.write_all(&fragment.as_bytes()[start..i])?;
            for unit in c.encode_utf16(&mut [0; 2]) {
                write!(w, "\\u{unit:04x}")?;
            }
            start = i + c.len_utf8();
        }
    }
    w.write_all(&fragment.as_bytes()[start..])
}

/// Go's shortest float text: an exponent only below 1e-6 or from 1e21.
fn number<W: Write + ?Sized>(w: &mut W, value: f64) -> io::Result<()> {
    let size = value.abs();
    if size != 0.0 && !(1e-6..1e21).contains(&size) {
        let text = format!("{value:e}");
        if size >= 1e21 {
            return w.write_all(text.replace('e', "e+").as_bytes());
        }
        return w.write_all(text.as_bytes());
    }
    write!(w, "{value}")
}

impl Formatter for Compact {
    fn write_f64<W: Write + ?Sized>(&mut self, w: &mut W, value: f64) -> io::Result<()> {
        number(w, value)
    }
    fn write_string_fragment<W: Write + ?Sized>(&mut self, w: &mut W, s: &str) -> io::Result<()> {
        fragment(w, s, false)
    }
}

impl Formatter for Pretty {
    fn write_f64<W: Write + ?Sized>(&mut self, w: &mut W, value: f64) -> io::Result<()> {
        number(w, value)
    }
    fn write_string_fragment<W: Write + ?Sized>(&mut self, w: &mut W, s: &str) -> io::Result<()> {
        fragment(w, s, true)
    }
    fn begin_array<W: Write + ?Sized>(&mut self, w: &mut W) -> io::Result<()> {
        self.0.begin_array(w)
    }
    fn end_array<W: Write + ?Sized>(&mut self, w: &mut W) -> io::Result<()> {
        self.0.end_array(w)
    }
    fn begin_array_value<W: Write + ?Sized>(&mut self, w: &mut W, first: bool) -> io::Result<()> {
        self.0.begin_array_value(w, first)
    }
    fn end_array_value<W: Write + ?Sized>(&mut self, w: &mut W) -> io::Result<()> {
        self.0.end_array_value(w)
    }
    fn begin_object<W: Write + ?Sized>(&mut self, w: &mut W) -> io::Result<()> {
        self.0.begin_object(w)
    }
    fn end_object<W: Write + ?Sized>(&mut self, w: &mut W) -> io::Result<()> {
        self.0.end_object(w)
    }
    fn begin_object_key<W: Write + ?Sized>(&mut self, w: &mut W, first: bool) -> io::Result<()> {
        self.0.begin_object_key(w, first)
    }
    fn begin_object_value<W: Write + ?Sized>(&mut self, w: &mut W) -> io::Result<()> {
        self.0.begin_object_value(w)
    }
    fn end_object_value<W: Write + ?Sized>(&mut self, w: &mut W) -> io::Result<()> {
        self.0.end_object_value(w)
    }
}
