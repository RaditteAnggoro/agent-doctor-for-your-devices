//! The display language: English by default, Indonesian on request.
//!
//! Collectors, plans and saved files always hold the English text, which stays
//! identical to the Go version and is what a plan's approval hash covers. This
//! crate only chooses what a reader sees. Text it does not know, such as a path,
//! a name or a message from the operating system, is returned unchanged.

mod catalog;

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::LazyLock;

use catalog::{CODES, SENTENCES};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Lang {
    #[default]
    En,
    Id,
}

impl Lang {
    /// Reads `en` or `id`.
    pub fn parse(code: &str) -> Option<Self> {
        match code {
            "en" => Some(Self::En),
            "id" => Some(Self::Id),
            _ => None,
        }
    }

    /// The language code for `--lang`, the cookie and `<html lang>`.
    pub fn code(self) -> &'static str {
        self.pick("en", "id")
    }

    /// The text for this language.
    pub fn pick<T>(self, en: T, id: T) -> T {
        match self {
            Self::En => en,
            Self::Id => id,
        }
    }

    /// A sentence this tool wrote into a report, plan or error. Never call it on
    /// names or paths.
    pub fn sentence(self, text: &str) -> Cow<'_, str> {
        match self {
            Self::En => Cow::Borrowed(text),
            Self::Id => indonesian(text, 0).map_or(Cow::Borrowed(text), Cow::Owned),
        }
    }

    /// A fixed code such as `NEEDS_REVIEW` or `MODERATE`.
    pub fn status(self, code: &str) -> &str {
        match self {
            Self::En => code,
            Self::Id => CODES
                .iter()
                .find(|(en, _)| *en == code)
                .map_or(code, |(_, id)| id),
        }
    }
}

/// `format!` with one literal per language.
#[macro_export]
macro_rules! tr {
    ($lang:expr, $en:literal, $id:literal $(, $($arg:tt)*)?) => {
        match $lang {
            $crate::Lang::En => format!($en $(, $($arg)*)?),
            $crate::Lang::Id => format!($id $(, $($arg)*)?),
        }
    };
}

static EXACT: LazyLock<HashMap<&str, &str>> = LazyLock::new(|| {
    SENTENCES
        .iter()
        .copied()
        .filter(|(en, _)| !en.contains("{}"))
        .collect()
});

/// Nested sentences are at most a few levels deep; the bound keeps crafted text cheap.
const MAX_DEPTH: usize = 4;

fn indonesian(text: &str, depth: usize) -> Option<String> {
    if text.is_empty() || depth > MAX_DEPTH {
        return None;
    }
    if let Some(id) = EXACT.get(text) {
        return Some((*id).to_owned());
    }
    let nested = |part: &str| indonesian(part, depth + 1).unwrap_or_else(|| part.to_owned());
    for (en, id) in SENTENCES.iter().filter(|(en, _)| en.contains("{}")) {
        if let Some(values) = captures(en, text) {
            return Some(fill(id, &values, &nested));
        }
    }
    // Some messages are a known sentence followed by more text.
    text.match_indices(". ")
        .find_map(|(at, _)| Some((EXACT.get(&text[..=at])?, &text[at + 2..])))
        .map(|(id, rest)| format!("{id} {}", nested(rest)))
}

/// The text at each `{}` of `pattern`, if the whole of `text` fits it.
fn captures<'t>(pattern: &str, text: &'t str) -> Option<Vec<&'t str>> {
    let mut parts = pattern.split("{}");
    let mut rest = text.strip_prefix(parts.next()?)?;
    let mut parts = parts.peekable();
    let mut values = Vec::new();
    while let Some(part) = parts.next() {
        let at = if parts.peek().is_none() {
            rest.ends_with(part).then(|| rest.len() - part.len())?
        } else {
            rest.find(part)?
        };
        values.push(&rest[..at]);
        rest = &rest[at + part.len()..];
    }
    Some(values)
}

/// Puts values into `{}` as they are, and into `{t}` after looking them up too.
fn fill(pattern: &str, values: &[&str], nested: &dyn Fn(&str) -> String) -> String {
    let mut out = String::new();
    let mut rest = pattern;
    for value in values {
        let Some(at) = rest.find('{') else { break };
        out.push_str(&rest[..at]);
        if rest[at..].starts_with("{t}") {
            out.push_str(&nested(value));
            rest = &rest[at + 3..];
        } else {
            out.push_str(value);
            rest = &rest[at + 2..];
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn english_is_the_default_and_never_changes_text() {
        assert_eq!(Lang::default(), Lang::En);
        for (en, _) in SENTENCES {
            assert_eq!(Lang::En.sentence(en), *en);
        }
        assert_eq!(Lang::En.status("NEEDS_REVIEW"), "NEEDS_REVIEW");
        assert_eq!(Lang::parse("id"), Some(Lang::Id));
        assert_eq!(Lang::parse("ID"), None);
    }

    #[test]
    fn values_move_into_the_translation_unchanged() {
        let id = |text: &str| Lang::Id.sentence(text).into_owned();
        assert_eq!(
            id("directory inaccessible: \"/a <b>: {} {t}\""),
            "folder tidak bisa dibuka: \"/a <b>: {} {t}\""
        );
        assert_eq!(id("Manual review: log"), "Tinjauan manual: log");
        assert_eq!(id("2 distinct files"), "2 file berbeda");
        // A nested sentence is translated too.
        assert_eq!(
            id("Running state unknown: Process comm metadata unavailable; running state unknown."),
            "Status berjalan tidak diketahui: Metadata proses tidak tersedia; status berjalan tidak diketahui."
        );
        // A known sentence followed by another one, and by unknown text.
        let moved = "Selected item moved to native OS Trash. Restore manually from Trash to the recorded original path if needed; do not empty Trash.";
        let both = id(&format!(
            "{moved} The item in Trash could not be read back to confirm it."
        ));
        assert!(
            both.starts_with("Item yang dipilih sudah dipindahkan")
                && both.ends_with("memastikannya."),
            "{both}"
        );
        assert!(id(&format!("{moved} Zzz.")).ends_with(" Zzz."));
    }

    #[test]
    fn unknown_text_stays_as_it_is() {
        for text in ["", "/Users/x/log", "tidak dikenal", "{}", "…: é"] {
            assert_eq!(Lang::Id.sentence(text), text);
            assert_eq!(Lang::Id.status(text), text);
        }
    }

    #[test]
    fn every_entry_is_complete() {
        let mut seen = std::collections::HashSet::new();
        for (en, id) in SENTENCES {
            assert!(seen.insert(en), "listed twice: {en}");
            assert_ne!(en, id);
            assert!(!id.is_empty());
            let holes = id.matches("{}").count() + id.matches("{t}").count();
            assert_eq!(en.matches("{}").count(), holes, "{en}");
            assert!(!en.contains("{t}"), "{en}");
            // No other entry may catch this sentence first.
            let sample = en.replace("{}", "7");
            let want = id.replace("{}", "7").replace("{t}", "7");
            assert_eq!(Lang::Id.sentence(&sample), want);
        }
    }
}
