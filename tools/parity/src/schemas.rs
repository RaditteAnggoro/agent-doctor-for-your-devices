//! Checks JSON against the published `schemas/`. It knows only the vocabulary those
//! files use and refuses anything else, so a new keyword cannot pass unnoticed.

use std::fs;
use std::path::Path;

use serde_json::Value;

/// What in `value` breaks the schema file, if anything.
pub fn check(schema: &str, value: &Value) -> Result<(), String> {
    against(&load(schema)?, value, "")
}

fn load(name: &str) -> Result<Value, String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas")
        .join(name);
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{name}: {e}"))
}

fn against(schema: &Value, value: &Value, at: &str) -> Result<(), String> {
    let wrong = |why: String| Err(format!("{at}: {why}"));
    let Some(rules) = schema.as_object() else {
        return wrong("schema is not an object".into());
    };
    let number = value.as_f64();
    for (rule, want) in rules {
        let size = want.as_u64().and_then(|n| usize::try_from(n).ok());
        let ok = match rule.as_str() {
            "$schema" | "$id" | "title" | "description" | "format" | "properties" => true,
            "$ref" => {
                against(&load(want.as_str().unwrap_or_default())?, value, at)?;
                true
            }
            "oneOf" | "anyOf" => {
                let results: Vec<_> = list(want).iter().map(|s| against(s, value, at)).collect();
                let matches = results.iter().filter(|r| r.is_ok()).count();
                if matches == 0 {
                    let why: Vec<_> = results.into_iter().filter_map(Result::err).collect();
                    return wrong(format!("no choice fits ({})", why.join("; ")));
                }
                rule == "anyOf" || matches == 1
            }
            "const" => value == want,
            "enum" => list(want).contains(value),
            "type" => match want {
                Value::Array(kinds) => kinds.iter().any(|kind| is(value, kind)),
                kind => is(value, kind),
            },
            "pattern" => value
                .as_str()
                .is_none_or(|text| fits(want.as_str().unwrap_or_default(), text)),
            "minimum" => number.is_none_or(|n| want.as_f64().is_some_and(|min| n >= min)),
            "maximum" => number.is_none_or(|n| want.as_f64().is_some_and(|max| n <= max)),
            "minItems" => value
                .as_array()
                .is_none_or(|items| size.is_some_and(|min| items.len() >= min)),
            "maxItems" => value
                .as_array()
                .is_none_or(|items| size.is_some_and(|max| items.len() <= max)),
            "items" => {
                for (i, item) in list(value).iter().enumerate() {
                    against(want, item, &format!("{at}/{i}"))?;
                }
                true
            }
            "required" => list(want).iter().all(|key| {
                !value.is_object() || value.get(key.as_str().unwrap_or_default()).is_some()
            }),
            "additionalProperties" => true,
            other => return Err(format!("schema uses the unknown keyword {other:?}")),
        };
        if !ok {
            return wrong(format!("{rule} {want}"));
        }
    }
    let extra = rules.get("additionalProperties");
    for (key, item) in value.as_object().into_iter().flatten() {
        let at = format!("{at}/{key}");
        match (schema["properties"].get(key), extra) {
            (Some(schema), _) => against(schema, item, &at)?,
            (None, Some(Value::Bool(false))) => return Err(format!("{at}: not in the schema")),
            (None, Some(schema @ Value::Object(_))) => against(schema, item, &at)?,
            _ => {}
        }
    }
    Ok(())
}

fn list(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

fn is(value: &Value, kind: &Value) -> bool {
    match kind.as_str() {
        Some("null") => value.is_null(),
        Some("string") => value.is_string(),
        Some("boolean") => value.is_boolean(),
        Some("number") => value.is_number(),
        Some("integer") => value.is_i64() || value.is_u64(),
        Some("object") => value.is_object(),
        Some("array") => value.is_array(),
        _ => false,
    }
}

/// `^literal[class]{n}[class]{n,m}…$` or `^(this|that)$`, the only pattern shapes the schemas use.
fn fits(pattern: &str, text: &str) -> bool {
    let Some(whole) = pattern.strip_prefix('^').and_then(|p| p.strip_suffix('$')) else {
        return false;
    };
    match whole.strip_prefix('(').and_then(|p| p.strip_suffix(')')) {
        Some(choices) => choices.split('|').any(|choice| sequence(choice, text)),
        None => sequence(whole, text),
    }
}

fn sequence(mut rest: &str, text: &str) -> bool {
    let mut text = text.chars();
    while let Some(next) = rest.chars().next() {
        let Some((class, after)) = rest.strip_prefix('[').and_then(|r| r.split_once(']')) else {
            // A backslash makes the next character literal.
            rest = rest.strip_prefix('\\').unwrap_or(rest);
            let literal = rest.chars().next().unwrap_or(next);
            if text.next() != Some(literal) {
                return false;
            }
            rest = rest.get(literal.len_utf8()..).unwrap_or_default();
            continue;
        };
        let (least, most, after) = match after.strip_prefix('{').and_then(|r| r.split_once('}')) {
            Some((count, after)) => {
                let (least, most) = count.split_once(',').unwrap_or((count, count));
                let number = |n: &str| n.parse().unwrap_or(usize::MAX);
                (number(least), number(most), after)
            }
            None => (1, 1, after),
        };
        // Greedy without going back: enough while nothing in the same class follows.
        let mut seen = 0;
        while seen < most && text.clone().next().is_some_and(|c| in_class(class, c)) {
            text.next();
            seen += 1;
        }
        if seen < least {
            return false;
        }
        rest = after;
    }
    text.next().is_none()
}

fn in_class(class: &str, c: char) -> bool {
    let class: Vec<char> = class.chars().collect();
    let mut i = 0;
    while i < class.len() {
        if class.get(i + 1) == Some(&'-') && i + 2 < class.len() {
            if (class[i]..=class[i + 2]).contains(&c) {
                return true;
            }
            i += 3;
        } else {
            if class[i] == c {
                return true;
            }
            i += 1;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(share: bool) -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../examples/sample-findings.json"
        );
        let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let report = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}"));
        let text = ad_report::render(&report, "json", "", share).unwrap_or_else(|e| panic!("{e}"));
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn reports_match_the_published_schema() {
        const REPORT: &str = "scan-report.schema.json";
        for share in [false, true] {
            let mut value = sample(share);
            assert_eq!(check(REPORT, &value), Ok(()), "share-safe {share}");
            value["actual_changes"]["files_removed"] = 1.into();
            assert!(check(REPORT, &value).is_err(), "a scan changes nothing");
        }
        let mut value = sample(false);
        if let Some(finding) = value["results"][0]["findings"][0].as_object_mut() {
            finding.remove("junk");
        }
        assert!(
            check(REPORT, &value).is_err(),
            "a finding needs its evidence"
        );
        for (name, json) in crate::scans::run_all().unwrap_or_else(|e| panic!("{e}")) {
            let value = serde_json::from_str(&json).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(check(REPORT, &value), Ok(()), "{name}");
        }
    }

    #[test]
    fn patterns_are_exact() {
        let plan = "^plan-[a-f0-9]{4}$";
        assert!(fits(plan, "plan-09af"));
        for bad in [
            "plan-09a",
            "plan-09aff",
            "plan-09ag",
            "xplan-09af",
            "plan-09af\n",
        ] {
            assert!(!fits(plan, bad), "{bad:?}");
        }
        let digest = r"^([a-f0-9]{4}|\[REDACTED\])$";
        assert!(fits(digest, "09af") && fits(digest, "[REDACTED]"));
        assert!(!fits(digest, "REDACTED") && !fits(digest, "09af|"));
        let id = "^[A-Za-z0-9][A-Za-z0-9_-]{0,3}$";
        assert!(fits(id, "a") && fits(id, "a_-9"));
        assert!(!fits(id, "") && !fits(id, "_a") && !fits(id, "abcde") && !fits(id, "a.b"));
        assert!(fits("^[JAD]-[0-9]{2}$", "D-01") && !fits("^[JAD]-[0-9]{2}$", "P-01"));
    }
}
