//! `application/x-www-form-urlencoded` parsing for the UI forms. Small and
//! strict: bounded size, valid percent escapes and UTF-8, the server's form
//! token, or the form is refused.

use ad_lang::Lang;
use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::response::Response;

use crate::{Shared, constant_time_eq, html_error, text};

/// Body limit for forms without free text.
pub(crate) const SMALL: usize = 16 * 1024;

/// Reads a posted HTML form of at most `limit` bytes and checks its token.
pub(crate) async fn read(
    shared: &Shared,
    request: Request,
    limit: usize,
) -> Result<Vec<(String, String)>, Response> {
    let lang = request
        .extensions()
        .get::<Lang>()
        .copied()
        .unwrap_or_default();
    let urlencoded = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/x-www-form-urlencoded"));
    if !urlencoded {
        return Err(text(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "expected an HTML form",
        ));
    }
    let body = axum::body::to_bytes(request.into_body(), limit)
        .await
        .map_err(|_| text(StatusCode::PAYLOAD_TOO_LARGE, "form too large"))?;
    let pairs = std::str::from_utf8(&body)
        .ok()
        .and_then(pairs)
        .ok_or_else(|| {
            html_error(
                lang,
                StatusCode::BAD_REQUEST,
                lang.pick("malformed form", "isi formulir tidak bisa dibaca"),
            )
        })?;
    let token = first(&pairs, "token").unwrap_or_default();
    if !constant_time_eq(token, &shared.form_token) {
        return Err(html_error(
            lang,
            StatusCode::FORBIDDEN,
            lang.pick("this form has expired (the UI was restarted); reload the page and try again", "formulir ini kedaluwarsa (UI sudah dimulai ulang); muat ulang halamannya lalu coba lagi"),
        ));
    }
    Ok(pairs)
}

/// Decodes one percent-encoded component (`+` is a space).
pub(crate) fn decode(part: &str) -> Option<String> {
    let bytes = part.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = bytes.get(i + 1..i + 3)?;
                let hex = std::str::from_utf8(hex).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 2;
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// All `name=value` pairs in order, or `None` if any part is malformed.
pub(crate) fn pairs(body: &str) -> Option<Vec<(String, String)>> {
    body.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            Some((decode(k)?, decode(v)?))
        })
        .collect()
}

/// The first value for `name`.
pub(crate) fn first<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

#[cfg(test)]
mod tests {
    use super::{decode, first, pairs};

    #[test]
    fn decodes_strictly() {
        assert_eq!(decode("a+b%2Fc%C3%A9").as_deref(), Some("a b/cé"));
        assert_eq!(decode("%"), None);
        assert_eq!(decode("%zz"), None);
        assert_eq!(decode("%ff"), None, "invalid UTF-8");
        let p = pairs("token=x&root=%2FUsers%2Fa+b&feature=junk&feature=duplicates")
            .unwrap_or_default();
        assert_eq!(first(&p, "root"), Some("/Users/a b"));
        assert_eq!(p.iter().filter(|(k, _)| k == "feature").count(), 2);
        assert!(pairs("a=%G0").is_none());
    }
}
