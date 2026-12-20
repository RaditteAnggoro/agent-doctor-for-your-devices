//! The display language: English unless the reader picked Indonesian. The choice
//! is one cookie of this server; it changes words, never what a request may do.

use ad_lang::Lang;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, Method, header};
use axum::response::Response;

use crate::{cookies, post_allowed, redirect};

const COOKIE: &str = "ad_lang";
const ONE_YEAR: u32 = 365 * 24 * 60 * 60;

/// The language of a request.
pub(crate) fn chosen(headers: &HeaderMap) -> Lang {
    cookies(headers, COOKIE)
        .find_map(Lang::parse)
        .unwrap_or_default()
}

/// Answers the header's `?lang=` links: remember the choice and show the page
/// again. `None` for every other request.
pub(crate) fn switch(request: &Request) -> Option<Response> {
    if !matches!(*request.method(), Method::GET | Method::HEAD) {
        return None;
    }
    let lang = request
        .uri()
        .query()?
        .split('&')
        .find_map(|pair| pair.strip_prefix("lang="))
        .and_then(Lang::parse)?;
    let mut response = redirect(page_at(request.uri().path())?);
    let cookie = format!(
        "{COOKIE}={}; HttpOnly; SameSite=Strict; Path=/; Max-Age={ONE_YEAR}",
        lang.code()
    );
    let value = HeaderValue::from_str(&cookie).ok()?;
    response.headers_mut().insert(header::SET_COOKIE, value);
    Some(response)
}

/// The page to return to. Only this server's own pages, so the link cannot lead
/// anywhere else. A refused form is shown at its `POST` address, which has no
/// page of its own; its parent does.
fn page_at(path: &str) -> Option<&str> {
    let known = matches!(path, "/" | "/scan" | "/scan/status" | "/scan/cancel")
        || path.starts_with("/s/")
        || path.starts_with("/plans/");
    if !known {
        return None;
    }
    if path != "/scan" && post_allowed(path) {
        return path.rsplit_once('/').map(|(parent, _)| parent);
    }
    Some(path)
}

#[cfg(test)]
mod tests {
    use super::page_at;

    #[test]
    fn the_switch_returns_only_to_this_servers_pages() {
        for (path, page) in [
            ("/", Some("/")),
            ("/scan", Some("/scan")),
            ("/scan/cancel", Some("/scan")),
            ("/s/a/f/junk", Some("/s/a/f/junk")),
            ("/s/a/cancel", Some("/s/a")),
            ("/s/a/d/J-1/review", Some("/s/a/d/J-1")),
            ("/plans/p-1/apply", Some("/plans/p-1")),
            ("//invalid.test/", None),
            ("/auth", None),
            ("/api/sessions", None),
            ("/assets/app.css", None),
        ] {
            assert_eq!(page_at(path), page, "{path}");
        }
    }
}
