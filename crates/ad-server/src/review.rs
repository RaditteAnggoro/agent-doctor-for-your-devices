//! Review routes (UI stage U2, ADR 0005): record one of Go's four review
//! decisions for a finding, or close a session's review. Both only write the
//! session's `<id>.review.json` through `ad-session`, with Go's lock, checks and
//! messages; no file, app or process is touched.

use std::sync::Arc;

use ad_lang::Lang;
use ad_session::SessionError;
use axum::Extension;
use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::response::Response;

use crate::{Shared, form, html_error, redirect};

/// A note may be 8192 bytes; percent-encoding can triple that.
const MAX_REVIEW_FORM_BYTES: usize = 64 * 1024;

fn refusal(lang: Lang, e: &SessionError) -> Response {
    let status = match e {
        SessionError::InvalidId | SessionError::InvalidDecision | SessionError::NoteTooLong => {
            StatusCode::BAD_REQUEST
        }
        SessionError::FindingNotInScan => StatusCode::NOT_FOUND,
        SessionError::Cancelled | SessionError::Busy(_) => StatusCode::CONFLICT,
        e if e.is_not_found() => StatusCode::NOT_FOUND,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let e = lang.sentence(&e.to_string()).into_owned();
    html_error(
        lang,
        status,
        &format!(
            "{unsaved} {e}",
            unsaved = lang.pick("Decision not saved:", "Keputusan tidak disimpan:")
        ),
    )
}

/// `POST /s/{id}/d/{finding}/review`: save the decision, then show the finding.
pub(crate) async fn save(
    State(shared): State<Arc<Shared>>,
    Extension(lang): Extension<Lang>,
    Path((id, finding)): Path<(String, String)>,
    request: Request,
) -> Response {
    let pairs = match form::read(&shared, request, MAX_REVIEW_FORM_BYTES).await {
        Ok(pairs) => pairs,
        Err(refusal) => return refusal,
    };
    let decision = form::first(&pairs, "decision").unwrap_or_default();
    // Browsers send textarea line breaks as CRLF; the CLI writes LF.
    let note = form::first(&pairs, "note")
        .unwrap_or_default()
        .replace("\r\n", "\n");
    match shared.store.review(&id, &finding, decision, &note) {
        Ok(()) => redirect(&format!("/s/{id}/d/{finding}?saved=1#decision")),
        Err(e) => refusal(lang, &e),
    }
}

/// `POST /s/{id}/cancel`: close the session's review (Go `session cancel`).
pub(crate) async fn close(
    State(shared): State<Arc<Shared>>,
    Extension(lang): Extension<Lang>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    let pairs = match form::read(&shared, request, form::SMALL).await {
        Ok(pairs) => pairs,
        Err(refusal) => return refusal,
    };
    if form::first(&pairs, "confirm") != Some("yes") {
        return html_error(
            lang,
            StatusCode::BAD_REQUEST,
            lang.pick(
                "Tick the confirmation first to close the review session.",
                "Centang konfirmasi dulu untuk menutup sesi tinjauan.",
            ),
        );
    }
    match shared.store.cancel(&id) {
        Ok(()) => redirect(&format!("/s/{id}")),
        Err(e) => refusal(lang, &e),
    }
}
