//! Plan routes (UI stage U3, ADR 0005), present only when the server was started
//! with `--enable-actions`. A plan names one exact file of one finding and is
//! saved as private metadata through `ad_actions::prepare`, the same code the
//! CLI uses. The target is only read. No route here can apply a plan.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use ad_actions::{Options, Refusal};
use ad_model::Report;
use ad_scan::Cancel;
use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::response::Response;

use crate::{Shared, constant_time_eq, form, html, html_error, random_hex, redirect};

/// The CLI's defaults for `plan`.
const MAX_READ_BYTES: i64 = 1 << 30;
const TIMEOUT: Duration = Duration::from_secs(30);
/// Forms that can be open at once; the oldest stops working first.
const MAX_TOKENS: usize = 32;

/// Single-use tokens, each for the plan form of one finding. They come on top of
/// the server's form token.
#[derive(Default)]
pub(crate) struct Tokens(Mutex<VecDeque<(String, String)>>);

fn subject(scan: &str, finding: &str) -> String {
    format!("{scan}/{finding}")
}

impl Tokens {
    /// A fresh token for a form that is about to be shown.
    pub(crate) fn issue(&self, scan: &str, finding: &str) -> Option<String> {
        let token = random_hex().ok()?;
        let mut open = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if open.len() >= MAX_TOKENS {
            open.pop_front();
        }
        open.push_back((subject(scan, finding), token.clone()));
        Some(token)
    }

    /// Whether `token` was issued for this finding and not used yet; uses it up.
    fn take(&self, scan: &str, finding: &str, token: &str) -> bool {
        let wanted = subject(scan, finding);
        let mut open = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let found = open
            .iter()
            .position(|(subject, t)| *subject == wanted && constant_time_eq(t, token));
        found.and_then(|at| open.remove(at)).is_some()
    }
}

fn refused(status: StatusCode, why: &str) -> Response {
    html_error(
        status,
        &format!("Rencana tidak dibuat: {why}. Tidak ada file yang diubah."),
    )
}

fn refusal(e: &Refusal) -> Response {
    let status = match e {
        Refusal::Invalid(_) => StatusCode::UNPROCESSABLE_ENTITY,
        Refusal::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
        Refusal::Unsupported(_) => StatusCode::NOT_IMPLEMENTED,
    };
    refused(status, &e.to_string())
}

/// The exact target and retained paths. The form sends positions in the saved
/// finding, never paths, so only recorded files can be named.
fn chosen(
    report: &Report,
    finding: &str,
    target: Option<usize>,
    keep: Option<usize>,
) -> Option<(String, String)> {
    let finding = report.finding(finding)?;
    if let Some(duplicate) = &finding.duplicate {
        let member = |at: usize| duplicate.members.get(at).map(|m| m.path.clone());
        let (target, keep) = (target?, keep?);
        if target == keep {
            return None;
        }
        return Some((member(target)?, member(keep)?));
    }
    let junk = finding.junk.as_ref()?;
    Some((junk.file.path.clone(), String::new()))
}

/// `POST /s/{id}/d/{finding}/plan`: save a plan, then show it.
pub(crate) async fn create(
    State(shared): State<Arc<Shared>>,
    Path((id, finding)): Path<(String, String)>,
    request: Request,
) -> Response {
    let pairs = match form::read(&shared, request, form::SMALL).await {
        Ok(pairs) => pairs,
        Err(refusal) => return refusal,
    };
    let token = form::first(&pairs, "plan_token").unwrap_or_default();
    if !shared
        .actions
        .as_ref()
        .is_some_and(|tokens| tokens.take(&id, &finding, token))
    {
        return refused(
            StatusCode::FORBIDDEN,
            "formulir ini sudah dipakai atau kedaluwarsa; buka lagi halaman temuannya",
        );
    }
    let index = |name: &str| form::first(&pairs, name).and_then(|v| v.parse().ok());
    let (target, keep) = (index("target"), index("keep"));
    let backup_reviewed = form::first(&pairs, "backup") == Some("yes");
    let work = move || {
        let report = shared
            .store
            .load(&id)
            .map_err(|e| Refusal::Storage(e.to_string()))?;
        let Some((target, retain)) = chosen(&report, &finding, target, keep) else {
            return Err(Refusal::Invalid(
                "pilih satu salinan yang dipindah dan satu salinan lain yang tetap disimpan".into(),
            ));
        };
        let options = Options {
            action: "trash".into(),
            target,
            retain,
            backup_reviewed,
            bundle_only: false,
            max_read_bytes: MAX_READ_BYTES,
        };
        ad_actions::prepare(
            &shared.store,
            shared.env.get_or_init(ad_platform::detect),
            &id,
            &finding,
            &options,
            &Cancel::with_timeout(TIMEOUT),
        )
    };
    // Hashing up to 1 GiB must not hold up the other pages.
    match tokio::task::spawn_blocking(work).await {
        Ok(Ok(plan)) => redirect(&format!("/plans/{}", plan.id)),
        Ok(Err(e)) => refusal(&e),
        Err(_) => refused(
            StatusCode::INTERNAL_SERVER_ERROR,
            "pembuatannya berhenti tiba-tiba",
        ),
    }
}

/// `GET /plans/{id}`: the complete saved plan.
pub(crate) async fn show(State(shared): State<Arc<Shared>>, Path(id): Path<String>) -> Response {
    match ad_actions::load(&shared.store, &id) {
        Ok(plan) => {
            let expired = ad_actions::expired(&plan, SystemTime::now());
            html(StatusCode::OK, ad_web::plan_page(&plan, expired))
        }
        Err(Refusal::Storage(_)) => {
            html_error(StatusCode::NOT_FOUND, "plan not found or unreadable")
        }
        Err(e) => html_error(StatusCode::UNPROCESSABLE_ENTITY, &e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_TOKENS, Tokens};

    #[test]
    fn tokens_work_once_for_their_finding_and_are_bounded() {
        let tokens = Tokens::default();
        let first = tokens.issue("s", "J-1").unwrap_or_default();
        assert!(!tokens.take("s", "J-2", &first) && !tokens.take("s", "J-1", ""));
        assert!(tokens.take("s", "J-1", &first) && !tokens.take("s", "J-1", &first));
        let oldest = tokens.issue("s", "J-1").unwrap_or_default();
        for _ in 0..MAX_TOKENS {
            tokens.issue("s", "J-1");
        }
        assert!(!tokens.take("s", "J-1", &oldest));
    }
}
