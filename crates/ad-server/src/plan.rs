//! Plan routes (UI stage U3, ADR 0005), present only when the server was started
//! with `--enable-actions`. A plan names one exact file of one finding and is
//! saved as private metadata through `ad_actions::prepare`, the same code the
//! CLI uses. The target is only read; `approve` carries a plan out.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ad_actions::{Applied, Options, Refusal};
use ad_lang::Lang;
use ad_model::{Environment, Report};
use ad_scan::Cancel;
use ad_session::SessionStore;
use axum::Extension;
use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::response::Response;

use crate::{Shared, constant_time_eq, form, html_error, random_hex, redirect};

/// The CLI's defaults for `plan` and `apply`.
const MAX_READ_BYTES: i64 = 1 << 30;
pub(crate) const TIMEOUT: Duration = Duration::from_secs(30);
/// Forms that can be open at once; the oldest stops working first.
const MAX_TOKENS: usize = 32;

/// The signature of [`ad_actions::apply`].
pub type Apply = fn(&SessionStore, &Environment, &str, &str, &Cancel) -> Result<Applied, Refusal>;

/// What exists only with `--enable-actions`.
pub(crate) struct Actions {
    /// For plan forms, by scan and finding.
    pub(crate) plans: Tokens,
    /// For approval forms, by plan and its full hash.
    pub(crate) approvals: Tokens,
    pub(crate) apply: Apply,
}

/// Single-use tokens, each for one form about one subject. They come on top of
/// the server's form token.
#[derive(Default)]
pub(crate) struct Tokens(Mutex<VecDeque<(String, String)>>);

fn subject(kind: &str, item: &str) -> String {
    format!("{kind}/{item}")
}

impl Tokens {
    /// A fresh token for a form that is about to be shown.
    pub(crate) fn issue(&self, kind: &str, item: &str) -> Option<String> {
        let token = random_hex().ok()?;
        let mut open = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if open.len() >= MAX_TOKENS {
            open.pop_front();
        }
        open.push_back((subject(kind, item), token.clone()));
        Some(token)
    }

    /// Whether `token` was issued for this subject and not used yet; uses it up.
    pub(crate) fn take(&self, kind: &str, item: &str, token: &str) -> bool {
        let wanted = subject(kind, item);
        let mut open = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let found = open
            .iter()
            .position(|(subject, t)| *subject == wanted && constant_time_eq(t, token));
        found.and_then(|at| open.remove(at)).is_some()
    }
}

fn refused(lang: Lang, status: StatusCode, why: &str) -> Response {
    html_error(
        lang,
        status,
        &format!(
            "{not_created} {why}. {unchanged}",
            not_created = lang.pick("Plan not created:", "Rencana tidak dibuat:"),
            unchanged = lang.pick("No file was changed.", "Tidak ada file yang diubah.")
        ),
    )
}

fn refusal(lang: Lang, e: &Refusal) -> Response {
    let status = match e {
        Refusal::Invalid(_) => StatusCode::UNPROCESSABLE_ENTITY,
        Refusal::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
        Refusal::Unsupported(_) => StatusCode::NOT_IMPLEMENTED,
    };
    refused(lang, status, &lang.sentence(&e.to_string()))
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
    Extension(lang): Extension<Lang>,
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
        .is_some_and(|actions| actions.plans.take(&id, &finding, token))
    {
        return refused(
            lang,
            StatusCode::FORBIDDEN,
            lang.pick(
                "this form was already used or has expired; open the finding again",
                "formulir ini sudah dipakai atau kedaluwarsa; buka lagi halaman temuannya",
            ),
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
                lang.pick(
                    "choose one copy to move and another copy to keep",
                    "pilih satu salinan yang dipindah dan satu salinan lain yang tetap disimpan",
                )
                .into(),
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
        Ok(Err(e)) => refusal(lang, &e),
        Err(_) => refused(
            lang,
            StatusCode::INTERNAL_SERVER_ERROR,
            lang.pick("it stopped unexpectedly", "pembuatannya berhenti tiba-tiba"),
        ),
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
