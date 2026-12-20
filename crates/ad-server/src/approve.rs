//! Approving one saved plan (UI stage U4, ADR 0005), present only with
//! `--enable-actions`. The page shows the whole plan; the form needs the first
//! characters of its hash typed in and a single-use token bound to that hash.
//! Every action rule stays in `ad_actions::apply`, the code the CLI uses.

use std::sync::Arc;
use std::time::SystemTime;

use ad_actions::Refusal;
use ad_lang::Lang;
use ad_model::Plan;
use ad_scan::Cancel;
use ad_web::PlanState;
use axum::Extension;
use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::response::Response;

use crate::plan::TIMEOUT;
use crate::{Shared, form, html, html_error, redirect};

/// What the page may offer when nothing is recorded about the plan yet.
#[derive(Clone, Copy, PartialEq)]
enum Offer {
    Form,
    /// An attempt may be running, or its record failed: no form and no claim.
    Nothing,
}

fn load(lang: Lang, shared: &Shared, id: &str) -> Result<Plan, Response> {
    ad_actions::load(&shared.store, id).map_err(|e| match e {
        Refusal::Storage(_) => html_error(
            lang,
            StatusCode::NOT_FOUND,
            lang.pick(
                "plan not found or unreadable",
                "rencana tidak ada atau tidak bisa dibaca",
            ),
        ),
        e => html_error(lang, StatusCode::UNPROCESSABLE_ENTITY, &e.to_string()),
    })
}

/// The plan with what is recorded about it now.
fn page(
    lang: Lang,
    shared: &Shared,
    plan: &Plan,
    status: StatusCode,
    problem: Option<&str>,
    offer: Offer,
) -> Response {
    let journal = ad_actions::journal(&shared.store, plan);
    let unreadable;
    let token;
    let state = match &journal {
        Ok(Some(outcome)) => PlanState::Attempted(outcome),
        Err(e) => {
            unreadable = e.to_string();
            PlanState::Unreadable(&unreadable)
        }
        // A marker without a journal entry: started, with an unknown result.
        Ok(None) if offer == Offer::Nothing || ad_actions::attempted(&shared.store, plan) => {
            PlanState::Unsettled
        }
        Ok(None) if ad_actions::expired(plan, SystemTime::now()) => PlanState::Expired,
        Ok(None) if plan.action != "TRASH_FILE" => PlanState::CliOnly,
        Ok(None) => {
            token = shared
                .actions
                .as_ref()
                .and_then(|a| a.approvals.issue(&plan.id, &plan.approval_hash))
                .unwrap_or_default();
            PlanState::Ready {
                token: &shared.form_token,
                approve_token: &token,
            }
        }
    };
    html(status, ad_web::plan_page(lang, plan, &state, problem))
}

/// `GET /plans/{id}`: the complete saved plan, and its result once attempted.
pub(crate) async fn show(
    State(shared): State<Arc<Shared>>,
    Extension(lang): Extension<Lang>,
    Path(id): Path<String>,
) -> Response {
    match load(lang, &shared, &id) {
        Ok(plan) => page(lang, &shared, &plan, StatusCode::OK, None, Offer::Form),
        Err(response) => response,
    }
}

/// `POST /plans/{id}/apply`: carry out the plan that was shown, then show its
/// journal entry.
pub(crate) async fn apply(
    State(shared): State<Arc<Shared>>,
    Extension(lang): Extension<Lang>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    let pairs = match form::read(&shared, request, form::SMALL).await {
        Ok(pairs) => pairs,
        Err(refusal) => return refusal,
    };
    let plan = match load(lang, &shared, &id) {
        Ok(plan) => plan,
        Err(response) => return response,
    };
    let token = form::first(&pairs, "approve_token").unwrap_or_default();
    let Some(actions) = shared
        .actions
        .as_ref()
        .filter(|a| a.approvals.take(&plan.id, &plan.approval_hash, token))
    else {
        // Also the second half of a double click, so it says nothing about files.
        let why = lang.pick("This form was already used or has expired, so this request ran nothing.", "Formulir ini sudah dipakai atau kedaluwarsa, jadi permintaan ini tidak menjalankan apa pun.");
        return page(
            lang,
            &shared,
            &plan,
            StatusCode::FORBIDDEN,
            Some(why),
            Offer::Nothing,
        );
    };
    // About this request only: another tab may have carried the plan out already.
    let refused = |why: &str| {
        let why = format!(
            "{unmoved} {why}.",
            unmoved = lang.pick(
                "This request moved no file:",
                "Permintaan ini tidak memindahkan file apa pun:"
            )
        );
        let status = StatusCode::UNPROCESSABLE_ENTITY;
        page(lang, &shared, &plan, status, Some(&why), Offer::Form)
    };
    if plan.action != "TRASH_FILE" {
        return refused(lang.pick(
            "this plan can only be run from the CLI",
            "rencana ini hanya bisa dijalankan lewat CLI",
        ));
    }
    if form::first(&pairs, "backup") != Some("yes") {
        return refused(lang.pick(
            "tick first that you checked your backups",
            "centang dulu bahwa cadangannya sudah dicek",
        ));
    }
    let code = form::first(&pairs, "code").unwrap_or_default().trim();
    let wanted = ad_web::approval_code(&plan);
    if wanted.is_empty() || !code.eq_ignore_ascii_case(wanted) {
        return refused(lang.pick(
            "the typed code does not match the start of this plan's hash",
            "kode yang diketik tidak cocok dengan awal hash rencana ini",
        ));
    }

    let run = actions.apply;
    let (worker, hash) = (shared.clone(), plan.approval_hash.clone());
    // Runs to its end and writes its journal even if the browser goes away.
    let work = move || {
        let env = worker.env.get_or_init(ad_platform::detect);
        run(
            &worker.store,
            env,
            &id,
            &hash,
            &Cancel::with_timeout(TIMEOUT),
        )
    };
    let (status, why) = match tokio::task::spawn_blocking(work).await {
        Ok(Ok(_)) => return redirect(&format!("/plans/{}", plan.id)),
        // `Invalid` and `Unsupported` always come before anything is dispatched.
        Ok(Err(e @ (Refusal::Invalid(_) | Refusal::Unsupported(_)))) => {
            return refused(&lang.sentence(&e.to_string()));
        }
        Ok(Err(Refusal::Storage(why))) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!(
                "{stopped} {}",
                lang.sentence(&why),
                stopped = lang.pick(
                    "Stopped because of a problem with the session records:",
                    "Berhenti karena catatan sesi bermasalah:"
                )
            ),
        ),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            lang.pick(
                "The process stopped unexpectedly, so the result is uncertain.",
                "Prosesnya berhenti tiba-tiba, jadi hasilnya tidak pasti.",
            )
            .to_owned(),
        ),
    };
    page(lang, &shared, &plan, status, Some(&why), Offer::Nothing)
}
