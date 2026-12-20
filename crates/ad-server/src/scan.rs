//! Scan routes (UI stage U1, ADR 0005): a form to choose a folder, one scan at
//! a time on a worker thread, a self-refreshing progress page and a cancel
//! button. The scan uses the same pipeline as the CLI (`ad_features::run`) and
//! only reads; its report is saved as a new private session.

use std::path::PathBuf;
use std::sync::{Arc, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ad_features::run::{self, Request as ScanRequest};
use ad_lang::Lang;
use ad_scan::Cancel;
use ad_web::{QuickRoot, ScanForm, ScanProgress};
use axum::Extension;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::Response;

use crate::{Shared, form, html, html_error, redirect};

#[derive(Debug)]
pub(crate) struct Job {
    cancel: Cancel,
    started: Instant,
    roots: Vec<String>,
    features: Vec<String>,
    timeout: Duration,
    cancelling: bool,
    /// `Ok(scan_id)` once saved, `Err(message)` if it could not be.
    outcome: Option<Result<String, String>>,
}

fn job(shared: &Shared) -> MutexGuard<'_, Option<Job>> {
    shared.job.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Downloads, Desktop and Documents in the home folder, when they are real folders.
fn quick_roots(lang: Lang) -> Vec<QuickRoot> {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let Some(home) = home else {
        return Vec::new();
    };
    [
        ("Downloads", "Downloads"),
        ("Desktop", "Desktop"),
        (lang.pick("Documents", "Dokumen"), "Documents"),
    ]
    .into_iter()
    .filter_map(|(label, name)| {
        let path = home.join(name);
        let real_dir = std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir());
        let path = path.to_str()?.to_owned();
        real_dir.then(|| QuickRoot {
            label: label.into(),
            path,
        })
    })
    .collect()
}

fn form_html(
    lang: Lang,
    shared: &Shared,
    status: StatusCode,
    form: &ScanForm,
    error: Option<&str>,
) -> Response {
    html(
        status,
        ad_web::scan_page(lang, form, &quick_roots(lang), &shared.form_token, error),
    )
}

/// `GET /scan`: the form, or the running scan if there is one.
pub(crate) async fn form_page(
    State(shared): State<Arc<Shared>>,
    Extension(lang): Extension<Lang>,
    request: Request,
) -> Response {
    if job(&shared).as_ref().is_some_and(|j| j.outcome.is_none()) {
        return redirect("/scan/status");
    }
    let query = request.uri().query().unwrap_or_default();
    let mut form = ScanForm::default();
    if let Some(pairs) = form::pairs(query)
        && let Some(root) = form::first(&pairs, "root")
    {
        form.root = root.to_owned();
    }
    form_html(lang, &shared, StatusCode::OK, &form, None)
}

/// Reads and checks a POST form: urlencoded, bounded, carrying the form token.
fn number(value: &str) -> Option<i64> {
    value.trim().parse().ok()
}

/// `POST /scan`: check the choice exactly as the CLI does, then start.
pub(crate) async fn start(
    State(shared): State<Arc<Shared>>,
    Extension(lang): Extension<Lang>,
    request: Request,
) -> Response {
    let pairs = match form::read(&shared, request, form::SMALL).await {
        Ok(pairs) => pairs,
        Err(refusal) => return refusal,
    };
    let features: Vec<String> = pairs
        .iter()
        .filter(|(k, _)| k == "feature")
        .map(|(_, v)| v.clone())
        .collect();
    let field = |name: &str| form::first(&pairs, name).unwrap_or_default().to_owned();
    let form = ScanForm {
        root: field("root").trim().to_owned(),
        features: features.clone(),
        max_files: field("max_files"),
        max_depth: field("max_depth"),
        max_mib: field("max_mib"),
        timeout_secs: field("timeout_secs"),
    };
    let refuse =
        |message: &str| form_html(lang, &shared, StatusCode::BAD_REQUEST, &form, Some(message));
    if features.is_empty() {
        return refuse(lang.pick(
            "choose at least one check",
            "pilih minimal satu pemeriksaan",
        ));
    }
    if form.root.is_empty() && features.iter().any(|f| run::needs_scope(f)) {
        return refuse(lang.pick(
            "type the path of the folder to scan for Junk or Duplicates",
            "tulis path folder yang mau dipindai untuk Sampah atau Duplikat",
        ));
    }
    let (Some(max_files), Some(max_depth), Some(max_mib), Some(timeout)) = (
        number(&form.max_files),
        number(&form.max_depth),
        number(&form.max_mib),
        number(&form.timeout_secs),
    ) else {
        return refuse(lang.pick(
            "the scan limits must be whole numbers",
            "batas pindaian harus berupa angka bulat",
        ));
    };
    let request = ScanRequest {
        roots: Some(form.root.clone())
            .filter(|r| !r.is_empty())
            .into_iter()
            .collect(),
        features,
        max_files,
        max_depth,
        max_bytes: max_mib.saturating_mul(1 << 20),
        timeout: Duration::from_secs(u64::try_from(timeout).unwrap_or(0)),
        ..ScanRequest::default()
    };
    let env = shared.env.get_or_init(ad_platform::detect).clone();
    if env.kind != "native" || env.remote {
        return refuse(
            lang.pick("this is not an ordinary local session (remote, container or subsystem); use the CLI with --confirm-environment if this is the environment you want to check", "ini bukan sesi lokal biasa (remote, container, atau subsystem); pakai CLI dengan --confirm-environment kalau memang lingkungan ini yang mau dicek"),
        );
    }
    let checked = match run::check(&request, &env) {
        Ok(checked) => checked,
        Err(message) => return refuse(&message),
    };
    let Some(scan_id) = run::new_scan_id() else {
        return refuse(lang.pick(
            "the operating system random source failed",
            "sumber angka acak sistem operasi gagal",
        ));
    };
    let cancel = Cancel::with_timeout(checked.timeout);
    {
        let mut slot = job(&shared);
        if slot.as_ref().is_some_and(|j| j.outcome.is_none()) {
            drop(slot);
            return html_error(
                lang,
                StatusCode::CONFLICT,
                lang.pick(
                    "a scan is already running; wait for it or cancel it at /scan/status",
                    "masih ada pindaian yang berjalan; tunggu atau hentikan di /scan/status",
                ),
            );
        }
        *slot = Some(Job {
            cancel: cancel.clone(),
            started: Instant::now(),
            roots: checked.scope.roots.to_vec(),
            features: checked.features.clone(),
            timeout: checked.timeout,
            cancelling: false,
            outcome: None,
        });
    }
    let worker = Arc::clone(&shared);
    let spawned = std::thread::Builder::new()
        .name("ad-ui-scan".into())
        .spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let zone = ad_platform::zone_abbreviation();
                let report = run::scan(&cancel, &checked, env, zone, scan_id.clone());
                worker
                    .store
                    .save(&report)
                    .map(|()| scan_id.clone())
                    .map_err(|e| format!("the scan finished but could not be saved: {e}"))
            }))
            .unwrap_or_else(|_| Err("the scan stopped unexpectedly; nothing was saved".into()));
            if let Some(job) = job(&worker).as_mut() {
                job.outcome = Some(outcome);
            }
        });
    if let Err(e) = spawned {
        *job(&shared) = None;
        return html_error(
            lang,
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!(
                "{failed} {e}",
                failed = lang.pick("could not start the scan:", "pindaian tidak bisa dimulai:")
            ),
        );
    }
    redirect("/scan/status")
}

/// `GET /scan/status`: progress while running; the saved session when done.
pub(crate) async fn status(
    State(shared): State<Arc<Shared>>,
    Extension(lang): Extension<Lang>,
) -> Response {
    let mut slot = job(&shared);
    let Some(current) = slot.as_ref() else {
        return redirect("/scan");
    };
    match &current.outcome {
        None => {
            let progress = ScanProgress {
                roots: current.roots.clone(),
                features: current.features.clone(),
                elapsed_secs: current.started.elapsed().as_secs(),
                timeout_secs: current.timeout.as_secs(),
                cancelling: current.cancelling,
            };
            drop(slot);
            html(
                StatusCode::OK,
                ad_web::scan_running_page(lang, &progress, &shared.form_token),
            )
        }
        Some(Ok(id)) => {
            let to = format!("/s/{id}");
            *slot = None;
            redirect(&to)
        }
        Some(Err(message)) => {
            let page = ad_web::scan_failed_page(lang, message);
            *slot = None;
            html(StatusCode::INTERNAL_SERVER_ERROR, page)
        }
    }
}

/// `POST /scan/cancel`: stop the running scan; what was read so far is saved
/// as a partial report.
pub(crate) async fn cancel(State(shared): State<Arc<Shared>>, request: Request) -> Response {
    if let Err(refusal) = form::read(&shared, request, form::SMALL).await {
        return refusal;
    }
    if let Some(job) = job(&shared).as_mut()
        && job.outcome.is_none()
    {
        job.cancel.cancel();
        job.cancelling = true;
    }
    redirect("/scan/status")
}

#[cfg(test)]
mod tests {
    #[test]
    fn scan_ids_are_valid_session_ids() {
        let id = ad_features::run::new_scan_id().unwrap_or_default();
        assert!(ad_session::valid_id(&id), "{id}");
    }
}
