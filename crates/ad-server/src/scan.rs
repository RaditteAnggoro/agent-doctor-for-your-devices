//! Start page and scan routes: one press on a folder starts a scan, one at a
//! time on a worker thread, with a self-refreshing progress page and a Stop
//! button. The scan uses the same pipeline as the CLI (`ad_features::run`) and
//! only reads; its report is saved as a new private session.

use std::path::PathBuf;
use std::sync::{Arc, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use ad_features::run::{self, Request as ScanRequest};
use ad_lang::Lang;
use ad_model::Timestamp;
use ad_scan::Cancel;
use ad_web::{Earlier, Home, QuickRoot, Work};
use axum::Extension;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::Response;

use crate::{Shared, form, html, html_error, redirect};

/// Enough for a large Downloads folder. The Stop button ends a scan sooner and
/// keeps what was found.
const MAX_FILES: i64 = 100_000;
const MAX_DEPTH: i64 = 32;
const MAX_BYTES: i64 = 16 << 30;
const TIME_LIMIT: Duration = Duration::from_secs(300);

#[derive(Debug)]
pub(crate) struct Job {
    cancel: Cancel,
    started: Instant,
    roots: Vec<String>,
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

/// Saved scans, newest first.
fn earlier(shared: &Shared) -> Result<Vec<Earlier>, ad_session::SessionError> {
    let store = &shared.store;
    let mut list: Vec<Earlier> = store
        .list()?
        .into_iter()
        .map(|id| match store.load(&id) {
            Ok(report) => Earlier {
                id,
                when: report.timestamp,
                roots: report.scope.roots.to_vec(),
                features: report.selected_features.to_vec(),
                error: None,
            },
            Err(e) => Earlier {
                id,
                error: Some(e.to_string()),
                ..Earlier::default()
            },
        })
        .collect();
    list.sort_by(|a, b| b.when.nanos_since(&a.when).cmp(&0));
    Ok(list)
}

fn home_html(
    lang: Lang,
    shared: &Shared,
    status: StatusCode,
    root: &str,
    error: Option<&str>,
) -> Response {
    let earlier = match earlier(shared) {
        Ok(earlier) => earlier,
        Err(e) => {
            return html_error(lang, StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
        }
    };
    let unsettled = crate::unsettled(shared);
    let unsure: Vec<&str> = unsettled.iter().map(|o| o.target.as_str()).collect();
    let home = Home {
        unsure: &unsure,
        quick: &quick_roots(lang),
        earlier: &earlier,
        root,
        error,
    };
    let now = Timestamp::from_system_time(SystemTime::now());
    html(
        status,
        ad_web::home_page(lang, &home, &now, &shared.form_token),
    )
}

pub(crate) fn running(shared: &Shared) -> bool {
    job(shared).as_ref().is_some_and(|j| j.outcome.is_none())
}

/// `GET /`: the start page, or whatever is running now.
pub(crate) async fn home(
    State(shared): State<Arc<Shared>>,
    Extension(lang): Extension<Lang>,
) -> Response {
    if running(&shared) {
        return redirect("/scan/status");
    }
    if shared
        .actions
        .as_ref()
        .is_some_and(crate::clean::Actions::busy)
    {
        return redirect("/clean");
    }
    home_html(lang, &shared, StatusCode::OK, "", None)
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
    let mut features: Vec<String> = pairs
        .iter()
        .filter(|(k, _)| k == "feature")
        .map(|(_, v)| v.clone())
        .collect();
    if features.is_empty() {
        features = vec!["junk".into(), "duplicates".into()];
    }
    let root = form::first(&pairs, "root")
        .unwrap_or_default()
        .trim()
        .to_owned();
    let refuse =
        |message: &str| home_html(lang, &shared, StatusCode::BAD_REQUEST, &root, Some(message));
    if root.is_empty() && features.iter().any(|f| run::needs_scope(f)) {
        return refuse(lang.pick("Choose a folder first.", "Pilih dulu foldernya."));
    }
    let request = ScanRequest {
        roots: Some(root.clone())
            .filter(|r| !r.is_empty())
            .into_iter()
            .collect(),
        features,
        max_files: MAX_FILES,
        max_depth: MAX_DEPTH,
        max_bytes: MAX_BYTES,
        timeout: TIME_LIMIT,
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
            return redirect("/scan/status");
        }
        *slot = Some(Job {
            cancel: cancel.clone(),
            started: Instant::now(),
            roots: checked.scope.roots.to_vec(),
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
    crate::settle(|| !running(&shared)).await;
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
            let subject = if current.roots.is_empty() {
                vec![lang.pick("This device", "Perangkat ini").to_owned()]
            } else {
                current.roots.clone()
            };
            let secs = current.started.elapsed().as_secs();
            let stopping = current.cancelling;
            drop(slot);
            let work = Work::Scanning { subject, secs };
            html(
                StatusCode::OK,
                ad_web::working_page(lang, &work, stopping, &shared.form_token),
            )
        }
        Some(Ok(id)) => {
            let to = format!("/s/{id}");
            *slot = None;
            redirect(&to)
        }
        Some(Err(message)) => {
            let page = html_error(lang, StatusCode::INTERNAL_SERVER_ERROR, message);
            *slot = None;
            page
        }
    }
}

/// Asks a running scan to end; what was read so far is saved.
pub(crate) fn stop(shared: &Shared) {
    if let Some(job) = job(shared).as_mut()
        && job.outcome.is_none()
    {
        job.cancel.cancel();
        job.cancelling = true;
    }
}

/// `POST /scan/cancel`: stop the running scan; what was read so far is saved
/// as a partial report.
pub(crate) async fn cancel(State(shared): State<Arc<Shared>>, request: Request) -> Response {
    if let Err(refusal) = form::read(&shared, request, form::SMALL).await {
        return refusal;
    }
    stop(&shared);
    crate::settle(|| !running(&shared)).await;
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
