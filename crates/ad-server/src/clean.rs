//! Deleting picked files (ADR 0009), present only with `--enable-actions`: check
//! the picked files, show every exact file once, and after one confirmation move
//! them to the Trash one by one.
//!
//! Every file has its own plan from `ad_actions::prepare`, bound to its content and
//! identity, and its own `ad_actions::apply` with that plan's full hash, second
//! check and journal: the code the CLI uses. The confirmation covers exactly the
//! plans on the page, through a single-use token that only that page holds. After
//! an unclear result nothing more is tried, and that file is not offered again from
//! the same scan.

use std::fmt::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use ad_actions::{Applied, Options, Refusal};
use ad_lang::Lang;
use ad_model::{Environment, Plan};
use ad_scan::Cancel;
use ad_session::{SessionStore, valid_id};
use ad_web::{Confirm, Done, Line, MAX_FILES, Note, Offer, Target, Work};
use axum::Extension;
use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::response::Response;

use crate::{Shared, choices, constant_time_eq, form, html, html_error, random_hex, redirect};

/// The signature of [`ad_actions::prepare`].
pub type Prepare =
    fn(&SessionStore, &Environment, &str, &str, &Options, &Cancel) -> Result<Plan, Refusal>;
/// The signature of [`ad_actions::apply`].
pub type Apply = fn(&SessionStore, &Environment, &str, &str, &Cancel) -> Result<Applied, Refusal>;

/// Checking ends after this time, so that the plans, which expire after 15 minutes,
/// leave enough time to read and confirm the list.
const CHECK_LIMIT: Duration = Duration::from_secs(300);

/// Why a picked file is not in the list: it went away, or it has to stay.
const NOT_OFFERED: &str = "not offered any more";

/// Room for every key of a large scan.
const PICKS: usize = 2 << 20;

/// What exists only with `--enable-actions`.
pub(crate) struct Actions {
    pub(crate) prepare: Prepare,
    pub(crate) apply: Apply,
    /// The one batch at a time, kept until the next one starts.
    batch: Mutex<Option<Batch>>,
}

struct Batch {
    scan: String,
    stop: Cancel,
    phase: Phase,
}

/// A file that was left alone and the recorded reason, in English.
struct Skipped {
    path: String,
    why: String,
}

enum Phase {
    Checking {
        done: usize,
        total: usize,
    },
    Ready {
        /// Held only by the confirmation page of this batch.
        approve: String,
        plans: Vec<Plan>,
        skipped: Vec<Skipped>,
        later: usize,
    },
    Moving {
        done: usize,
        total: usize,
    },
    Done {
        moved: Vec<(String, i64)>,
        skipped: Vec<Skipped>,
        unclear: Option<Skipped>,
        untried: usize,
        /// Why nothing more was tried, when it was neither Stop nor `unclear`.
        stopped: Option<String>,
        later: usize,
    },
}

impl Phase {
    fn busy(&self) -> bool {
        matches!(self, Self::Checking { .. } | Self::Moving { .. })
    }
}

impl Actions {
    pub(crate) fn new(prepare: Prepare, apply: Apply) -> Self {
        Self {
            prepare,
            apply,
            batch: Mutex::new(None),
        }
    }

    fn batch(&self) -> MutexGuard<'_, Option<Batch>> {
        self.batch.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether files are being checked or moved now.
    pub(crate) fn busy(&self) -> bool {
        self.batch().as_ref().is_some_and(|b| b.phase.busy())
    }

    /// Asks the work to end before the next file. Whether it was moving files.
    pub(crate) fn stop(&self) -> bool {
        let slot = self.batch();
        let Some(batch) = slot.as_ref().filter(|b| b.phase.busy()) else {
            return false;
        };
        batch.stop.cancel();
        matches!(batch.phase, Phase::Moving { .. })
    }

    /// What became of the files, for the terminal when the server ends.
    pub(crate) fn last_words(&self) -> String {
        match self.batch().as_ref().map(|b| &b.phase) {
            Some(Phase::Done {
                moved,
                skipped,
                unclear,
                untried,
                ..
            }) => {
                let mut out = format!(
                    "Moved to the Trash: {}. Not touched: {}.",
                    moved.len(),
                    skipped.len() + untried
                );
                if let Some(file) = unclear {
                    let _ = write!(
                        out,
                        " Not certain, so look in its folder and in the Trash: {:?}",
                        file.path
                    );
                }
                out
            }
            _ => "The move did not end in time. Look in the folder and in the Trash.".into(),
        }
    }

    fn set(&self, phase: Phase) {
        if let Some(batch) = self.batch().as_mut() {
            batch.phase = phase;
        }
    }
}

/// `POST /s/{id}/clean`: check the picked files. Reads files and saves private
/// plans; nothing moves.
pub(crate) async fn start(
    State(shared): State<Arc<Shared>>,
    Extension(lang): Extension<Lang>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    let pairs = match form::read(&shared, request, PICKS).await {
        Ok(pairs) => pairs,
        Err(refusal) => return refusal,
    };
    let Some(actions) = &shared.actions else {
        return crate::not_found().await;
    };
    let (report, review) = match crate::load_for_page(lang, &shared, &id) {
        Ok(loaded) => loaded,
        Err(response) => return response,
    };
    if crate::offer(&shared, &report, &review) != Offer::Delete {
        return redirect(&format!("/s/{id}"));
    }
    if actions.busy() {
        return redirect("/clean");
    }
    let picked: Vec<String> = pairs
        .iter()
        .filter(|(k, _)| k == "pick")
        .map(|(_, v)| v.clone())
        .collect();
    let all = form::first(&pairs, "what") == Some("all");
    let choices = choices(&shared, &report);
    let (targets, missing) = if all {
        (choices.targets(None), Vec::new())
    } else {
        (
            choices.targets(Some(&picked)),
            choices.not_offered(&report, &picked),
        )
    };
    if targets.is_empty() {
        let note = if missing.is_empty() {
            Note::NothingPicked
        } else {
            Note::Outdated
        };
        return redirect(&format!("/s/{id}?{}", note.query()));
    }
    let skipped: Vec<Skipped> = missing
        .into_iter()
        .map(|path| Skipped {
            path,
            why: NOT_OFFERED.into(),
        })
        .collect();
    let stop = Cancel::new();
    {
        let mut slot = actions.batch();
        if slot.as_ref().is_some_and(|b| b.phase.busy()) {
            return redirect("/clean");
        }
        *slot = Some(Batch {
            scan: id.clone(),
            stop: stop.clone(),
            phase: Phase::Checking {
                done: 0,
                total: targets.len().min(MAX_FILES),
            },
        });
    }
    let worker = move |shared: &Shared, actions: &Actions| {
        check(shared, actions, &id, targets, skipped, &stop);
    };
    run(shared, lang, worker).await
}

/// Runs `work` on its own thread, so it ends properly even if the browser goes
/// away, and shows its page. Short work is finished before the answer.
async fn run(
    shared: Arc<Shared>,
    lang: Lang,
    work: impl FnOnce(&Shared, &Actions) + Send + 'static,
) -> Response {
    let worker = Arc::clone(&shared);
    let spawned = std::thread::Builder::new()
        .name("ad-ui-clean".into())
        .spawn(move || {
            if let Some(actions) = &worker.actions {
                // Both kinds of work catch what can go wrong with one file. This is
                // for the rest, so that nothing stays busy for good.
                let work = AssertUnwindSafe(|| work(&worker, actions));
                if catch_unwind(work).is_err() {
                    *actions.batch() = None;
                }
            }
        });
    if let Err(e) = spawned {
        if let Some(actions) = &shared.actions {
            *actions.batch() = None;
        }
        let failed = lang.pick("could not start:", "tidak bisa dimulai:");
        return html_error(
            lang,
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("{failed} {e}"),
        );
    }
    crate::settle(|| !shared.actions.as_ref().is_some_and(Actions::busy)).await;
    redirect("/clean")
}

/// One plan for each target, until there are [`MAX_FILES`] of them.
fn check(
    shared: &Shared,
    actions: &Actions,
    scan: &str,
    targets: Vec<Target>,
    mut skipped: Vec<Skipped>,
    stop: &Cancel,
) {
    let env = shared.env.get_or_init(ad_platform::detect);
    let started = Instant::now();
    let total = targets.len().min(MAX_FILES);
    let mut plans = Vec::new();
    let mut targets = targets.into_iter();
    while plans.len() < MAX_FILES && started.elapsed() < CHECK_LIMIT && !stop.is_done() {
        let Some(target) = targets.next() else { break };
        let done = plans.len();
        actions.set(Phase::Checking { done, total });
        let options = Options {
            action: "trash".into(),
            target: target.path.clone(),
            retain: target.keep,
            // The results page asks for this next to its delete buttons.
            backup_reviewed: true,
            bundle_only: false,
            max_read_bytes: ad_actions::MAX_READ_BYTES,
        };
        let prepare =
            || (actions.prepare)(&shared.store, env, scan, &target.finding, &options, stop);
        let why = match catch_unwind(AssertUnwindSafe(prepare)) {
            Ok(Ok(plan)) => {
                plans.push(plan);
                continue;
            }
            Ok(Err(e)) => e.to_string(),
            Err(_) => "it stopped unexpectedly".into(),
        };
        let path = target.path;
        skipped.push(Skipped { path, why });
    }
    let approve = random_hex();
    let mut slot = actions.batch();
    // Under the lock that Stop takes, so a stopped check never asks for approval.
    let (Ok(approve), false) = (approve, stop.is_done()) else {
        *slot = None;
        return;
    };
    if let Some(batch) = slot.as_mut() {
        batch.phase = Phase::Ready {
            approve,
            plans,
            skipped,
            later: targets.len(),
        };
    }
}

/// `GET /clean`: progress, the confirmation, or the result.
pub(crate) async fn show(
    State(shared): State<Arc<Shared>>,
    Extension(lang): Extension<Lang>,
) -> Response {
    let Some(actions) = &shared.actions else {
        return crate::not_found().await;
    };
    let slot = actions.batch();
    let Some(batch) = slot.as_ref() else {
        return redirect("/");
    };
    let token = &shared.form_token;
    let stopping = batch.stop.is_done();
    let lines = |list: &[Skipped]| list.iter().map(|s| line(lang, s)).collect::<Vec<_>>();
    let page = match &batch.phase {
        Phase::Checking { done, total } => {
            let (done, total) = (*done, *total);
            ad_web::working_page(lang, &Work::Checking { done, total }, stopping, token)
        }
        Phase::Moving { done, total } => {
            let (done, total) = (*done, *total);
            ad_web::working_page(lang, &Work::Moving { done, total }, stopping, token)
        }
        Phase::Ready {
            approve,
            plans,
            skipped,
            later,
        } => {
            let now = SystemTime::now();
            if plans.iter().any(|plan| ad_actions::expired(plan, now)) {
                return redirect(&format!("/s/{}?{}", batch.scan, Note::Expired.query()));
            }
            let files: Vec<Line> = plans.iter().map(|plan| planned(lang, plan)).collect();
            let confirm = Confirm {
                scan_id: &batch.scan,
                files: &files,
                skipped: &lines(skipped),
                later: *later,
            };
            ad_web::confirm_page(lang, &confirm, token, approve)
        }
        Phase::Done {
            moved,
            skipped,
            unclear,
            untried,
            stopped,
            later,
        } => {
            let moved: Vec<Line> = moved
                .iter()
                .map(|(path, size)| Line {
                    path: path.clone(),
                    note: String::new(),
                    size: Some(*size),
                })
                .collect();
            let unclear = unclear.as_ref().map(|s| Line {
                path: s.path.clone(),
                note: lang.sentence(&s.why).into_owned(),
                size: None,
            });
            ad_web::done_page(
                lang,
                &Done {
                    scan_id: &batch.scan,
                    moved: &moved,
                    skipped: &lines(skipped),
                    unclear: unclear.as_ref(),
                    untried: *untried,
                    stopped: stopped.as_deref(),
                    later: *later,
                },
            )
        }
    };
    html(StatusCode::OK, page)
}

fn planned(lang: Lang, plan: &Plan) -> Line {
    let note = plan.retain.as_ref().map_or_else(String::new, |keep| {
        let stays = lang.pick("This copy stays:", "Salinan ini tetap ada:");
        format!("{stays} {}", keep.path)
    });
    Line {
        path: plan.target.path.clone(),
        note,
        size: Some(plan.target.logical_bytes),
    }
}

/// Refusals of `ad-actions` in words that help: the exact messages, English,
/// Indonesian. A test checks that they still exist.
const REASONS: [(&[&str], &str, &str); 8] = [
    (
        &[
            "project, managed upload or backup path requires manual owner-aware cleanup",
            "working repository requires manual project-aware cleanup",
            "working repository check was inaccessible",
        ],
        "Part of a project, a backup or an app's own files",
        "Bagian dari proyek, cadangan, atau file milik aplikasi",
    ),
    (
        &["file is already in a Trash folder; choose a copy outside it"],
        "Already in the Trash",
        "Sudah ada di Trash",
    ),
    (
        &["protected or cloud path cannot be trashed"],
        "In a protected or cloud folder",
        "Ada di folder yang dilindungi atau cloud",
    ),
    (
        &[
            "target changed since scan; rescan",
            "retained/selected content or identity changed; rescan",
            "target changed while opening",
            "target changed during fingerprinting",
            "selection or target fingerprint changed; create a fresh plan",
        ],
        "This file or the copy that stays changed. Scan again first",
        "File ini atau salinan yang disimpan sudah berubah. Pindai lagi dulu",
    ),
    (
        &["unexpected target type or ownership"],
        "Not your own file",
        "Bukan file milikmu",
    ),
    (
        &[
            "action parent must be user-owned and not group/world writable, or the trusted system Applications directory",
        ],
        "Other users can change its folder",
        "Foldernya bisa diubah pengguna lain",
    ),
    (
        &["unknown identity, mount boundary or shared hardlink rejected"],
        "On another disk, or linked from another place",
        "Ada di disk lain, atau terhubung ke tempat lain",
    ),
    (
        &["plan expired or clock is inconsistent; create and review a fresh plan"],
        "The confirmation ran out before its turn. Choose it again",
        "Waktu konfirmasinya habis sebelum gilirannya. Pilih lagi",
    ),
];

/// The reason in words that help; unusual ones as recorded.
fn line(lang: Lang, skipped: &Skipped) -> Line {
    let why = skipped.why.as_str();
    let known = REASONS.iter().find(|(codes, ..)| codes.contains(&why));
    let note = match known {
        Some((_, en, id)) => lang.pick(*en, *id).to_owned(),
        None if why == NOT_OFFERED => lang
            .pick(
                "Gone, or the last copy",
                "Sudah tidak ada, atau salinan terakhir",
            )
            .to_owned(),
        None => lang.sentence(why).into_owned(),
    };
    Line {
        path: skipped.path.clone(),
        note,
        size: None,
    }
}

/// `POST /clean/go`: move exactly the files of the confirmation page.
pub(crate) async fn go(
    State(shared): State<Arc<Shared>>,
    Extension(lang): Extension<Lang>,
    request: Request,
) -> Response {
    let pairs = match form::read(&shared, request, form::SMALL).await {
        Ok(pairs) => pairs,
        Err(refusal) => return refusal,
    };
    let given = form::first(&pairs, "approve").unwrap_or_default();
    let (plans, skipped, later, stop);
    {
        let Some(actions) = &shared.actions else {
            return crate::not_found().await;
        };
        let mut slot = actions.batch();
        let Some(batch) = slot.as_mut() else {
            return redirect("/");
        };
        let Phase::Ready {
            approve,
            plans: ready,
            ..
        } = &batch.phase
        else {
            // The second half of a double click: show what the first one does.
            return redirect("/clean");
        };
        if !constant_time_eq(given, approve) {
            return html_error(
                lang,
                StatusCode::FORBIDDEN,
                lang.pick(
                    "This confirmation is out of date, so this request deleted nothing.",
                    "Konfirmasi ini sudah tidak berlaku, jadi permintaan ini tidak menghapus apa pun.",
                ),
            );
        }
        let now = SystemTime::now();
        if ready.is_empty() || ready.iter().any(|plan| ad_actions::expired(plan, now)) {
            return redirect(&format!("/s/{}?{}", batch.scan, Note::Expired.query()));
        }
        // Taking the plans out uses up the confirmation, under the same lock.
        let total = ready.len();
        let moving = Phase::Moving { done: 0, total };
        match std::mem::replace(&mut batch.phase, moving) {
            Phase::Ready {
                plans: p,
                skipped: s,
                later: l,
                ..
            } => (plans, skipped, later) = (p, s, l),
            _ => return redirect("/clean"),
        }
        stop = batch.stop.clone();
    }
    let worker = move |shared: &Shared, actions: &Actions| {
        carry_out(shared, actions, plans, skipped, later, &stop);
    };
    run(shared, lang, worker).await
}

fn carry_out(
    shared: &Shared,
    actions: &Actions,
    plans: Vec<Plan>,
    mut skipped: Vec<Skipped>,
    later: usize,
    stop: &Cancel,
) {
    let env = shared.env.get_or_init(ad_platform::detect);
    let total = plans.len();
    let mut moved = Vec::new();
    let (mut unclear, mut stopped) = (None, None);
    let mut tried = 0;
    for plan in plans {
        if stop.is_done() {
            break;
        }
        actions.set(Phase::Moving { done: tried, total });
        tried += 1;
        let file = |why: String| Skipped {
            path: plan.target.path.clone(),
            why,
        };
        let apply = || (actions.apply)(&shared.store, env, &plan.id, &plan.approval_hash, stop);
        match catch_unwind(AssertUnwindSafe(apply)) {
            Ok(Ok(Applied { outcome, .. })) => match outcome.status.as_str() {
                "COMPLETED" => moved.push((plan.target.path.clone(), plan.target.logical_bytes)),
                "NOT_DISPATCHED" => skipped.push(file(outcome.message)),
                _ => unclear = Some(file(outcome.message)),
            },
            // These always come before anything is dispatched.
            Ok(Err(e @ (Refusal::Invalid(_) | Refusal::Unsupported(_)))) => {
                skipped.push(file(e.to_string()));
            }
            // No attempt marker: it ended before the move, for example at a lock.
            Ok(Err(Refusal::Storage(why))) if !ad_actions::attempted(&shared.store, &plan) => {
                tried -= 1;
                stopped = Some(why);
            }
            Ok(Err(Refusal::Storage(why))) => unclear = Some(file(why)),
            Err(_) => unclear = Some(file("it stopped unexpectedly".into())),
        }
        if unclear.is_some() || stopped.is_some() {
            break;
        }
    }
    actions.set(Phase::Done {
        moved,
        skipped,
        unclear,
        untried: total - tried,
        stopped,
        later,
    });
}

/// `POST /clean/stop`: stop before the next file.
pub(crate) async fn stop(State(shared): State<Arc<Shared>>, request: Request) -> Response {
    if let Err(refusal) = form::read(&shared, request, form::SMALL).await {
        return refusal;
    }
    if let Some(actions) = &shared.actions {
        actions.stop();
        crate::settle(|| !actions.busy()).await;
    }
    redirect("/clean")
}

/// How long a request waits for short work before it shows a progress page.
pub(crate) const SETTLE: Duration = Duration::from_millis(1500);

/// The paths of this module that take a `POST`.
pub(crate) fn posts(path: &str) -> bool {
    matches!(path, "/clean/go" | "/clean/stop")
        || path
            .strip_prefix("/s/")
            .and_then(|rest| rest.strip_suffix("/clean"))
            .is_some_and(valid_id)
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_explained_refusal_still_exists() {
        let sources = [
            include_str!("../../ad-actions/src/plan.rs"),
            include_str!("../../ad-actions/src/policy.rs"),
            include_str!("../../ad-actions/src/execute.rs"),
            include_str!("../../ad-actions/src/fingerprint.rs"),
        ];
        for message in super::REASONS.iter().flat_map(|(codes, ..)| codes.iter()) {
            let quoted = format!("\"{message}\"");
            assert!(sources.iter().any(|s| s.contains(&quoted)), "{message}");
        }
    }
}
