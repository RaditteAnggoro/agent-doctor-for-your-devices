//! Loopback-only HTTP server for the web UI (`agent-doctor-ui`). Phase 2.
//!
//! Security model, for a single local user:
//!
//! - **Loopback only.** [`bind`] refuses any address that is not loopback.
//! - **One-time launch link.** The printed link carries a random token. The first
//!   valid use swaps it for a random `HttpOnly`, `SameSite=Strict` cookie and
//!   redirects; the token then stops working. Every other path needs the cookie.
//! - **DNS rebinding and cross-site requests.** `Host` must name this server's
//!   loopback address and port; a present `Origin` must be this server; a present
//!   `Sec-Fetch-Site` must be `same-origin` or `none`.
//! - **Scans only read.** `GET` and `HEAD` everywhere; `POST` only on the scan
//!   routes and, with `--enable-actions`, the delete routes, and only with this
//!   server's `Origin`, a same-origin `Sec-Fetch-Site` when present, the cookie and
//!   the form token. A scan reads the chosen folder and saves one new private
//!   session. Without `--enable-actions` no endpoint can change, move or delete a
//!   file, app or process.
//! - **Deleting is opt-in.** Only after [`Ui::enable_actions`] (`--enable-actions`)
//!   can picked files move to the Trash (ADR 0009); otherwise those routes do not
//!   exist. A confirmation page lists every exact file and holds a single-use token
//!   for exactly those plans.
//! - **Strict headers.** CSP refusing all scripts and allowing only this server's
//!   own stylesheet; no CORS headers; no caching, framing, sniffing or referrer.
//!
//! All action rules live in `ad-actions`, shared with the CLI.

mod assets;
mod browser;
mod clean;
mod form;
mod language;
mod scan;

use std::collections::HashSet;
use std::fmt;
use std::io::{self, Write as _};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::pin::pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use ad_lang::Lang;
use ad_model::Timestamp;
use ad_platform::{Hold, Interrupt};
use ad_session::{SessionError, SessionStore, valid_id};
use ad_web::{Choices, Note, Offer};
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Router};
use serde::Serialize;

pub use assets::{ASSETS, Asset};
pub use browser::{open_browser, opener};
pub use clean::{Apply, Prepare};

/// The port `agent-doctor-ui` tries first, so the address stays the same between runs.
pub const DEFAULT_PORT: u16 = 7878;

const COOKIE: &str = "ad_ui";
/// The UI is HTML rendered in Rust with no JavaScript, so scripts are refused outright.
const CSP: &str = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self' data:; \
font-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
/// The only paths that accept `POST`.
fn post_allowed(path: &str) -> bool {
    if matches!(path, "/scan" | "/scan/cancel") {
        return true;
    }
    clean::posts(path)
}

#[derive(Debug)]
pub enum ServerError {
    NotLoopback(SocketAddr),
    Io(io::Error),
    Random,
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLoopback(addr) => write!(
                f,
                "refusing to listen on {addr}: the UI server only binds to a loopback address"
            ),
            Self::Io(e) => e.fmt(f),
            Self::Random => f.write_str("the operating system random source failed"),
        }
    }
}

impl std::error::Error for ServerError {}

impl From<io::Error> for ServerError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

pub(crate) struct Shared {
    store: SessionStore,
    /// Hidden field every `POST` form must echo back.
    form_token: String,
    /// The one scan that may run at a time, and its outcome until it is viewed.
    job: Mutex<Option<scan::Job>>,
    /// Detected once, on the first scan request.
    env: OnceLock<ad_model::Environment>,
    /// Present only with `--enable-actions`.
    actions: Option<clean::Actions>,
    hosts: [String; 2],
    origins: [String; 2],
    launch_token: Mutex<Option<String>>,
    cookie_secret: String,
}

/// A bound, not yet running UI server.
pub struct Ui {
    listener: TcpListener,
    shared: Arc<Shared>,
    launch_url: String,
}

impl fmt::Debug for Ui {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The launch link holds the token: never print it from Debug.
        f.debug_struct("Ui")
            .field("listener", &self.listener)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Shared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print the token or cookie secret.
        f.debug_struct("Shared")
            .field("hosts", &self.hosts)
            .finish_non_exhaustive()
    }
}

/// Binds the UI server. `addr` must be loopback; port 0 picks a free port.
pub fn bind(addr: SocketAddr, store: SessionStore) -> Result<Ui, ServerError> {
    if !addr.ip().is_loopback() {
        return Err(ServerError::NotLoopback(addr));
    }
    from_listener(TcpListener::bind(addr)?, store)
}

/// Binds `addr` like [`bind`], but when its port is taken (or reserved by the
/// system) falls back to a free port on the same loopback address. The flag is
/// `true` when it fell back.
pub fn bind_or_any(addr: SocketAddr, store: SessionStore) -> Result<(Ui, bool), ServerError> {
    if !addr.ip().is_loopback() {
        return Err(ServerError::NotLoopback(addr));
    }
    match TcpListener::bind(addr) {
        Ok(listener) => Ok((from_listener(listener, store)?, false)),
        Err(e)
            if addr.port() != 0
                && matches!(
                    e.kind(),
                    io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                ) =>
        {
            let listener = TcpListener::bind(SocketAddr::new(addr.ip(), 0))?;
            Ok((from_listener(listener, store)?, true))
        }
        Err(e) => Err(e.into()),
    }
}

fn from_listener(listener: TcpListener, store: SessionStore) -> Result<Ui, ServerError> {
    listener.set_nonblocking(true)?;
    let local = listener.local_addr()?;
    let ip = match local.ip() {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    };
    let hosts = [
        format!("{ip}:{}", local.port()),
        format!("localhost:{}", local.port()),
    ];
    let origins = [
        format!("http://{}", hosts[0]),
        format!("http://{}", hosts[1]),
    ];
    let token = random_hex()?;
    let launch_url = format!("{}/auth?t={token}", origins[0]);
    let shared = Arc::new(Shared {
        store,
        hosts,
        origins,
        launch_token: Mutex::new(Some(token)),
        cookie_secret: random_hex()?,
        form_token: random_hex()?,
        job: Mutex::new(None),
        env: OnceLock::new(),
        actions: None,
    });
    Ok(Ui {
        listener,
        shared,
        launch_url,
    })
}

impl Ui {
    /// Adds the delete buttons. The caller checks that actions are
    /// supported.
    #[must_use]
    pub fn enable_actions(self) -> Self {
        self.enable_actions_with(ad_actions::prepare, ad_actions::apply)
    }

    /// For tests: the same routes with another way to reach the Trash.
    #[doc(hidden)]
    #[must_use]
    pub fn enable_actions_with(mut self, prepare: Prepare, apply: Apply) -> Self {
        // The only other owner would be a running server, which consumes `self`.
        if let Some(shared) = Arc::get_mut(&mut self.shared) {
            shared.actions = Some(clean::Actions::new(prepare, apply));
        }
        self
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// The one-time link to open in the browser. It contains a secret.
    pub fn launch_url(&self) -> &str {
        &self.launch_url
    }

    /// Serves until the process ends. Blocks the calling thread.
    pub fn serve(self) -> io::Result<()> {
        self.serve_until(&Interrupt::default())
    }

    /// Serves until `interrupt` is asked to end. Then no request is answered any
    /// more, a scan stops, and a file that is being moved is finished.
    pub fn serve_until(self, interrupt: &Interrupt) -> io::Result<()> {
        let held = interrupt.hold();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let app = router(Arc::clone(&self.shared));
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(self.listener)?;
            let mut server = pin!(axum::serve(listener, app).into_future());
            while !interrupt.asked() {
                if let Ok(end) = tokio::time::timeout(LOOK, &mut server).await {
                    return end;
                }
            }
            Ok(())
        })?;
        // Handlers run only inside `block_on`, so nothing new can start now.
        finish(&self.shared, held);
        Ok(())
    }
}

/// How often the server looks for Ctrl+C.
const LOOK: Duration = Duration::from_millis(200);

/// Stops the workers and waits for them, but not for ever: the native move has a
/// limit of 30 seconds, and a scan changes nothing.
fn finish(shared: &Shared, held: Hold) {
    let started = Instant::now();
    let mut held = Some(held);
    scan::stop(shared);
    let moving = shared.actions.as_ref().is_some_and(clean::Actions::stop);
    if moving {
        tell("Stopping. A file that is being moved to the Trash is finished first.");
    }
    loop {
        let limit = if shared.actions.as_ref().is_some_and(clean::Actions::busy) {
            Duration::from_secs(45)
        } else if scan::running(shared) {
            // From here a second Ctrl+C ends the process at once.
            held = None;
            Duration::from_secs(5)
        } else {
            break;
        };
        if started.elapsed() >= limit {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(held);
    if let Some(actions) = shared.actions.as_ref().filter(|_| moving) {
        tell(&actions.last_words());
    }
}

/// The terminal may be closed already, and that must not stop anything.
fn tell(line: &str) {
    let _ = writeln!(io::stderr(), "{line}");
}

fn router(shared: Arc<Shared>) -> Router {
    let mut router = Router::new();
    if shared.actions.is_some() {
        router = router
            .route("/s/{id}/clean", post(clean::start))
            .route("/clean", get(clean::show))
            .route("/clean/go", post(clean::go))
            .route("/clean/stop", post(clean::stop));
    }
    router
        .route("/", get(scan::home))
        .route("/s/{id}", get(results_page))
        .route("/s/{id}/report", get(full_report))
        .route("/assets/{name}", get(asset))
        .route("/scan", get(scan::home).post(scan::start))
        .route("/scan/status", get(scan::status))
        .route("/scan/cancel", post(scan::cancel))
        .route("/auth", get(auth))
        .route("/api/sessions", get(list_sessions))
        .route("/api/sessions/{id}", get(session))
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(shared.clone(), guard))
        .with_state(shared)
}

async fn guard(State(shared): State<Arc<Shared>>, mut request: Request, next: Next) -> Response {
    let response = match check(&shared, &request) {
        Ok(()) => match language::switch(&request) {
            Some(response) => response,
            None => {
                let lang = language::chosen(request.headers());
                request.extensions_mut().insert(lang);
                next.run(request).await
            }
        },
        Err(refusal) => refusal,
    };
    secure(response)
}

fn check(shared: &Shared, request: &Request) -> Result<(), Response> {
    let method = request.method();
    let post = method == Method::POST && post_allowed(request.uri().path());
    if method != Method::GET && method != Method::HEAD && !post {
        let mut response = text(
            StatusCode::METHOD_NOT_ALLOWED,
            "GET and HEAD only (POST only for this page's own forms)",
        );
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return Err(response);
    }
    let headers = request.headers();
    let host = single(headers, "host");
    let authority = request.uri().authority().map(|a| a.as_str());
    let allowed_host = |h: &str| shared.hosts.iter().any(|allowed| allowed == h);
    if !host.is_some_and(allowed_host) || !authority.is_none_or(allowed_host) {
        return Err(text(StatusCode::FORBIDDEN, "host not allowed"));
    }
    // A POST must name this server as its Origin; a GET may omit it.
    if (post || headers.contains_key(header::ORIGIN))
        && !single(headers, "origin").is_some_and(|o| shared.origins.iter().any(|a| a == o))
    {
        return Err(text(StatusCode::FORBIDDEN, "origin not allowed"));
    }
    let same_site = |s: &str| s == "same-origin" || (!post && s == "none");
    if headers.contains_key("sec-fetch-site")
        && !single(headers, "sec-fetch-site").is_some_and(same_site)
    {
        return Err(text(StatusCode::FORBIDDEN, "cross-site request refused"));
    }
    if request.uri().path() == "/auth" {
        return Ok(());
    }
    let has_cookie =
        cookies(headers, COOKIE).any(|value| constant_time_eq(value, &shared.cookie_secret));
    if has_cookie {
        Ok(())
    } else {
        Err(text(
            StatusCode::UNAUTHORIZED,
            "open the link printed by agent-doctor-ui to use this page",
        ))
    }
}

/// Every value sent for the cookie `name`.
fn cookies<'a>(headers: &'a HeaderMap, name: &'a str) -> impl Iterator<Item = &'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(move |pair| pair.trim().strip_prefix(name)?.strip_prefix('='))
}

/// The value of a header that must appear exactly once.
fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    first.to_str().ok()
}

fn secure(mut response: Response) -> Response {
    let headers = response.headers_mut();
    for (name, value) in [
        ("content-security-policy", CSP),
        ("x-content-type-options", "nosniff"),
        // Not `no-referrer`: with it, browsers send `Origin: null` on a
        // same-origin POST, which the Origin check above must refuse.
        ("referrer-policy", "same-origin"),
        ("x-frame-options", "DENY"),
        ("cache-control", "no-store"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        (
            "permissions-policy",
            "camera=(), microphone=(), geolocation=(), interest-cohort=()",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

async fn auth(State(shared): State<Arc<Shared>>, request: Request) -> Response {
    let given = request
        .uri()
        .query()
        .unwrap_or_default()
        .split('&')
        .find_map(|pair| pair.strip_prefix("t="))
        .unwrap_or_default();
    let mut token = shared
        .launch_token
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !token.as_deref().is_some_and(|t| constant_time_eq(t, given)) {
        return text(
            StatusCode::FORBIDDEN,
            "this launch link is invalid or was already used; start agent-doctor-ui again for a new link",
        );
    }
    *token = None;
    let cookie = format!(
        "{COOKIE}={}; HttpOnly; SameSite=Strict; Path=/",
        shared.cookie_secret
    );
    let mut response = text(StatusCode::SEE_OTHER, "signed in");
    let headers = response.headers_mut();
    headers.insert(header::LOCATION, HeaderValue::from_static("/"));
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        headers.insert(header::SET_COOKIE, value);
    }
    response
}

async fn asset(Path(name): Path<String>) -> Response {
    asset_response(&name)
}

pub(crate) fn redirect(to: &str) -> Response {
    let mut response = text(StatusCode::SEE_OTHER, "see other");
    if let Ok(value) = HeaderValue::from_str(to) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    response
}

pub(crate) fn html(status: StatusCode, body: String) -> Response {
    bytes_owned(status, "text/html; charset=utf-8", body.into_bytes())
}

pub(crate) fn html_error(lang: Lang, status: StatusCode, message: &str) -> Response {
    let title = match status {
        StatusCode::NOT_FOUND => lang.pick("Not found", "Tidak ditemukan"),
        StatusCode::BAD_REQUEST => lang.pick("That did not work", "Belum berhasil"),
        _ => lang.pick("Something went wrong", "Ada masalah"),
    };
    html(status, ad_web::error_page(lang, title, message))
}

/// Loads a session for an HTML page, or the error page to show instead.
pub(crate) fn load_for_page(
    lang: Lang,
    shared: &Shared,
    id: &str,
) -> Result<(ad_model::Report, ad_model::ReviewState), Response> {
    if !valid_id(id) {
        return Err(html_error(
            lang,
            StatusCode::BAD_REQUEST,
            "invalid scan or finding ID",
        ));
    }
    let loaded = shared
        .store
        .load(id)
        .and_then(|report| Ok((report, shared.store.state(id)?)));
    loaded.map_err(|e| {
        if e.is_not_found() {
            html_error(lang, StatusCode::NOT_FOUND, "session not found")
        } else {
            html_error(lang, StatusCode::INTERNAL_SERVER_ERROR, &e.to_string())
        }
    })
}

/// Moves of the last day without a certain result, from the journals.
pub(crate) fn unsettled(shared: &Shared) -> Vec<ad_model::ActionOutcome> {
    if shared.actions.is_none() {
        return Vec::new();
    }
    let now = Timestamp::from_system_time(SystemTime::now());
    let mut list = ad_actions::unsettled(&shared.store);
    list.retain(|outcome| now.nanos_since(&outcome.started) < DAY);
    list
}

/// What a report offers to delete, looking at every file as it is now.
pub(crate) fn choices<'a>(shared: &Shared, report: &'a ad_model::Report) -> Choices<'a> {
    // Tried since this scan, without a certain result: never offered again from it.
    let unsettled: HashSet<String> = unsettled(shared)
        .into_iter()
        .filter(|outcome| outcome.started.is_after(&report.timestamp))
        .map(|outcome| outcome.target)
        .collect();
    Choices::new(report, &|file| {
        if unsettled.contains(&file.path) {
            ad_web::State::Unsure
        } else if !std::fs::symlink_metadata(&file.path).is_ok_and(|m| m.is_file()) {
            ad_web::State::Gone
        } else if ad_actions::accepts_place(&file.path) {
            ad_web::State::Here
        } else {
            ad_web::State::Protected
        }
    })
}

const DAY: i64 = 24 * 3600 * 1_000_000_000;

/// Plans need a scan of the last 24 hours and an open review session.
pub(crate) fn offer(
    shared: &Shared,
    report: &ad_model::Report,
    review: &ad_model::ReviewState,
) -> Offer {
    let age = Timestamp::from_system_time(SystemTime::now()).nanos_since(&report.timestamp);
    if shared.actions.is_none() {
        Offer::Off
    } else if review.status == "CANCELLED" || !(0..DAY).contains(&age) {
        Offer::Old
    } else {
        Offer::Delete
    }
}

async fn results_page(
    State(shared): State<Arc<Shared>>,
    Extension(lang): Extension<Lang>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    let note = Note::from_query(request.uri().query().unwrap_or_default());
    match load_for_page(lang, &shared, &id) {
        Ok((report, review)) => {
            let now = Timestamp::from_system_time(SystemTime::now());
            let offer = offer(&shared, &report, &review);
            let choices = choices(&shared, &report);
            let token = &shared.form_token;
            html(
                StatusCode::OK,
                ad_web::results_page(lang, &report, &choices, offer, note, &now, token),
            )
        }
        Err(response) => response,
    }
}

/// The complete Markdown report with all evidence, as plain text.
async fn full_report(
    State(shared): State<Arc<Shared>>,
    Extension(lang): Extension<Lang>,
    Path(id): Path<String>,
) -> Response {
    let report = match load_for_page(lang, &shared, &id) {
        Ok((report, _)) => report,
        Err(response) => return response,
    };
    match ad_report::render_in(lang, &report, "markdown", "", false) {
        Ok(report) => text(StatusCode::OK, &report),
        Err(e) => html_error(lang, StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

/// Waits a moment for short work, so that most people never see a progress page.
pub(crate) async fn settle(done: impl Fn() -> bool) {
    let end = Instant::now() + clean::SETTLE;
    while !done() && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn asset_response(name: &str) -> Response {
    match ASSETS.iter().find(|a| a.name == name) {
        Some(asset) => bytes(StatusCode::OK, asset.content_type, asset.bytes),
        None => text(StatusCode::NOT_FOUND, "not found"),
    }
}

#[derive(Serialize)]
struct SessionSummary {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    timestamp: Option<ad_model::Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    selected_features: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    findings: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

async fn list_sessions(State(shared): State<Arc<Shared>>) -> Response {
    let ids = match shared.store.list() {
        Ok(ids) => ids,
        Err(e) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let sessions: Vec<SessionSummary> = ids
        .into_iter()
        .map(|id| match shared.store.load(&id) {
            Ok(report) => SessionSummary {
                timestamp: Some(report.timestamp),
                selected_features: Some(report.selected_features.to_vec()),
                findings: Some(report.results.iter().map(|r| r.findings.len()).sum()),
                status: Some(match shared.store.state(&id) {
                    Ok(state) => state.status,
                    Err(e) => format!("UNREADABLE: {e}"),
                }),
                error: None,
                id,
            },
            Err(e) => SessionSummary {
                id,
                timestamp: None,
                selected_features: None,
                findings: None,
                status: None,
                error: Some(e.to_string()),
            },
        })
        .collect();
    json(StatusCode::OK, &serde_json::json!({ "sessions": sessions }))
}

async fn session(State(shared): State<Arc<Shared>>, Path(id): Path<String>) -> Response {
    if !valid_id(&id) {
        return error_json(StatusCode::BAD_REQUEST, "invalid scan or finding ID");
    }
    let loaded = shared
        .store
        .load(&id)
        .and_then(|report| Ok((report, shared.store.state(&id)?)));
    match loaded {
        Ok((report, review)) => json(
            StatusCode::OK,
            &serde_json::json!({ "report": report, "review": review }),
        ),
        Err(e) if e.is_not_found() => error_json(StatusCode::NOT_FOUND, "session not found"),
        Err(e @ SessionError::InvalidId) => error_json(StatusCode::BAD_REQUEST, &e.to_string()),
        Err(e) => error_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

pub(crate) async fn not_found() -> Response {
    text(StatusCode::NOT_FOUND, "not found")
}

fn json<T: Serialize>(status: StatusCode, value: &T) -> Response {
    match serde_json::to_vec(value) {
        Ok(body) => bytes_owned(status, "application/json; charset=utf-8", body),
        Err(e) => text(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

fn error_json(status: StatusCode, message: &str) -> Response {
    json(status, &serde_json::json!({ "error": message }))
}

pub(crate) fn text(status: StatusCode, message: &str) -> Response {
    bytes_owned(
        status,
        "text/plain; charset=utf-8",
        message.as_bytes().to_vec(),
    )
}

fn bytes(status: StatusCode, content_type: &'static str, body: &'static [u8]) -> Response {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
}

fn bytes_owned(status: StatusCode, content_type: &'static str, body: Vec<u8>) -> Response {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
}

fn random_hex() -> Result<String, ServerError> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).map_err(|_| ServerError::Random)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// Compares secrets without stopping at the first differing byte.
pub(crate) fn constant_time_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}
