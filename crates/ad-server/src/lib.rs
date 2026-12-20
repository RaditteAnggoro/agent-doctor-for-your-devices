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
//! - **Scans only read; reviews only write review state.** `GET` and `HEAD`
//!   everywhere; `POST` only on the scan routes (stage U1) and the review routes
//!   (stage U2, ADR 0005), and only with this server's `Origin`, a same-origin
//!   `Sec-Fetch-Site` when present, the cookie and the form token. A scan reads
//!   the chosen folder and saves one new private session; a review writes that
//!   session's review state. Without `--enable-actions` no endpoint can change,
//!   move or delete a file, app or process.
//! - **Actions are opt-in.** Only after [`Ui::enable_actions`] (`--enable-actions`)
//!   can a form save an action plan (stage U3) or carry out one saved plan (stage
//!   U4); otherwise those routes do not exist. Each form has a single-use token of
//!   its own. Approving needs a token bound to the plan's full hash, the typed
//!   start of that hash and a tick, and can only move that one file to the Trash.
//! - **Strict headers.** CSP refusing all scripts and allowing only this server's
//!   own stylesheet; no CORS headers; no caching, framing, sniffing or referrer.
//!
//! All action rules live in `ad-actions`, shared with the CLI.

mod approve;
mod assets;
mod browser;
mod form;
mod language;
mod plan;
mod review;
mod scan;

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::{Arc, Mutex, OnceLock};

use ad_lang::Lang;
use ad_session::{SessionError, SessionStore, valid_id};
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
pub use plan::Apply;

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
    let parts: Vec<&str> = path.split('/').collect();
    match parts.as_slice() {
        ["", "s", id, "cancel"] => valid_id(id),
        ["", "s", id, "d", finding, "review" | "plan"] => valid_id(id) && valid_id(finding),
        ["", "plans", id, "apply"] => valid_id(id),
        _ => false,
    }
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
    actions: Option<plan::Actions>,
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
    /// Adds the plan and approval forms. The caller checks that actions are
    /// supported.
    #[must_use]
    pub fn enable_actions(self) -> Self {
        self.enable_actions_with(ad_actions::apply)
    }

    /// For tests: the same routes with another way to reach the Trash.
    #[doc(hidden)]
    #[must_use]
    pub fn enable_actions_with(mut self, apply: Apply) -> Self {
        // The only other owner would be a running server, which consumes `self`.
        if let Some(shared) = Arc::get_mut(&mut self.shared) {
            shared.actions = Some(plan::Actions {
                plans: plan::Tokens::default(),
                approvals: plan::Tokens::default(),
                apply,
            });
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
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let app = router(self.shared);
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(self.listener)?;
            axum::serve(listener, app).await
        })
    }
}

fn router(shared: Arc<Shared>) -> Router {
    let mut router = Router::new();
    if shared.actions.is_some() {
        router = router
            .route("/s/{id}/d/{finding}/plan", post(plan::create))
            .route("/plans/{id}", get(approve::show))
            .route("/plans/{id}/apply", post(approve::apply));
    }
    router
        .route("/", get(sessions_page))
        .route("/s/{id}", get(summary_page))
        .route("/s/{id}/f/{feature}", get(feature_page))
        .route("/s/{id}/d/{finding}", get(finding_page))
        .route("/s/{id}/d/{finding}/review", post(review::save))
        .route("/s/{id}/cancel", post(review::close))
        .route("/assets/{name}", get(asset))
        .route("/scan", get(scan::form_page).post(scan::start))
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
        StatusCode::NOT_FOUND => lang.pick("NOT FOUND", "TIDAK DITEMUKAN"),
        StatusCode::BAD_REQUEST => lang.pick("INVALID REQUEST", "PERMINTAAN TIDAK VALID"),
        _ => lang.pick("ERROR", "GALAT"),
    };
    html(status, ad_web::error_page(lang, title, message))
}

fn rows(store: &SessionStore) -> Result<Vec<ad_web::SessionRow>, SessionError> {
    Ok(store
        .list()?
        .into_iter()
        .map(|id| match store.load(&id) {
            Ok(report) => ad_web::SessionRow {
                timestamp: Some(report.timestamp.to_rfc3339_utc()),
                features: report.selected_features.to_vec(),
                findings: Some(report.results.iter().map(|r| r.findings.len()).sum()),
                status: Some(match store.state(&id) {
                    Ok(state) => state.status,
                    Err(e) => format!("UNREADABLE: {e}"),
                }),
                error: None,
                id,
            },
            Err(e) => ad_web::SessionRow {
                id,
                error: Some(e.to_string()),
                ..ad_web::SessionRow::default()
            },
        })
        .collect())
}

async fn sessions_page(
    State(shared): State<Arc<Shared>>,
    Extension(lang): Extension<Lang>,
) -> Response {
    match rows(&shared.store) {
        Ok(rows) => html(StatusCode::OK, ad_web::sessions_page(lang, &rows)),
        Err(e) => html_error(lang, StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

/// Loads a session for an HTML page, or the error page to show instead.
fn load_for_page(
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

async fn summary_page(
    State(shared): State<Arc<Shared>>,
    Extension(lang): Extension<Lang>,
    Path(id): Path<String>,
) -> Response {
    match load_for_page(lang, &shared, &id) {
        Ok((report, review)) => html(
            StatusCode::OK,
            ad_web::summary_page(lang, &report, &review, Some(&shared.form_token)),
        ),
        Err(response) => response,
    }
}

async fn feature_page(
    State(shared): State<Arc<Shared>>,
    Extension(lang): Extension<Lang>,
    Path((id, feature)): Path<(String, String)>,
    request: Request,
) -> Response {
    let filter = ad_web::Filter::from_query(request.uri().query().unwrap_or_default());
    match load_for_page(lang, &shared, &id) {
        Ok((report, review)) => {
            match ad_web::feature_page(lang, &report, &review, &feature, filter) {
                Some(page) => html(StatusCode::OK, page),
                None => html_error(
                    lang,
                    StatusCode::NOT_FOUND,
                    lang.pick(
                        "feature not in this session",
                        "fitur ini tidak ada di sesi ini",
                    ),
                ),
            }
        }
        Err(response) => response,
    }
}

async fn finding_page(
    State(shared): State<Arc<Shared>>,
    Extension(lang): Extension<Lang>,
    Path((id, finding)): Path<(String, String)>,
    request: Request,
) -> Response {
    let saved = request
        .uri()
        .query()
        .is_some_and(|q| q.split('&').any(|p| p == "saved=1"));
    let plan_token = shared
        .actions
        .as_ref()
        .and_then(|actions| actions.plans.issue(&id, &finding));
    let form = ad_web::ReviewForm {
        token: &shared.form_token,
        saved,
        plan_token: plan_token.as_deref(),
    };
    match load_for_page(lang, &shared, &id) {
        Ok((report, review)) => {
            match ad_web::finding_page(lang, &report, &review, &finding, Some(form)) {
                Some(page) => html(StatusCode::OK, page),
                None => html_error(
                    lang,
                    StatusCode::NOT_FOUND,
                    lang.pick(
                        "finding not in this session",
                        "temuan ini tidak ada di sesi ini",
                    ),
                ),
            }
        }
        Err(response) => response,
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

async fn not_found() -> Response {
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
