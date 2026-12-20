//! Security tests against a real server on a random loopback port, using raw
//! HTTP so every header is under the test's control. Sessions are synthetic.
#![cfg(unix)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime};

use ad_actions::{Applied, Backend, Options, Refusal};
use ad_model::{ActionOutcome, Environment, Fingerprint, Plan, Timestamp};
use ad_platform::Interrupt;
use ad_scan::Cancel;
use ad_server::{Apply, Prepare, ServerError, bind, bind_or_any};
use ad_session::SessionStore;

/// Windows canonical paths start with `\\?\`, a form the scope rules refuse.
fn plain(path: PathBuf) -> PathBuf {
    path.to_string_lossy()
        .strip_prefix(r"\\?\")
        .map(PathBuf::from)
        .unwrap_or(path)
}

static NEXT: AtomicU32 = AtomicU32::new(0);

struct Temp(PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn private_dir(path: &Path) {
    fs::create_dir(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap_or_else(|e| panic!("{e}"));
}

fn sessions() -> (Temp, PathBuf) {
    let base =
        plain(fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir()));
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = base.join(format!("ad-server-test-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    private_dir(&root);
    let dir = root.join("sessions");
    private_dir(&dir);
    let file = dir.join("scan-a.json");
    fs::write(
        &file,
        r#"{"schema_version": "1.0", "scan_id": "scan-a", "timestamp": "2026-10-29T00:00:00Z",
            "selected_features": ["junk"], "results": [{"feature": "junk", "findings": [{"id": "J-000001"}]}]}"#,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap_or_else(|e| panic!("{e}"));
    (Temp(root), dir)
}

struct Running {
    addr: SocketAddr,
    token: String,
    _temp: Temp,
    dir: PathBuf,
    /// What Ctrl+C sets, and the thread that ends after it.
    interrupt: Interrupt,
    serving: JoinHandle<std::io::Result<()>>,
}

fn start() -> Running {
    start_with(false)
}

fn start_with(actions: bool) -> Running {
    // Never `enable_actions`: that one uses the real Trash.
    start_custom(actions.then_some((prepare_anywhere as Prepare, with_fake_trash as Apply)))
}

fn start_custom(actions: Option<(Prepare, Apply)>) -> Running {
    let (temp, dir) = sessions();
    let mut ui = bind(
        "127.0.0.1:0".parse().unwrap_or_else(|e| panic!("{e}")),
        SessionStore::new(&dir),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    if let Some((prepare, apply)) = actions {
        ui = ui.enable_actions_with(prepare, apply);
    }
    let addr = ui.local_addr().unwrap_or_else(|e| panic!("{e}"));
    let token = ui
        .launch_url()
        .split("t=")
        .nth(1)
        .unwrap_or_default()
        .to_owned();
    assert_eq!(ui.launch_url(), format!("http://{addr}/auth?t={token}"));
    let interrupt = Interrupt::default();
    let stop = interrupt.clone();
    let serving = std::thread::spawn(move || ui.serve_until(&stop));
    Running {
        addr,
        token,
        _temp: temp,
        dir,
        interrupt,
        serving,
    }
}

struct Reply {
    status: u16,
    head: String,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
    }
}

/// Sends `request` (lines without the final blank line) and reads the reply.
fn send(addr: SocketAddr, lines: &[&str]) -> Reply {
    let mut stream = TcpStream::connect(addr).unwrap_or_else(|e| panic!("{e}"));
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap_or_else(|e| panic!("{e}"));
    let raw = format!("{}\r\nConnection: close\r\n\r\n", lines.join("\r\n"));
    stream
        .write_all(raw.as_bytes())
        .unwrap_or_else(|e| panic!("{e}"));
    let mut text = String::new();
    stream
        .read_to_string(&mut text)
        .unwrap_or_else(|e| panic!("{e}"));
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Reply {
        status,
        head: head.to_owned(),
        body: body.to_owned(),
    }
}

fn get(server: &Running, path: &str, extra: &[&str]) -> Reply {
    let request = format!("GET {path} HTTP/1.1");
    let host = format!("Host: {}", server.addr);
    let mut lines = vec![request.as_str(), host.as_str()];
    lines.extend_from_slice(extra);
    send(server.addr, &lines)
}

/// Signs in and reads pages in Indonesian, the language most checks here look for.
fn sign_in(server: &Running) -> String {
    format!("{}; ad_lang=id", sign_in_only(server))
}

/// Uses the one-time link and returns the `Cookie:` header line it granted.
fn sign_in_only(server: &Running) -> String {
    let reply = get(server, &format!("/auth?t={}", server.token), &[]);
    assert_eq!(reply.status, 303, "{}", reply.head);
    let cookie = reply.header("set-cookie").unwrap_or_default();
    assert!(
        cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"),
        "{cookie}"
    );
    format!("Cookie: {}", cookie.split(';').next().unwrap_or_default())
}

#[test]
fn refuses_non_loopback_addresses() {
    for addr in ["0.0.0.0:0", "[::]:0", "192.0.2.1:0"] {
        let result = bind(
            addr.parse().unwrap_or_else(|e| panic!("{e}")),
            SessionStore::new("/nonexistent"),
        );
        assert!(matches!(result, Err(ServerError::NotLoopback(_))), "{addr}");
    }
}

#[test]
fn preferred_port_is_used_when_free_and_replaced_when_taken() {
    let (_temp, dir) = sessions();
    // Find a free port, then release it so bind_or_any can take it.
    let free = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .unwrap_or_else(|e| panic!("{e}"));
    let (ui, fell_back) =
        bind_or_any(free, SessionStore::new(&dir)).unwrap_or_else(|e| panic!("{e}"));
    assert!(!fell_back);
    assert_eq!(ui.local_addr().unwrap_or_else(|e| panic!("{e}")), free);

    // The port is now held by `ui`: a second server falls back to another port.
    let (other, fell_back) =
        bind_or_any(free, SessionStore::new(&dir)).unwrap_or_else(|e| panic!("{e}"));
    let other_addr = other.local_addr().unwrap_or_else(|e| panic!("{e}"));
    assert!(fell_back);
    assert_ne!(other_addr.port(), free.port());
    assert!(other_addr.ip().is_loopback());
    assert!(
        other
            .launch_url()
            .starts_with(&format!("http://{other_addr}/auth?t="))
    );

    // An explicit port never falls back, and non-loopback is still refused.
    assert!(matches!(
        bind(free, SessionStore::new(&dir)),
        Err(ServerError::Io(_))
    ));
    assert!(matches!(
        bind_or_any(
            "0.0.0.0:7878".parse().unwrap_or_else(|e| panic!("{e}")),
            SessionStore::new(&dir)
        ),
        Err(ServerError::NotLoopback(_))
    ));
}

#[test]
fn launch_token_works_once_and_wrong_tokens_fail() {
    let server = start();
    assert_eq!(get(&server, "/auth?t=wrong", &[]).status, 403);
    assert_eq!(get(&server, "/auth", &[]).status, 403);
    sign_in(&server);
    let again = get(&server, &format!("/auth?t={}", server.token), &[]);
    assert_eq!(again.status, 403);
    assert!(again.body.contains("already used"));
}

#[test]
fn everything_needs_the_cookie() {
    let server = start();
    for path in [
        "/",
        "/api/sessions",
        "/api/sessions/scan-a",
        "/assets/app.css",
        "/nope",
    ] {
        assert_eq!(get(&server, path, &[]).status, 401, "{path}");
        assert_eq!(
            get(&server, path, &["Cookie: ad_ui=forged"]).status,
            401,
            "{path}"
        );
    }
}

#[test]
fn signed_in_reads_sessions_and_page() {
    let server = start();
    let cookie = sign_in(&server);
    let list = get(&server, "/api/sessions", &[&cookie]);
    assert_eq!(list.status, 200);
    assert!(list.body.contains(r#""id":"scan-a""#) && list.body.contains(r#""findings":1"#));
    assert!(list.body.contains(r#""status":"ACTIVE""#), "{}", list.body);

    let one = get(&server, "/api/sessions/scan-a", &[&cookie]);
    assert_eq!(one.status, 200);
    assert!(one.body.contains(r#""report":"#) && one.body.contains(r#""review":"#));
    assert_eq!(
        one.header("content-type"),
        Some("application/json; charset=utf-8")
    );

    assert_eq!(
        get(&server, "/api/sessions/scan-missing", &[&cookie]).status,
        404
    );
    assert_eq!(get(&server, "/api/sessions/a.b", &[&cookie]).status, 400);
    assert_eq!(
        get(&server, "/api/sessions/..%2Fsecret", &[&cookie]).status,
        400
    );
    assert_eq!(
        get(&server, "/assets/../Cargo.toml", &[&cookie]).status,
        404
    );

    let page = get(&server, "/", &[&cookie]);
    assert_eq!(page.status, 200);
    assert!(page.body.contains("<!DOCTYPE html>"));
}

#[test]
fn foreign_host_origin_and_cross_site_requests_are_refused() {
    let server = start();
    let cookie = sign_in(&server);
    let port = server.addr.port();
    let evil_host = format!("Host: evil.example:{port}");
    for lines in [
        vec![
            "GET /api/sessions HTTP/1.1",
            evil_host.as_str(),
            cookie.as_str(),
        ],
        vec!["GET /api/sessions HTTP/1.1", cookie.as_str()],
    ] {
        assert_eq!(send(server.addr, &lines).status, 403, "{lines:?}");
    }
    let localhost = format!("Host: localhost:{port}");
    let ok = send(
        server.addr,
        &["GET /api/sessions HTTP/1.1", &localhost, &cookie],
    );
    assert_eq!(ok.status, 200);

    for extra in [
        "Origin: http://evil.example",
        "Origin: null",
        "Sec-Fetch-Site: cross-site",
        "Sec-Fetch-Site: same-site",
    ] {
        assert_eq!(
            get(&server, "/api/sessions", &[&cookie, extra]).status,
            403,
            "{extra}"
        );
    }
    let own_origin = format!("Origin: http://{}", server.addr);
    // A repeated header or a foreign absolute URL is refused, even next to a good one.
    let own_host = format!("Host: {}", server.addr);
    for extra in [
        [own_host.as_str(), own_host.as_str()],
        [own_host.as_str(), evil_host.as_str()],
    ] {
        let mut lines = vec!["GET /api/sessions HTTP/1.1", cookie.as_str()];
        lines.extend(extra);
        assert_ne!(send(server.addr, &lines).status, 200, "{extra:?}");
    }
    let twice = get(
        &server,
        "/api/sessions",
        &[&cookie, &own_origin, "Origin: http://evil.example"],
    );
    assert_eq!(twice.status, 403);
    let absolute = format!("GET http://evil.example:{port}/api/sessions HTTP/1.1");
    assert_eq!(
        send(server.addr, &[&absolute, &own_host, &cookie]).status,
        403
    );
    let same = get(
        &server,
        "/api/sessions",
        &[&cookie, &own_origin, "Sec-Fetch-Site: same-origin"],
    );
    assert_eq!(same.status, 200);
}

#[test]
fn only_get_and_head_and_strict_headers_everywhere() {
    let server = start();
    let cookie = sign_in(&server);
    let host = format!("Host: {}", server.addr);
    for method in ["POST", "PUT", "DELETE", "PATCH", "OPTIONS"] {
        let line = format!("{method} /api/sessions HTTP/1.1");
        let reply = send(server.addr, &[&line, &host, &cookie, "Content-Length: 0"]);
        assert_eq!(reply.status, 405, "{method}");
        assert_eq!(reply.header("allow"), Some("GET, HEAD"));
    }
    for reply in [
        get(&server, "/api/sessions", &[]),
        get(&server, "/api/sessions", &[&cookie]),
        get(&server, "/", &[&cookie]),
    ] {
        let csp = reply.header("content-security-policy").unwrap_or_default();
        assert!(csp.starts_with("default-src 'none'") && csp.contains("frame-ancestors 'none'"));
        assert!(csp.contains("script-src 'none'") && csp.contains("form-action 'self'"));
        // `no-referrer` would make browsers send `Origin: null` on our own POSTs.
        assert_eq!(reply.header("referrer-policy"), Some("same-origin"));
        assert_eq!(reply.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(reply.header("x-frame-options"), Some("DENY"));
        assert_eq!(reply.header("cache-control"), Some("no-store"));
        assert!(!reply.head.to_ascii_lowercase().contains("access-control-"));
    }
}

#[test]
fn serving_never_writes_to_the_session_folder() {
    let server = start();
    let before: Vec<_> = list(&server.dir);
    let cookie = sign_in(&server);
    for path in ["/api/sessions", "/api/sessions/scan-a", "/"] {
        get(&server, path, &[&cookie]);
    }
    assert_eq!(list(&server.dir), before);
}

fn list(dir: &Path) -> Vec<(String, u64)> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{e}"))
        .filter_map(Result::ok)
        .map(|e| {
            let len = e.metadata().map(|m| m.len()).unwrap_or(0);
            (e.file_name().to_string_lossy().into_owned(), len)
        })
        .collect();
    entries.sort();
    entries
}

#[test]
fn html_pages_render_without_scripts() {
    let server = start();
    let cookie = sign_in(&server);
    for (path, status) in [
        ("/", 200),
        ("/s/scan-a", 200),
        ("/s/scan-a?note=none", 200),
        ("/s/scan-a/f/junk", 404),
        ("/s/missing/report", 404),
        ("/s/scan-missing", 404),
        ("/s/a.b", 400),
    ] {
        let reply = get(&server, path, &[&cookie]);
        assert_eq!(reply.status, status, "{path}");
        assert_eq!(
            reply.header("content-type"),
            Some(if path.contains("/f/") {
                "text/plain; charset=utf-8"
            } else {
                "text/html; charset=utf-8"
            }),
            "{path}"
        );
        assert!(
            path.contains("/f/") || reply.body.starts_with("<!DOCTYPE html>"),
            "{path}"
        );
        assert!(
            !reply.body.to_ascii_lowercase().contains("<script"),
            "{path}"
        );
        let csp = reply.header("content-security-policy").unwrap_or_default();
        assert!(csp.contains("script-src 'none'"), "{path}");
    }
    // The whole report is plain text, so nothing in it can act in the browser.
    let report = get(&server, "/s/scan-a/report", &[&cookie]);
    assert_eq!(
        (report.status, report.header("content-type")),
        (200, Some("text/plain; charset=utf-8"))
    );
    assert!(report.body.contains("J-000001") && report.body.contains("scan-a"));
    let css = get(&server, "/assets/app.css", &[&cookie]);
    assert_eq!(
        (css.status, css.header("content-type")),
        (200, Some("text/css; charset=utf-8"))
    );
}

/// Sends a urlencoded POST with `extra` headers.
fn post(server: &Running, path: &str, extra: &[&str], body: &str) -> Reply {
    let request = format!("POST {path} HTTP/1.1");
    let host = format!("Host: {}", server.addr);
    let length = format!("Content-Length: {}", body.len());
    let mut lines = vec![request.as_str(), host.as_str(), length.as_str()];
    lines.extend_from_slice(extra);
    let mut stream = TcpStream::connect(server.addr).unwrap_or_else(|e| panic!("{e}"));
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap_or_else(|e| panic!("{e}"));
    let raw = format!("{}\r\nConnection: close\r\n\r\n{body}", lines.join("\r\n"));
    stream
        .write_all(raw.as_bytes())
        .unwrap_or_else(|e| panic!("{e}"));
    let mut text = String::new();
    stream
        .read_to_string(&mut text)
        .unwrap_or_else(|e| panic!("{e}"));
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    Reply {
        status: head
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
        head: head.to_owned(),
        body: body.to_owned(),
    }
}

/// The hidden form token on `/scan`.
fn form_token(server: &Running, cookie: &str) -> String {
    let page = get(server, "/scan", &[cookie]);
    assert_eq!(page.status, 200, "{}", page.body);
    page.body
        .split(r#"name="token" value=""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_default()
        .to_owned()
}

const FORM: &str = "Content-Type: application/x-www-form-urlencoded";

fn percent(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b == b'/' || b == b'-' || b == b'_' || b == b'.' {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn scan_body(token: &str, root: &str) -> String {
    format!("token={token}&root={}", percent(root))
}

#[test]
fn post_needs_own_origin_cookie_token_and_form() {
    let server = start();
    let cookie = sign_in(&server);
    let token = form_token(&server, &cookie);
    assert_eq!(token.len(), 64);
    let origin = format!("Origin: http://{}", server.addr);
    let body = scan_body(&token, "/nonexistent-agent-doctor-test");

    let refused = [
        (vec![cookie.as_str(), FORM], 403),                 // no Origin
        (vec![cookie.as_str(), FORM, "Origin: null"], 403), // opaque origin
        (
            vec![cookie.as_str(), FORM, "Origin: http://evil.example"],
            403,
        ),
        (
            vec![
                cookie.as_str(),
                FORM,
                origin.as_str(),
                "Sec-Fetch-Site: cross-site",
            ],
            403,
        ),
        (
            vec![
                cookie.as_str(),
                FORM,
                origin.as_str(),
                "Sec-Fetch-Site: none",
            ],
            403,
        ),
        (vec![FORM, origin.as_str()], 401), // no cookie
        (
            vec![cookie.as_str(), origin.as_str(), "Content-Type: text/plain"],
            415,
        ),
    ];
    for (extra, status) in refused {
        let reply = post(&server, "/scan", &extra, &body);
        assert_eq!(reply.status, status, "{extra:?}: {}", reply.body);
    }
    let wrong = post(
        &server,
        "/scan",
        &[&cookie, FORM, &origin],
        &scan_body("0".repeat(64).as_str(), "/tmp"),
    );
    assert_eq!(wrong.status, 403);
    assert!(wrong.body.contains("kedaluwarsa"));
    let malformed = post(&server, "/scan", &[&cookie, FORM, &origin], "token=%zz");
    assert_eq!(malformed.status, 400);
    let huge = post(
        &server,
        "/scan",
        &[&cookie, FORM, &origin],
        &format!("token={token}&root={}", "a".repeat(20_000)),
    );
    assert_eq!(huge.status, 413);
    // POST is only accepted on the scan routes.
    for path in ["/", "/api/sessions", "/scan/status", "/s/scan-a"] {
        let reply = post(&server, path, &[&cookie, FORM, &origin], &body);
        assert_eq!(reply.status, 405, "{path}");
    }
    // The cancel route checks the same token.
    let cancel = post(
        &server,
        "/scan/cancel",
        &[&cookie, FORM, &origin],
        "token=x",
    );
    assert_eq!(cancel.status, 403);
    let cancel = post(
        &server,
        "/scan/cancel",
        &[&cookie, FORM, &origin],
        &format!("token={token}"),
    );
    assert_eq!(cancel.status, 303);
}

#[test]
fn scan_choices_are_checked_like_the_cli() {
    let server = start();
    let cookie = sign_in(&server);
    let token = form_token(&server, &cookie);
    let origin = format!("Origin: http://{}", server.addr);
    let cases = [
        (
            scan_body(&token, "/"),
            "folder yang dilindungi atau seluruh volume ditolak",
        ),
        (
            scan_body(&token, "/nonexistent-agent-doctor-test"),
            "no such file",
        ),
        (scan_body(&token, "../x"), "path dengan .. ditolak"),
        (scan_body(&token, ""), "Pilih dulu foldernya"),
        (format!("token={token}&root=/tmp&feature=x"), "x"),
    ];
    for (body, expected) in cases {
        let reply = post(
            &server,
            "/scan",
            &[&cookie, FORM, &origin, "Sec-Fetch-Site: same-origin"],
            &body,
        );
        assert_eq!(reply.status, 400, "{body}: {}", reply.body);
        assert!(reply.body.contains(expected), "{expected}: {}", reply.body);
        assert!(reply.body.contains(r#"role="alert""#));
    }
    // Typed values come back escaped, never as markup.
    let reply = post(
        &server,
        "/scan",
        &[&cookie, FORM, &origin],
        &scan_body(&token, "/x\"><b>y"),
    );
    assert!(
        reply.body.contains("/x&quot;&gt;&lt;b&gt;y"),
        "{}",
        reply.body
    );
    assert!(!reply.body.contains("<b>y"));
    // Nothing was saved by refused scans.
    assert_eq!(list(&server.dir).len(), 1);
}

#[test]
fn scan_reads_the_folder_saves_a_private_session_and_shows_it() {
    let server = start();
    let cookie = sign_in(&server);
    let token = form_token(&server, &cookie);
    let origin = format!("Origin: http://{}", server.addr);
    let tree = server
        .dir
        .parent()
        .map(|p| p.join("tree"))
        .unwrap_or_default();
    private_dir(&tree);
    for name in ["a.txt", "b.txt"] {
        fs::write(tree.join(name), "same bytes").unwrap_or_else(|e| panic!("{e}"));
    }
    let before = list(&tree);

    let started = post(
        &server,
        "/scan",
        &[&cookie, FORM, &origin, "Sec-Fetch-Site: same-origin"],
        &scan_body(&token, &tree.to_string_lossy()),
    );
    assert_eq!(started.status, 303, "{}", started.body);
    assert_eq!(started.header("location"), Some("/scan/status"));

    let mut location = String::new();
    for _ in 0..200 {
        let status = get(&server, "/scan/status", &[&cookie]);
        if status.status == 303 {
            location = status.header("location").unwrap_or_default().to_owned();
            break;
        }
        assert_eq!(status.status, 200, "{}", status.body);
        assert!(
            status
                .body
                .contains(r#"<meta http-equiv="refresh" content="2">"#)
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    let id = location.strip_prefix("/s/").unwrap_or_default().to_owned();
    assert!(id.starts_with("scan-"), "{location}");

    // The scanned folder is untouched; one new private session exists.
    assert_eq!(list(&tree), before);
    let saved = server.dir.join(format!("{id}.json"));
    let mode = fs::metadata(&saved).map(|m| m.permissions().mode() & 0o777);
    assert_eq!(mode.ok(), Some(0o600));
    let summary = get(&server, &location, &[&cookie]);
    assert_eq!(summary.status, 200);
    let api = get(&server, &format!("/api/sessions/{id}"), &[&cookie]);
    assert!(
        api.body.contains(r#""match_type":"EXACT_CONTENT""#),
        "{}",
        api.body
    );
    let version = concat!(r#""version":""#, env!("CARGO_PKG_VERSION"), r#"""#);
    assert!(api.body.contains(version), "{}", api.body);
    // The finished job is cleared: the start page is available again.
    assert_eq!(get(&server, "/scan/status", &[&cookie]).status, 303);
    assert_eq!(get(&server, "/scan", &[&cookie]).status, 200);
}

/// Five synthetic old files, three of them copies of each other.
const FILES: [(&str, &str); 5] = [
    ("a <b>.tmp", "synthetic copy"),
    ("b.tmp", "synthetic copy"),
    ("c.tmp", "synthetic copy"),
    ("one.tmp", "first synthetic leftover"),
    ("two.tmp", "second"),
];

/// Scans the synthetic files through the UI. Returns their folder and the
/// session's page.
fn scanned(server: &Running, cookie: &str, token: &str) -> (PathBuf, String) {
    scanned_with(server, cookie, token, &[])
}

fn scanned_with(
    server: &Running,
    cookie: &str,
    token: &str,
    more: &[(String, String)],
) -> (PathBuf, String) {
    let tree = server.dir.with_file_name("tree");
    private_dir(&tree);
    private_dir(&tree.join("src"));
    let old = SystemTime::now() - Duration::from_secs(400 * 24 * 3600);
    let more = more
        .iter()
        .map(|(name, text)| (name.as_str(), text.as_str()));
    for (name, text) in FILES.into_iter().chain(more) {
        let path = tree.join(name);
        fs::write(&path, text).unwrap_or_else(|e| panic!("{e}"));
        fs::File::options()
            .write(true)
            .open(&path)
            .and_then(|f| f.set_modified(old))
            .unwrap_or_else(|e| panic!("{e}"));
    }
    let root = tree.to_string_lossy().into_owned();
    let origin = format!("Origin: http://{}", server.addr);
    let signed = [cookie, FORM, origin.as_str()];
    let started = post(server, "/scan", &signed, &scan_body(token, &root));
    assert_eq!(started.status, 303, "{}", started.body);
    let session = (0..500).find_map(|_| {
        let reply = get(server, "/scan/status", &[cookie]);
        if reply.status == 303 {
            return reply.header("location").map(str::to_owned);
        }
        std::thread::sleep(Duration::from_millis(20));
        None
    });
    (tree, session.unwrap_or_default())
}

/// Moves into a sibling folder of the scanned tree, as the real Trash would, and
/// notes every call. `trash/mode` makes it misbehave.
struct FakeTrash;

impl Backend for FakeTrash {
    fn available(&self) -> Result<(), Refusal> {
        Ok(())
    }
    fn processes(&self, _: &dyn Fn() -> bool) -> Result<String, String> {
        Err("not used for files".into())
    }
    fn trash(&self, target: &Fingerprint) -> Result<String, String> {
        let text = |e: std::io::Error| e.to_string();
        let path = Path::new(&target.path);
        let (Some(tree), Some(name)) = (path.parent(), path.file_name()) else {
            return Err("no parent".into());
        };
        let trash = tree.with_file_name("trash");
        let mut calls = fs::File::options()
            .append(true)
            .create(true)
            .open(trash.join("calls"))
            .map_err(text)?;
        calls.write_all(b"x").map_err(text)?;
        let mode = fs::read_to_string(trash.join("mode")).unwrap_or_default();
        match mode.as_str() {
            "error" => return Err("synthetic failure".into()),
            // Waits for the test, at most 20 seconds.
            "hold" => {
                let go = trash.join("go");
                for _ in 0..2000 {
                    if go.exists() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            "seal" => {
                let sessions = tree.with_file_name("sessions");
                fs::set_permissions(sessions, fs::Permissions::from_mode(0o500)).map_err(text)?;
            }
            _ => {}
        }
        fs::rename(path, trash.join(name)).map_err(text)?;
        match mode.as_str() {
            "lost" => return Err("helper timed out".into()),
            "panic" => panic!("synthetic panic"),
            _ => {}
        }
        Ok(trash.join(name).to_string_lossy().into_owned())
    }
}

fn with_fake_trash(
    store: &SessionStore,
    env: &Environment,
    plan: &str,
    approval: &str,
    cancel: &Cancel,
) -> Result<Applied, Refusal> {
    ad_actions::apply_with(&FakeTrash, store, env, plan, approval, cancel)
}

/// [`ad_actions::prepare`] without its question for the native Trash, which only
/// macOS answers.
fn prepare_anywhere(
    store: &SessionStore,
    _: &Environment,
    scan: &str,
    finding: &str,
    options: &Options,
    cancel: &Cancel,
) -> Result<Plan, Refusal> {
    let storage = |e: ad_session::SessionError| Refusal::Storage(e.to_string());
    let report = store.load(scan).map_err(storage)?;
    if options.target.contains("/big-") {
        return Err(Refusal::Invalid("synthetic refusal".into()));
    }
    let plan = ad_actions::build(cancel, &report, finding, options, SystemTime::now())
        .map_err(Refusal::Invalid)?;
    store.save_plan(&plan.id, &plan).map_err(storage)?;
    Ok(plan)
}

/// A signed-in server with the synthetic files scanned and a fake Trash.
struct Cleaning {
    server: Running,
    cookie: String,
    origin: String,
    token: String,
    tree: PathBuf,
    session: String,
}

impl Cleaning {
    fn new() -> Self {
        Self::with(prepare_anywhere, with_fake_trash, &[])
    }

    fn with(prepare: Prepare, apply: Apply, more: &[(String, String)]) -> Self {
        let server = start_custom(Some((prepare, apply)));
        let cookie = sign_in(&server);
        let token = form_token(&server, &cookie);
        let (tree, session) = scanned_with(&server, &cookie, &token, more);
        private_dir(&tree.with_file_name("trash"));
        Self {
            origin: format!("Origin: http://{}", server.addr),
            server,
            cookie,
            token,
            tree,
            session,
        }
    }

    fn mode(&self, mode: &str) {
        fs::write(self.tree.with_file_name("trash").join("mode"), mode)
            .unwrap_or_else(|e| panic!("{e}"));
    }

    /// Lets a held move go on.
    fn release(&self) {
        fs::write(self.tree.with_file_name("trash").join("go"), "")
            .unwrap_or_else(|e| panic!("{e}"));
    }

    fn calls(&self) -> usize {
        fs::read(self.tree.with_file_name("trash").join("calls")).map_or(0, |c| c.len())
    }

    /// Names still in the scanned folder.
    fn left(&self) -> Vec<String> {
        let names = list(&self.tree).into_iter().map(|(name, _)| name);
        names.filter(|name| name != "src").collect()
    }

    fn post(&self, path: &str, rest: &str) -> Reply {
        let signed = [self.cookie.as_str(), FORM, self.origin.as_str()];
        let body = format!("token={}&{rest}", self.token);
        post(&self.server, path, &signed, &body)
    }

    /// Sends a choice from the results page, waits for the checks and returns the
    /// page that follows.
    fn choose(&self, rest: &str) -> String {
        let reply = self.post(&format!("{}/clean", self.session), rest);
        assert_eq!(reply.header("location"), Some("/clean"), "{}", reply.body);
        self.settled()
    }

    fn show(&self) -> String {
        get(&self.server, "/clean", &[&self.cookie]).body
    }

    /// `/clean` once nothing runs any more.
    fn settled(&self) -> String {
        assert!(until(|| !self.show().contains("http-equiv")));
        self.show()
    }

    fn results(&self) -> String {
        get(&self.server, &self.session, &[&self.cookie]).body
    }

    /// Where a choice leads that asks for no confirmation.
    fn refused(&self, rest: &str) -> String {
        let reply = self.post(&format!("{}/clean", self.session), rest);
        assert_eq!(reply.status, 303, "{}", reply.body);
        let to = reply.header("location").unwrap_or_default();
        to.strip_prefix(&self.session).unwrap_or(to).to_owned()
    }

    fn go(&self, approve: &str) -> Reply {
        self.post("/clean/go", &format!("approve={approve}"))
    }
}

/// The form values of the checkboxes on a results page.
fn page_keys(page: &str) -> impl Iterator<Item = &str> {
    page.split(r#"name="pick" value=""#)
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
}

/// The single-use token of a confirmation page, or nothing if it has none.
fn approval(page: &str) -> String {
    page.split(r#"name="approve" value=""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_default()
        .to_owned()
}

/// Waits up to 20 seconds.
fn until(done: impl Fn() -> bool) -> bool {
    (0..2000).any(|_| {
        std::thread::sleep(Duration::from_millis(10));
        done()
    })
}

#[test]
fn nothing_can_be_deleted_without_enable_actions() {
    let server = start();
    let cookie = sign_in(&server);
    let token = form_token(&server, &cookie);
    let (tree, session) = scanned(&server, &cookie, &token);
    let origin = format!("Origin: http://{}", server.addr);
    let signed = [cookie.as_str(), FORM, origin.as_str()];
    let page = get(&server, &session, &[&cookie]).body;
    assert!(page.contains("one.tmp") && page.contains("--enable-actions"));
    assert!(!page.contains("checkbox") && !page.contains("/clean"));
    let body = format!("token={token}&what=all&approve=x");
    for path in [&format!("{session}/clean"), "/clean/go", "/clean/stop"] {
        assert_eq!(post(&server, path, &signed, &body).status, 404, "{path}");
    }
    assert_eq!(get(&server, "/clean", &[&cookie]).status, 404);
    assert_eq!(list(&tree).len(), FILES.len() + 1);
}

#[test]
fn files_move_only_after_the_confirmation_and_only_once() {
    let c = Cleaning::new();
    let path = format!("{}/clean", c.session);
    let before = c.results();
    assert!(before.contains("4 file bisa dihapus") && before.contains("a &lt;b&gt;.tmp"));

    // The four checks of every POST, on both routes.
    let foreign = "Origin: http://evil.example";
    let cross = "Sec-Fetch-Site: cross-site";
    let all = format!("token={}&what=all", c.token);
    for path in [path.as_str(), "/clean/go", "/clean/stop"] {
        for (extra, status) in [
            (vec![c.cookie.as_str(), FORM], 403),
            (vec![c.cookie.as_str(), FORM, foreign], 403),
            (vec![c.cookie.as_str(), FORM, c.origin.as_str(), cross], 403),
            (vec![FORM, c.origin.as_str()], 401),
        ] {
            assert_eq!(post(&c.server, path, &extra, &all).status, status);
        }
        let signed = [c.cookie.as_str(), FORM, c.origin.as_str()];
        let stale = all.replace(&c.token, &"0".repeat(64));
        assert_eq!(post(&c.server, path, &signed, &stale).status, 403);
        assert_eq!(
            get(&c.server, &format!("{path}?{all}"), &[&c.cookie]).status,
            405
        );
    }
    // Nothing chosen, or nothing that the report offers.
    for rest in [
        "what=picked",
        "what=picked&pick=J-999999&pick=/etc/hosts",
        "",
    ] {
        let reply = c.post(&path, rest);
        let back = format!("{}?note=none", c.session);
        assert_eq!(reply.header("location"), Some(back.as_str()), "{rest}");
    }
    assert_eq!(get(&c.server, "/clean", &[&c.cookie]).status, 303);

    // The confirmation lists every exact file. Showing it moves nothing.
    let page = c.choose("what=all");
    assert!(page.contains("Hapus 4 file?"), "{page}");
    for name in ["b.tmp", "c.tmp", "one.tmp", "two.tmp"] {
        assert!(page.contains(&format!("/tree/{name}")), "{name}");
    }
    let approve = approval(&page);
    assert_eq!(approve.len(), 64);
    let zeros = "0".repeat(64);
    for wrong in ["", "x", c.token.as_str(), zeros.as_str()] {
        assert_eq!(c.go(wrong).status, 403, "{wrong}");
    }
    // A newer choice replaces the older confirmation.
    let newer = approval(&c.choose("what=all"));
    assert_eq!(c.go(&approve).status, 403);
    assert_eq!((c.calls(), c.left().len()), (0, FILES.len()));

    assert_eq!(c.go(&newer).status, 303);
    let page = c.settled();
    assert!(page.contains("Beres. 4 file dihapus"), "{page}");
    assert_eq!((c.calls(), c.left()), (4, vec!["a <b>.tmp".to_owned()]));
    // Every file has its own finished journal.
    let journals = list(&c.server.dir)
        .iter()
        .filter(|(name, _)| name.ends_with(".outcome.json"))
        .count();
    assert_eq!(journals, 4);
    // Sending the confirmation again moves nothing more.
    assert_eq!(c.go(&newer).header("location"), Some("/clean"));
    assert_eq!(c.calls(), 4);
    // The copy that stayed is old too, but this scan never offers the last one.
    let key = page_keys(&before).find(|key| key.starts_with("D-") && key.ends_with(".0"));
    let page = c.results();
    assert!(page.contains("Tidak ada yang perlu dibersihkan"), "{page}");
    assert!(page.contains("salinan lainnya sudah tidak ada: 1 file"));
    assert_eq!(c.refused("what=all"), "?note=none");
    let pick = format!("what=picked&pick={}", key.unwrap_or_default());
    assert_eq!(c.refused(&pick), "?note=outdated");
    assert_eq!(c.calls(), 4);
}

#[test]
fn one_copy_stays_even_when_every_copy_is_ticked() {
    let c = Cleaning::new();
    let page = get(&c.server, &c.session, &[&c.cookie]).body;
    let copies: String = page_keys(&page)
        .filter(|key| key.starts_with("D-"))
        .map(|key| format!("&pick={key}"))
        .collect();
    assert_eq!(copies.matches("pick").count(), 3);
    let page = c.choose(&format!("what=picked{copies}"));
    assert!(page.contains("Hapus 2 file?") && page.contains("tree/a &lt;b&gt;.tmp"));
    assert_eq!(c.go(&approval(&page)).status, 303);
    assert!(c.settled().contains("Beres. 2 file dihapus"));
    assert_eq!(c.left(), ["a <b>.tmp", "one.tmp", "two.tmp"]);
}

#[test]
fn files_changed_after_the_confirmation_stay() {
    let c = Cleaning::new();
    let page = c.choose("what=all");
    fs::write(c.tree.join("one.tmp"), "edited since then").unwrap_or_else(|e| panic!("{e}"));
    // The kept copy changed too, so no other copy may go.
    fs::write(c.tree.join("a <b>.tmp"), "edited copy").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(c.go(&approval(&page)).status, 303);
    let page = c.settled();
    assert!(page.contains("Beres. 1 file dihapus"), "{page}");
    assert!(page.contains("Tidak disentuh (3)") && page.contains("sudah berubah"));
    assert_eq!(c.left(), ["a <b>.tmp", "b.tmp", "c.tmp", "one.tmp"]);
    assert_eq!(c.calls(), 1);
}

#[test]
fn nothing_follows_an_unclear_result() {
    for mode in ["error", "lost", "panic", "seal"] {
        let c = Cleaning::new();
        c.mode(mode);
        let page = c.choose("what=all");
        assert_eq!(c.go(&approval(&page)).status, 303, "{mode}");
        assert!(until(|| !c.show().contains("http-equiv")), "{mode}");
        let page = c.show();
        fs::set_permissions(&c.server.dir, fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(page.contains("perlu kamu cek"), "{mode}: {page}");
        assert!(page.contains("Tidak disentuh: 3 file"), "{mode}: {page}");
        assert!(
            !page.contains("Beres.") && !page.contains("<form"),
            "{mode}"
        );
        assert_eq!(c.calls(), 1, "{mode}");
    }
}

#[test]
fn stop_and_double_clicks_work_during_a_move() {
    let c = Cleaning::new();
    c.mode("hold");
    let approve = approval(&c.choose("what=all"));
    // The answer comes while the first file is still moving.
    assert_eq!(c.go(&approve).header("location"), Some("/clean"));
    assert!(until(|| c.calls() == 1));
    assert!(c.show().contains("Memindahkan ke Trash"));
    // A second click, another choice and the start page all lead to this move.
    assert_eq!(c.go(&approve).header("location"), Some("/clean"));
    let again = c.post(&format!("{}/clean", c.session), "what=all");
    assert_eq!(again.header("location"), Some("/clean"));
    let home = get(&c.server, "/", &[&c.cookie]);
    assert_eq!(home.header("location"), Some("/clean"));

    assert_eq!(c.post("/clean/stop", "").status, 303);
    assert!(c.show().contains("Menghentikan"));
    c.release();
    let page = c.settled();
    assert!(page.contains("Tidak disentuh: 3 file"), "{page}");
    assert_eq!(c.calls(), 1);
}

/// Names of files in the session folder that start with `prefix`.
fn saved(dir: &Path, prefix: &str) -> usize {
    let names = list(dir).into_iter().map(|(name, _)| name);
    names.filter(|name| name.starts_with(prefix)).count()
}

#[test]
fn ctrl_c_finishes_the_file_that_is_moving_and_releases_the_locks() {
    let c = Cleaning::new();
    c.mode("hold");
    assert_eq!(c.go(&approval(&c.choose("what=all"))).status, 303);
    assert!(until(|| c.calls() == 1));
    assert_eq!(saved(&c.server.dir, ".lock-"), 2);
    c.server.interrupt.flag().store(true, Ordering::SeqCst);
    // It waits for the file, and takes no new request meanwhile.
    std::thread::sleep(Duration::from_millis(500));
    assert!(!c.server.serving.is_finished());
    assert!(TcpStream::connect(c.server.addr).is_err());
    c.release();
    assert!(until(|| c.server.serving.is_finished()));
    assert_eq!((c.calls(), c.left().len()), (1, FILES.len() - 1));
    assert_eq!(saved(&c.server.dir, ".lock-"), 0);
    // The journal knows the result, so nothing is left to check by hand.
    let store = SessionStore::new(&c.server.dir);
    assert!(ad_actions::unsettled(&store).is_empty());
    assert_eq!(store.outcomes().map(|o| o.len()).unwrap_or_default(), 1);
}

#[test]
fn ctrl_c_ends_a_check_before_any_move() {
    let c = Cleaning::with(prepare_slowly, with_fake_trash, &[]);
    assert_eq!(c.refused("what=all"), "/clean");
    c.server.interrupt.flag().store(true, Ordering::SeqCst);
    assert!(until(|| c.server.serving.is_finished()));
    assert_eq!((c.calls(), saved(&c.server.dir, ".lock-")), (0, 0));
}

#[test]
fn an_unclear_file_does_not_block_the_others() {
    let c = Cleaning::new();
    c.mode("error");
    let first = approval(&c.choose("what=all"));
    assert_eq!(c.go(&first).status, 303);
    assert!(c.settled().contains("perlu kamu cek"));
    c.mode("");
    // The start page and the results ask to look at it; "delete all" goes past it.
    let home = get(&c.server, "/", &[&c.cookie]).body;
    let results = c.results();
    for page in [&home, &results] {
        assert!(page.contains("Belum pasti") && page.contains("tree/one.tmp"));
    }
    let page = c.choose("what=all");
    assert!(page.contains("Hapus 3 file?") && !page.contains("tree/one.tmp"));
    assert_eq!(c.go(&approval(&page)).status, 303);
    assert!(c.settled().contains("Beres. 3 file dihapus"));
    assert_eq!(c.left(), ["a <b>.tmp", "one.tmp"]);
}

#[test]
fn a_lock_stops_before_the_move_and_says_so() {
    let c = Cleaning::new();
    let page = c.choose("what=all");
    let lock = c.server.dir.join(".lock-action-execution");
    fs::write(&lock, "").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(c.go(&approval(&page)).status, 303);
    let page = c.settled();
    assert!(page.contains("Berhenti karena") && page.contains(".lock-action-execution"));
    assert!(page.contains("Tidak ada yang dihapus") && page.contains("Tidak disentuh: 4 file"));
    assert!(!page.contains("pasti") && c.calls() == 0, "{page}");
    // Nothing was tried, so everything is offered again.
    fs::remove_file(&lock).unwrap_or_else(|e| panic!("{e}"));
    assert!(c.results().contains("4 file bisa dihapus"));
}

fn many(prefix: &str, n: usize) -> Vec<(String, String)> {
    (0..n)
        .map(|i| {
            (
                format!("{prefix}-{i:03}.tmp"),
                format!("synthetic number {i:04} {prefix:>60}"),
            )
        })
        .collect()
}

#[test]
fn refused_files_do_not_hide_the_others() {
    // Larger than every other file, so they all come first.
    let c = Cleaning::with(prepare_anywhere, with_fake_trash, &many("big", 501));
    assert!(c.results().contains("505 file bisa dihapus"));
    let page = c.choose("what=all");
    assert!(page.contains("Hapus 4 file?"), "{page}");
    assert!(page.contains("Tidak disentuh (501)") && page.contains("synthetic refusal"));
}

/// Says that the move worked, without one.
fn pretend(
    _: &SessionStore,
    _: &Environment,
    plan: &str,
    _: &str,
    _: &Cancel,
) -> Result<Applied, Refusal> {
    finished(plan, "COMPLETED")
}

fn never_sent(
    _: &SessionStore,
    _: &Environment,
    plan: &str,
    _: &str,
    _: &Cancel,
) -> Result<Applied, Refusal> {
    finished(plan, "NOT_DISPATCHED")
}

fn finished(plan: &str, status: &str) -> Result<Applied, Refusal> {
    let outcome = ActionOutcome {
        plan_id: plan.into(),
        status: status.into(),
        message: "synthetic message".into(),
        ..ActionOutcome::default()
    };
    Ok(Applied {
        outcome,
        replayed: false,
    })
}

#[test]
fn more_files_than_one_part_holds_come_later() {
    let c = Cleaning::with(prepare_anywhere, pretend, &many("small", 499));
    let page = c.choose("what=all");
    assert!(page.contains("Hapus 500 file?") && page.contains("Masih ada 3 file lagi"));
    assert_eq!(c.go(&approval(&page)).status, 303);
    let page = c.settled();
    assert!(page.contains("Beres. 500 file dihapus") && page.contains("Masih ada 3 file lagi"));
    assert!(!page.contains("Berhenti") && !page.contains("Tidak disentuh"));
}

#[test]
fn a_move_that_never_started_is_not_a_deleted_file() {
    let c = Cleaning::with(prepare_anywhere, never_sent, &[]);
    assert_eq!(c.go(&approval(&c.choose("what=all"))).status, 303);
    let page = c.settled();
    assert!(page.contains("Tidak ada yang dihapus") && page.contains("Tidak disentuh (4)"));
    assert!(page.contains("synthetic message") && !page.contains("Beres."));
}

/// A plan whose 15 minutes are over.
fn prepare_expired(
    store: &SessionStore,
    env: &Environment,
    scan: &str,
    finding: &str,
    options: &Options,
    cancel: &Cancel,
) -> Result<Plan, Refusal> {
    let mut plan = prepare_anywhere(store, env, scan, finding, options, cancel)?;
    plan.expires = plan.created;
    Ok(plan)
}

#[test]
fn an_expired_confirmation_leads_back_to_the_results() {
    let c = Cleaning::with(prepare_expired, with_fake_trash, &[]);
    assert_eq!(c.refused("what=all"), "/clean");
    let expired = || {
        let reply = get(&c.server, "/clean", &[&c.cookie]);
        reply.header("location").map(str::to_owned)
    };
    assert!(until(
        || expired() == Some(format!("{}?note=expired", c.session))
    ));
    assert_eq!(c.calls(), 0);
}

/// Waits until Stop, at most 20 seconds, and then still has a plan.
fn prepare_slowly(
    store: &SessionStore,
    env: &Environment,
    scan: &str,
    finding: &str,
    options: &Options,
    cancel: &Cancel,
) -> Result<Plan, Refusal> {
    until(|| cancel.is_done());
    prepare_anywhere(store, env, scan, finding, options, &Cancel::new())
}

fn prepare_badly(
    _: &SessionStore,
    _: &Environment,
    _: &str,
    _: &str,
    _: &Options,
    _: &Cancel,
) -> Result<Plan, Refusal> {
    panic!("synthetic panic")
}

#[test]
fn stopped_and_failed_checks_never_ask_for_a_confirmation() {
    let c = Cleaning::with(prepare_slowly, with_fake_trash, &[]);
    assert_eq!(c.refused("what=all"), "/clean");
    assert!(c.show().contains("Memeriksa file"));
    assert_eq!(c.post("/clean/stop", "").status, 303);
    let location = || {
        let reply = get(&c.server, "/clean", &[&c.cookie]);
        reply.header("location").map(str::to_owned)
    };
    assert!(until(|| location().as_deref() == Some("/")));

    let c = Cleaning::with(prepare_badly, with_fake_trash, &[]);
    let page = c.choose("what=all");
    assert!(page.contains("tidak bisa dihapus dari sini") && !page.contains("<form"));
    assert!(page.contains("Tidak disentuh (4)") && page.contains("berhenti tiba-tiba"));
}

#[test]
fn refused_places_are_counted_or_explained() {
    let project = [(
        "src/old.tmp".to_owned(),
        "synthetic project file".to_owned(),
    )];
    let c = Cleaning::with(prepare_anywhere, with_fake_trash, &project);
    let page = c.results();
    assert!(page.contains("4 file bisa dihapus") && !page.contains("old.tmp"));
    assert!(
        page.contains("Dilindungi dan tidak disentuh: 1 file"),
        "{page}"
    );
    // A folder that others can change is refused by the plan, with its real reason.
    fs::set_permissions(&c.tree, fs::Permissions::from_mode(0o770))
        .unwrap_or_else(|e| panic!("{e}"));
    let page = c.choose("what=all");
    assert!(
        page.contains("Foldernya bisa diubah pengguna lain"),
        "{page}"
    );
    assert!(!page.contains("<form") && !page.contains("Bukan file milikmu"));
}

#[test]
fn closed_and_old_scans_offer_nothing_to_delete() {
    let nothing = |c: &Cleaning| {
        let page = c.results();
        assert!(page.contains("one.tmp") && page.contains("Pindai lagi"));
        assert!(!page.contains("checkbox") && !page.contains("/clean"));
        // Nor does a page that was open before.
        assert_eq!(c.refused("what=all"), "");
        assert_eq!(get(&c.server, "/clean", &[&c.cookie]).status, 303);
    };
    let c = Cleaning::new();
    let id = c.session.trim_start_matches("/s/");
    SessionStore::new(&c.server.dir)
        .cancel(id)
        .unwrap_or_else(|e| panic!("{e}"));
    nothing(&c);

    let c = Cleaning::new();
    let id = c.session.trim_start_matches("/s/");
    let mut report = SessionStore::new(&c.server.dir)
        .load(id)
        .unwrap_or_else(|e| panic!("{e}"));
    report.timestamp =
        Timestamp::from_system_time(SystemTime::now() - Duration::from_secs(25 * 3600));
    let text = serde_json::to_string(&report).unwrap_or_else(|e| panic!("{e}"));
    fs::write(c.server.dir.join(format!("{id}.json")), text).unwrap_or_else(|e| panic!("{e}"));
    nothing(&c);
}

#[test]
fn pages_are_english_until_the_reader_switches() {
    let server = start();
    let cookie = sign_in_only(&server);
    let english = get(&server, "/s/scan-a", &[&cookie]);
    assert!(english.body.contains(r#"<html lang="en">"#) && english.body.contains("Full report"));

    // The links of the header: remember the choice, then show the same page.
    let reply = get(&server, "/s/scan-a?lang=id", &[&cookie]);
    assert_eq!(reply.status, 303);
    assert_eq!(reply.header("location"), Some("/s/scan-a"));
    let set = reply.header("set-cookie").unwrap_or_default();
    assert!(
        set.starts_with("ad_lang=id; HttpOnly; SameSite=Strict; Path=/;"),
        "{set}"
    );
    let both = format!("{cookie}; ad_lang=id");
    let page = get(&server, "/s/scan-a", &[&both]).body;
    assert!(page.contains(r#"<html lang="id">"#) && page.contains("Laporan lengkap"));
    let back = get(&server, "/?lang=en", &[&both]);
    assert!(
        back.header("set-cookie")
            .unwrap_or_default()
            .starts_with("ad_lang=en;")
    );

    // A refused form is shown at its own address; the link leads to its page.
    let origin = format!("Origin: http://{}", server.addr);
    let signed = [cookie.as_str(), FORM, origin.as_str()];
    let body = scan_body(&form_token(&server, &cookie), "");
    let refused = post(&server, "/scan", &signed, &body);
    assert!(refused.status == 400 && refused.body.contains("Choose a folder first"));
    for (path, page) in [("/scan", "/scan"), ("/s/scan-a/clean", "/s/scan-a")] {
        let reply = get(&server, &format!("{path}?lang=id"), &[&cookie]);
        assert_eq!(reply.header("location"), Some(page));
    }

    // Anything else is no choice: unknown values, other cookies, other addresses.
    for path in ["/?lang=fr", "/?lang=", "/?lang=id%0d%0aX:y"] {
        let reply = get(&server, path, &[&cookie]);
        assert_eq!(reply.status, 200, "{path}");
        assert!(reply.header("set-cookie").is_none(), "{path}");
        assert!(reply.body.contains(r#"<html lang="en">"#), "{path}");
    }
    let odd = format!("{cookie}; ad_lang=<b>");
    assert!(
        get(&server, "/", &[&odd])
            .body
            .contains(r#"<html lang="en">"#)
    );
    for path in ["//evil.example/?lang=id", "/nothing?lang=id"] {
        let reply = get(&server, path, &[&cookie]);
        assert!(reply.header("location").is_none(), "{path}");
    }
    // It gives no access: the switch needs the sign-in too, and JSON never changes.
    let reply = get(&server, "/?lang=id", &["Cookie: ad_lang=id"]);
    assert!(reply.status == 401 && reply.header("set-cookie").is_none());
    assert_eq!(
        get(&server, "/api/sessions/scan-a", &[&cookie]).body,
        get(&server, "/api/sessions/scan-a", &[&both]).body
    );
}
