//! Security tests against a real server on a random loopback port, using raw
//! HTTP so every header is under the test's control. Sessions are synthetic.
#![cfg(unix)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use ad_server::{ServerError, bind, bind_or_any};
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
}

fn start() -> Running {
    start_with(false)
}

fn start_with(actions: bool) -> Running {
    let (temp, dir) = sessions();
    let mut ui = bind(
        "127.0.0.1:0".parse().unwrap_or_else(|e| panic!("{e}")),
        SessionStore::new(&dir),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    if actions {
        ui = ui.enable_actions();
    }
    let addr = ui.local_addr().unwrap_or_else(|e| panic!("{e}"));
    let token = ui
        .launch_url()
        .split("t=")
        .nth(1)
        .unwrap_or_default()
        .to_owned();
    assert_eq!(ui.launch_url(), format!("http://{addr}/auth?t={token}"));
    std::thread::spawn(move || ui.serve());
    Running {
        addr,
        token,
        _temp: temp,
        dir,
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

/// Uses the one-time link and returns the `Cookie:` header line it granted.
fn sign_in(server: &Running) -> String {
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
        ("/s/scan-a/f/junk", 200),
        ("/s/scan-a/f/junk?state=BLOCKED", 200),
        ("/s/scan-a/d/J-000001", 200),
        ("/s/scan-a/f/missing", 404),
        ("/s/scan-a/d/X-1", 404),
        ("/s/scan-missing", 404),
        ("/s/a.b", 400),
    ] {
        let reply = get(&server, path, &[&cookie]);
        assert_eq!(reply.status, status, "{path}");
        assert_eq!(
            reply.header("content-type"),
            Some("text/html; charset=utf-8"),
            "{path}"
        );
        assert!(reply.body.starts_with("<!DOCTYPE html>"), "{path}");
        assert!(
            !reply.body.to_ascii_lowercase().contains("<script"),
            "{path}"
        );
        let csp = reply.header("content-security-policy").unwrap_or_default();
        assert!(csp.contains("script-src 'none'"), "{path}");
    }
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
    assert!(
        page.body
            .contains(r#"<form class="panel form" method="post" action="/scan">"#)
    );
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
    format!(
        "token={token}&root={}&feature=junk&feature=duplicates&max_files=100&max_depth=4&max_mib=1&timeout_secs=20",
        percent(root)
    )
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
    assert!(wrong.body.contains("expired"));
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
    let tree = server
        .dir
        .parent()
        .map(|p| p.join("tree"))
        .unwrap_or_default();
    private_dir(&tree);
    let tree = tree.to_string_lossy().into_owned();
    let cases = [
        (
            scan_body(&token, "/"),
            "protected or whole-volume scope rejected",
        ),
        (
            scan_body(&token, "/nonexistent-agent-doctor-test"),
            "no such file",
        ),
        (scan_body(&token, "../x"), "parent traversal rejected"),
        (scan_body(&token, ""), "tulis path folder"),
        (
            format!(
                "token={token}&root={}&max_files=100&max_depth=4&max_mib=1&timeout_secs=20",
                percent(&tree)
            ),
            "pilih minimal satu pemeriksaan",
        ),
        (
            scan_body(&token, &tree).replace("max_files=100", "max_files=0"),
            "invalid resource limits",
        ),
        (
            scan_body(&token, &tree).replace("timeout_secs=20", "timeout_secs=abc"),
            "angka bulat",
        ),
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
    assert!(api.body.contains(r#""version":"0.3.0-rust""#));
    // The finished job is cleared: the form is available again.
    assert_eq!(get(&server, "/scan/status", &[&cookie]).status, 303);
    assert_eq!(get(&server, "/scan", &[&cookie]).status, 200);
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .permissions()
        .mode()
        & 0o777
}

#[test]
fn review_form_saves_go_review_state_and_nothing_else() {
    let server = start();
    let cookie = sign_in(&server);
    let token = form_token(&server, &cookie);
    let origin = format!("Origin: http://{}", server.addr);
    let report_before = fs::read(server.dir.join("scan-a.json")).unwrap_or_default();
    let path = "/s/scan-a/d/J-000001/review";

    let page = get(&server, "/s/scan-a/d/J-000001", &[&cookie]);
    assert!(
        page.body.contains(&format!(r#"action="{path}""#)),
        "{}",
        page.body
    );
    assert!(
        page.body
            .contains(&format!(r#"name="token" value="{token}""#))
    );

    let note = "<script>alert(1)</script>\r\nbaris 2";
    let body = format!("token={token}&decision=keep&note={}", percent(note));
    for (extra, status) in [
        (vec![cookie.as_str(), FORM], 403),
        (
            vec![cookie.as_str(), FORM, "Origin: http://evil.example"],
            403,
        ),
        (vec![FORM, origin.as_str()], 401),
    ] {
        assert_eq!(
            post(&server, path, &extra, &body).status,
            status,
            "{extra:?}"
        );
    }
    let stale = format!("token={}&decision=keep", "0".repeat(64));
    assert_eq!(
        post(&server, path, &[&cookie, FORM, &origin], &stale).status,
        403
    );
    assert!(!server.dir.join("scan-a.review.json").exists());

    let saved = post(&server, path, &[&cookie, FORM, &origin], &body);
    assert_eq!(saved.status, 303, "{}", saved.body);
    assert_eq!(
        saved.header("location"),
        Some("/s/scan-a/d/J-000001?saved=1#keputusan")
    );
    let file = server.dir.join("scan-a.review.json");
    assert_eq!(mode(&file), 0o600);
    assert_eq!(mode(&server.dir), 0o700);
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(&file).unwrap_or_default()).unwrap_or_default();
    assert_eq!(state["status"], "ACTIVE");
    assert_eq!(state["decisions"]["J-000001"]["decision"], "keep");
    assert_eq!(
        state["decisions"]["J-000001"]["note"],
        "<script>alert(1)</script>\nbaris 2"
    );
    assert_eq!(
        fs::read(server.dir.join("scan-a.json")).unwrap_or_default(),
        report_before
    );
    let shown = get(&server, "/s/scan-a/d/J-000001?saved=1", &[&cookie]);
    assert!(shown.body.contains("Keputusan tersimpan"));
    assert!(shown.body.contains("&lt;script&gt;") && !shown.body.contains("<script"));

    // Go's checks and messages; nothing is written on refusal.
    let before = fs::read(&file).unwrap_or_default();
    for (path, body, status, message) in [
        (
            path,
            format!("token={token}&decision=delete"),
            400,
            "decision must be keep",
        ),
        (
            path,
            format!("token={token}&decision=keep&note={}", "x".repeat(8193)),
            400,
            "review note exceeds 8192 bytes",
        ),
        (
            "/s/scan-a/d/J-999999/review",
            format!("token={token}&decision=keep"),
            404,
            "finding is not in this scan",
        ),
        (
            "/s/scan-none/d/J-000001/review",
            format!("token={token}&decision=keep"),
            404,
            "",
        ),
    ] {
        let reply = post(&server, path, &[&cookie, FORM, &origin], &body);
        assert_eq!(reply.status, status, "{path}: {}", reply.body);
        assert!(reply.body.contains(message), "{}", reply.body);
    }
    assert_eq!(fs::read(&file).unwrap_or_default(), before);
    // Only the exact review and cancel shapes accept POST.
    for path in [
        "/s/scan-a/d/J-000001",
        "/s/scan-a/d/..%2Fx/review",
        "/s/scan-a/d/J-000001/review/x",
        "/s/../cancel",
    ] {
        let reply = post(&server, path, &[&cookie, FORM, &origin], &body);
        assert_eq!(reply.status, 405, "{path}");
    }

    // Closing the review needs the confirmation, then refuses new decisions.
    let close = "/s/scan-a/cancel";
    let unconfirmed = post(
        &server,
        close,
        &[&cookie, FORM, &origin],
        &format!("token={token}"),
    );
    assert_eq!(unconfirmed.status, 400);
    assert_eq!(
        post(
            &server,
            close,
            &[&cookie, FORM],
            &format!("token={token}&confirm=yes")
        )
        .status,
        403
    );
    let closed = post(
        &server,
        close,
        &[&cookie, FORM, &origin],
        &format!("token={token}&confirm=yes"),
    );
    assert_eq!(closed.status, 303);
    assert_eq!(closed.header("location"), Some("/s/scan-a"));
    let refused = post(&server, path, &[&cookie, FORM, &origin], &body);
    assert_eq!(refused.status, 409);
    assert!(refused.body.contains("session is cancelled"));
    let summary = get(&server, "/s/scan-a", &[&cookie]);
    assert!(
        summary.body.contains("Ditutup.") && !summary.body.contains(r#"action="/s/scan-a/cancel""#)
    );
    assert_eq!(
        fs::read(server.dir.join("scan-a.json")).unwrap_or_default(),
        report_before
    );
    let mut names: Vec<_> = fs::read_dir(&server.dir)
        .unwrap_or_else(|e| panic!("{e}"))
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect();
    names.sort();
    assert_eq!(names, ["scan-a.json", "scan-a.review.json"]);
}

/// The single-use token of the plan form on a finding page.
fn plan_token(server: &Running, cookie: &str, page: &str) -> String {
    let body = get(server, page, &[cookie]).body;
    let token = body
        .split(r#"name="plan_token" value=""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_default();
    assert_eq!(token.len(), 64, "{body}");
    token.to_owned()
}

#[test]
fn plan_routes_do_not_exist_without_enable_actions() {
    let server = start();
    let cookie = sign_in(&server);
    let token = form_token(&server, &cookie);
    let origin = format!("Origin: http://{}", server.addr);
    let body = format!("token={token}&plan_token=x&backup=yes&target=0&keep=1");
    let path = "/s/scan-a/d/J-000001/plan";
    let reply = post(&server, path, &[&cookie, FORM, &origin], &body);
    assert_eq!(reply.status, 404);
    let plan = "/plans/plan-0123456789abcdef01234567";
    assert_eq!(get(&server, plan, &[&cookie]).status, 404);
    let page = get(&server, "/s/scan-a/d/J-000001", &[&cookie]);
    assert!(page.status == 200 && !page.body.contains("plan_token"));
}

#[test]
fn a_plan_names_one_exact_file_and_changes_nothing() {
    let server = start_with(true);
    let cookie = sign_in(&server);
    let token = form_token(&server, &cookie);
    let origin = format!("Origin: http://{}", server.addr);
    let signed = [cookie.as_str(), FORM, origin.as_str()];

    let tree = server.dir.with_file_name("tree");
    private_dir(&tree);
    for name in ["a <b>.txt", "b.txt"] {
        fs::write(tree.join(name), "synthetic copy").unwrap_or_else(|e| panic!("{e}"));
    }
    let root = tree.to_string_lossy().into_owned();
    let started = post(&server, "/scan", &signed, &scan_body(&token, &root));
    assert_eq!(started.status, 303, "{}", started.body);
    let session = (0..500)
        .find_map(|_| {
            let reply = get(&server, "/scan/status", &[&cookie]);
            if reply.status == 303 {
                return reply.header("location").map(str::to_owned);
            }
            std::thread::sleep(Duration::from_millis(20));
            None
        })
        .unwrap_or_default();
    let page = format!("{session}/d/D-000001");
    let path = format!("{page}/plan");
    let body = |plan: &str, rest: &str| format!("token={token}&plan_token={plan}&{rest}");
    let full = "backup=yes&target=0&keep=1";

    // The four checks of every POST, and none of them uses up the plan token.
    let one = plan_token(&server, &cookie, &page);
    for (extra, status) in [
        (vec![cookie.as_str(), FORM], 403),
        (
            vec![cookie.as_str(), FORM, "Origin: http://evil.example"],
            403,
        ),
        (vec![FORM, origin.as_str()], 401),
    ] {
        assert_eq!(
            post(&server, &path, &extra, &body(&one, full)).status,
            status
        );
    }
    let stale = body(&one, full).replace(&token, &"0".repeat(64));
    assert_eq!(post(&server, &path, &signed, &stale).status, 403);
    // A plan token is for its own finding, and must be present.
    let other = path.replace("D-000001", "D-000002");
    assert_eq!(
        post(&server, &other, &signed, &body(&one, full)).status,
        403
    );
    assert_eq!(post(&server, &path, &signed, &body("", full)).status, 403);

    // Incomplete or impossible choices are refused; each uses its token.
    for rest in [
        "target=0&keep=1",
        "backup=yes&target=0&keep=0",
        "backup=yes&target=0&keep=9",
        "backup=yes&target=0",
        "backup=yes&target=/etc/hosts&keep=1",
    ] {
        let fresh = plan_token(&server, &cookie, &page);
        let reply = post(&server, &path, &signed, &body(&fresh, rest));
        assert_eq!(reply.status, 422, "{rest}: {}", reply.body);
        assert_eq!(
            post(&server, &path, &signed, &body(&fresh, full)).status,
            403
        );
    }
    let plans = || {
        fs::read_dir(&server.dir)
            .unwrap_or_else(|e| panic!("{e}"))
            .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
            .filter(|n| n.starts_with("plan-") || n.starts_with('.'))
            .collect::<Vec<_>>()
    };
    assert_eq!(plans(), Vec::<String>::new());

    let made = post(&server, &path, &signed, &body(&one, full));
    if cfg!(target_os = "macos") {
        assert_eq!(made.status, 303, "{}", made.body);
        let at = made.header("location").unwrap_or_default().to_owned();
        let shown = get(&server, &at, &[&cookie]);
        assert_eq!(shown.status, 200, "{}", shown.body);
        assert!(shown.body.contains("a &lt;b&gt;.txt") && shown.body.contains("BERLAKU"));
        assert!(shown.body.contains("Belum ada file yang dipindahkan"));
        assert!(!shown.body.contains("<script") && !shown.body.contains("<form"));
        let saved = plans();
        assert_eq!(saved.len(), 1, "{saved:?}");
        assert_eq!(mode(&server.dir.join(&saved[0])), 0o600);
        // The same form again is refused, and nothing can apply the plan.
        assert_eq!(post(&server, &path, &signed, &body(&one, full)).status, 403);
        assert_eq!(post(&server, &at, &signed, &body(&one, full)).status, 405);
        assert_eq!(plans().len(), 1);
    } else {
        assert_eq!(made.status, 501, "{}", made.body);
        assert_eq!(plans(), Vec::<String>::new());
    }
    for name in ["a <b>.txt", "b.txt"] {
        let text = fs::read_to_string(tree.join(name)).unwrap_or_default();
        assert_eq!(text, "synthetic copy");
    }

    // A changed file and a closed review both stop a new plan.
    fs::write(tree.join("b.txt"), "synthetic edit").unwrap_or_else(|e| panic!("{e}"));
    let fresh = plan_token(&server, &cookie, &page);
    let changed = post(&server, &path, &signed, &body(&fresh, full));
    assert_eq!(changed.status, 422, "{}", changed.body);
    let fresh = plan_token(&server, &cookie, &page);
    let confirm = format!("token={token}&confirm=yes");
    let closed = post(&server, &format!("{session}/cancel"), &signed, &confirm);
    assert_eq!(closed.status, 303);
    let late = post(&server, &path, &signed, &body(&fresh, full));
    assert!(late.status == 422 && late.body.contains("cancelled review session"));
    for bad in ["/plans/x", "/plans/..%2Fscan-a"] {
        assert_eq!(get(&server, bad, &[&cookie]).status, 404, "{bad}");
    }
}
