//! Security tests against a real server on a random loopback port, using raw
//! HTTP so every header is under the test's control. Sessions are synthetic.
#![cfg(unix)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime};

use ad_actions::{Applied, Backend, Options, Refusal};
use ad_model::{ActionOutcome, Environment, Fingerprint, Plan, Timestamp};
use ad_scan::Cancel;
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
        // Never `enable_actions`: that one uses the real Trash.
        ui = ui.enable_actions_with(with_fake_trash);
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
            "folder yang dilindungi atau seluruh volume ditolak",
        ),
        (
            scan_body(&token, "/nonexistent-agent-doctor-test"),
            "no such file",
        ),
        (scan_body(&token, "../x"), "path dengan .. ditolak"),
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
            "batas pindaian tidak valid: file 1..100000, kedalaman 0..64, byte 0..64GiB, waktu 0..10m",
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
        Some("/s/scan-a/d/J-000001?saved=1#decision")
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
            "keputusan harus keep, re",
        ),
        (
            path,
            format!("token={token}&decision=keep&note={}", "x".repeat(8193)),
            400,
            "catatan tinjauan lebih dari 8192 byte",
        ),
        (
            "/s/scan-a/d/J-999999/review",
            format!("token={token}&decision=keep"),
            404,
            "temuan tidak ada di pindaian ini",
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
    assert!(refused.body.contains("sesi sudah ditutup"));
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
    let body = format!("token={token}&approve_token=x&backup=yes&code=00000000");
    let reply = post(
        &server,
        &format!("{plan}/apply"),
        &[&cookie, FORM, &origin],
        &body,
    );
    assert_eq!(reply.status, 404);
    let page = get(&server, "/s/scan-a/d/J-000001", &[&cookie]);
    assert!(page.status == 200 && !page.body.contains("plan_token"));
}

/// Scans two identical files through the UI. Returns their folder and the
/// session's page.
fn scanned(server: &Running, cookie: &str, token: &str) -> (PathBuf, String) {
    let tree = server.dir.with_file_name("tree");
    private_dir(&tree);
    for name in ["a <b>.txt", "b.txt"] {
        fs::write(tree.join(name), "synthetic copy").unwrap_or_else(|e| panic!("{e}"));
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

#[test]
fn a_plan_names_one_exact_file_and_changes_nothing() {
    let server = start_with(true);
    let cookie = sign_in(&server);
    let token = form_token(&server, &cookie);
    let origin = format!("Origin: http://{}", server.addr);
    let signed = [cookie.as_str(), FORM, origin.as_str()];

    let (tree, session) = scanned(&server, &cookie, &token);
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
        assert!(!shown.body.contains("<script") && shown.body.contains("Pindahkan ke Trash"));
        let saved = plans();
        assert_eq!(saved.len(), 1, "{saved:?}");
        assert_eq!(mode(&server.dir.join(&saved[0])), 0o600);
        // The same form again is refused, and the plan page itself takes no POST.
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
    assert!(late.status == 422 && late.body.contains("sesi tinjauan yang sudah ditutup"));
    for bad in ["/plans/x", "/plans/..%2Fscan-a"] {
        assert_eq!(get(&server, bad, &[&cookie]).status, 404, "{bad}");
    }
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

/// Built and saved directly: the form refuses where there is no native Trash.
fn new_plan(server: &Running, session: &str, tree: &Path) -> Plan {
    let store = SessionStore::new(&server.dir);
    let scan = session.trim_start_matches("/s/");
    let report = store.load(scan).unwrap_or_else(|e| panic!("{e}"));
    let at = |name: &str| tree.join(name).to_string_lossy().into_owned();
    let options = Options {
        action: "trash".into(),
        target: at("a <b>.txt"),
        retain: at("b.txt"),
        backup_reviewed: true,
        bundle_only: false,
        max_read_bytes: 1 << 20,
    };
    let now = SystemTime::now();
    let plan = ad_actions::build(&Cancel::new(), &report, "D-000001", &options, now)
        .unwrap_or_else(|e| panic!("{e}"));
    store
        .save_plan(&plan.id, &plan)
        .unwrap_or_else(|e| panic!("{e}"));
    plan
}

/// A signed-in server with a scanned tree and one saved plan for `a <b>.txt`.
struct Approval {
    server: Running,
    cookie: String,
    origin: String,
    token: String,
    tree: PathBuf,
    session: String,
    plan: Plan,
}

impl Approval {
    fn new() -> Self {
        let server = start_with(true);
        let cookie = sign_in(&server);
        let token = form_token(&server, &cookie);
        let (tree, session) = scanned(&server, &cookie, &token);
        private_dir(&tree.with_file_name("trash"));
        let plan = new_plan(&server, &session, &tree);
        Self {
            origin: format!("Origin: http://{}", server.addr),
            server,
            cookie,
            token,
            tree,
            session,
            plan,
        }
    }

    fn store(&self) -> SessionStore {
        SessionStore::new(&self.server.dir)
    }

    fn save(&self, plan: &Plan) {
        self.store()
            .save_plan(&plan.id, plan)
            .unwrap_or_else(|e| panic!("{e}"));
    }

    /// A saved variant of the plan with a correct hash of its own.
    fn variant(&self, id: &str, change: impl Fn(&mut Plan)) -> Plan {
        let mut plan = self.plan.clone();
        plan.id = id.into();
        change(&mut plan);
        plan.approval_hash = ad_actions::approval_hash(&plan).unwrap_or_else(|e| panic!("{e}"));
        self.save(&plan);
        plan
    }

    fn file(&self, name: &str) -> PathBuf {
        self.tree.join(name)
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

    fn show(&self, plan: &Plan) -> Reply {
        get(
            &self.server,
            &format!("/plans/{}", plan.id),
            &[&self.cookie],
        )
    }

    /// The single-use token of the approval form, or nothing if there is no form.
    fn approve_token(&self, plan: &Plan) -> Option<String> {
        let page = self.show(plan).body;
        let rest = page.split(r#"name="approve_token" value=""#).nth(1)?;
        rest.split('"').next().map(str::to_owned)
    }

    fn fresh(&self) -> String {
        self.approve_token(&self.plan)
            .unwrap_or_else(|| panic!("no approval form"))
    }

    fn full(&self, approve: &str, plan: &Plan) -> String {
        let code = &plan.approval_hash[..8];
        format!(
            "token={}&approve_token={approve}&backup=yes&code={code}",
            self.token
        )
    }

    fn send(&self, plan: &Plan, body: &str) -> Reply {
        let signed = [self.cookie.as_str(), FORM, self.origin.as_str()];
        post(
            &self.server,
            &format!("/plans/{}/apply", plan.id),
            &signed,
            body,
        )
    }

    /// Nothing was dispatched, recorded or moved.
    fn assert_untouched(&self, why: &str) {
        assert_eq!(self.calls(), 0, "{why}");
        assert!(
            self.file("a <b>.txt").exists() && self.file("b.txt").exists(),
            "{why}"
        );
        let journal = ad_actions::journal(&self.store(), &self.plan);
        assert!(matches!(journal, Ok(None)), "{why}: {journal:?}");
    }

    fn outcome(&self) -> Option<ActionOutcome> {
        ad_actions::journal(&self.store(), &self.plan).unwrap_or_else(|e| panic!("{e}"))
    }
}

#[test]
fn only_a_complete_approval_moves_the_file_and_only_once() {
    let a = Approval::new();
    let path = format!("/plans/{}/apply", a.plan.id);
    let one = a.fresh();
    let full = a.full(&one, &a.plan);

    // The four checks of every POST; none of them uses up the approval token.
    let foreign = "Origin: http://evil.example";
    let cross = "Sec-Fetch-Site: cross-site";
    for (extra, status) in [
        (vec![a.cookie.as_str(), FORM], 403),
        (vec![a.cookie.as_str(), FORM, foreign], 403),
        (vec![a.cookie.as_str(), FORM, a.origin.as_str(), cross], 403),
        (vec![FORM, a.origin.as_str()], 401),
    ] {
        assert_eq!(post(&a.server, &path, &extra, &full).status, status);
    }
    assert_eq!(
        a.send(&a.plan, &full.replace(&a.token, &"0".repeat(64)))
            .status,
        403
    );
    // Reading, or a query string, never approves.
    let query = get(&a.server, &format!("{path}?{full}"), &[&a.cookie]);
    assert_eq!(query.status, 405);
    a.assert_untouched("POST checks");

    // The token is for this plan and this hash, and a plan form's token is not one.
    let other = new_plan(&a.server, &a.session, &a.tree);
    assert_eq!(a.send(&other, &a.full(&one, &other)).status, 403);
    let form = plan_token(&a.server, &a.cookie, &format!("{}/d/D-000001", a.session));
    assert_eq!(a.send(&a.plan, &a.full(&form, &a.plan)).status, 403);
    let refused = a.send(&a.plan, &a.full("", &a.plan));
    assert!(refused.status == 403 && !refused.body.contains("<form"));
    assert!(!refused.body.contains("ada file yang dipindahkan"));
    a.assert_untouched("foreign tokens");

    // Incomplete approvals are refused with a new form; each uses its token.
    let code = &a.plan.approval_hash[..8];
    for rest in [
        format!("code={code}"),
        format!("backup=no&code={code}"),
        "backup=yes".to_owned(),
        "backup=yes&code=".to_owned(),
        format!("backup=yes&code={}", &code[..7]),
        format!("backup=yes&code={}", &a.plan.approval_hash[..9]),
        format!("backup=yes&code={}", &a.plan.approval_hash[8..16]),
    ] {
        let fresh = a.fresh();
        let reply = a.send(
            &a.plan,
            &format!("token={}&approve_token={fresh}&{rest}", a.token),
        );
        assert_eq!(reply.status, 422, "{rest}: {}", reply.body);
        assert!(
            reply
                .body
                .contains("Permintaan ini tidak memindahkan file apa pun"),
            "{rest}"
        );
        assert_eq!(
            a.send(&a.plan, &a.full(&fresh, &a.plan)).status,
            403,
            "{rest}"
        );
    }
    a.assert_untouched("incomplete approvals");

    let typed = full.replace(code, &format!("+{}+", code.to_uppercase()));
    let done = a.send(&a.plan, &typed);
    assert_eq!(done.status, 303, "{}", done.body);
    assert_eq!(done.header("location"), path.strip_suffix("/apply"));
    assert!(!a.file("a <b>.txt").exists() && a.file("b.txt").exists());
    let moved = a.tree.with_file_name("trash").join("a <b>.txt");
    assert_eq!(
        fs::read_to_string(moved).unwrap_or_default(),
        "synthetic copy"
    );
    let shown = a.show(&a.plan);
    assert!(shown.body.contains("SELESAI") && shown.body.contains("trash/a &lt;b&gt;.txt"));
    assert!(!shown.body.contains("<form") && !shown.body.contains("<script"));
    let journal = a.server.dir.join(format!("{}.outcome.json", a.plan.id));
    assert_eq!(mode(&journal), 0o600);

    // The same form again, and a token issued before the first use, do nothing.
    let again = a.send(&a.plan, &full);
    assert!(
        again.status == 403 && again.body.contains("SELESAI"),
        "{}",
        again.body
    );
    assert_eq!(a.calls(), 1);
    assert!(a.outcome().is_some_and(|o| o.status == "COMPLETED"));
}

#[test]
fn stale_plans_cannot_be_approved() {
    let a = Approval::new();

    // A plan file that was replaced after the page was shown, even consistently.
    let shown = a.fresh();
    let file = a.server.dir.join(format!("{}.plan.json", a.plan.id));
    let original = fs::read(&file).unwrap_or_else(|e| panic!("{e}"));
    fs::remove_file(&file).unwrap_or_else(|e| panic!("{e}"));
    let swapped = a.variant(&a.plan.id, |p| p.recovery = "other".into());
    assert_eq!(a.send(&swapped, &a.full(&shown, &swapped)).status, 403);
    // One whose content no longer matches its hash.
    let text = String::from_utf8_lossy(&original).replace("b.txt", "c.txt");
    fs::write(&file, text).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(a.show(&a.plan).status, 422);
    assert_eq!(a.send(&a.plan, &a.full(&shown, &a.plan)).status, 422);
    fs::write(&file, &original).unwrap_or_else(|e| panic!("{e}"));
    a.assert_untouched("replaced plan");

    // Expired, and expiring between the page and the click.
    let ago = |secs| Timestamp::from_system_time(SystemTime::now() - Duration::from_secs(secs));
    // As long as any plan, so that only its age can refuse it.
    let end = SystemTime::now() + Duration::from_secs(3);
    let soon = Timestamp::from_system_time(end);
    let start = Timestamp::from_system_time(end - Duration::from_secs(15 * 60));
    let old = a.variant("plan-000000000000000000000001", |p| {
        (p.created, p.expires) = (ago(1000), ago(100));
    });
    let page = a.show(&old);
    assert!(page.body.contains("KEDALUWARSA") && !page.body.contains("<form"));
    let ending = a.variant("plan-000000000000000000000002", |p| {
        (p.created, p.expires) = (start, soon);
    });
    let token = a.approve_token(&ending).unwrap_or_default();
    while !ad_actions::expired(&ending, SystemTime::now()) {
        std::thread::sleep(Duration::from_millis(50));
    }
    let late = a.send(&ending, &a.full(&token, &ending));
    assert!(
        late.status == 422 && late.body.contains("KEDALUWARSA"),
        "{}",
        late.body
    );
    a.assert_untouched("expired plan");

    // An app bundle is for the CLI.
    let app = a.variant("plan-000000000000000000000003", |p| {
        p.action = "UNINSTALL_APP_BUNDLE".into();
    });
    let page = a.show(&app);
    assert!(page.body.contains("lewat CLI") && !page.body.contains("<form"));

    // A changed copy, a changed target and a closed review.
    let token = a.fresh();
    fs::write(a.file("b.txt"), "synthetic edit").unwrap_or_else(|e| panic!("{e}"));
    let reply = a.send(&a.plan, &a.full(&token, &a.plan));
    assert_eq!(reply.status, 422, "{}", reply.body);
    a.assert_untouched("changed copy");
    let a = Approval::new();
    let token = a.fresh();
    fs::write(a.file("a <b>.txt"), "synthetic edit").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(a.send(&a.plan, &a.full(&token, &a.plan)).status, 422);
    a.assert_untouched("changed target");
    let a = Approval::new();
    let token = a.fresh();
    let signed = [a.cookie.as_str(), FORM, a.origin.as_str()];
    let confirm = format!("token={}&confirm=yes", a.token);
    let closed = post(
        &a.server,
        &format!("{}/cancel", a.session),
        &signed,
        &confirm,
    );
    assert_eq!(closed.status, 303);
    let reply = a.send(&a.plan, &a.full(&token, &a.plan));
    assert!(reply.status == 422 && reply.body.contains("sesi tinjauan sudah ditutup"));
    a.assert_untouched("closed review");
}

#[test]
fn unclear_results_say_so_and_offer_no_retry() {
    let a = Approval::new();
    a.mode("error");
    assert_eq!(a.send(&a.plan, &a.full(&a.fresh(), &a.plan)).status, 303);
    let page = a.show(&a.plan).body;
    assert!(page.contains("HASIL TIDAK PASTI") && page.contains("synthetic failure"));
    assert!(!page.contains("<form") && !page.contains("Tidak ada file yang dipindahkan"));
    assert_eq!(a.calls(), 1);

    // The move worked, but the helper did not say so: no count is claimed.
    let a = Approval::new();
    a.mode("lost");
    assert_eq!(a.send(&a.plan, &a.full(&a.fresh(), &a.plan)).status, 303);
    assert!(!a.file("a <b>.txt").exists());
    let page = a.show(&a.plan).body;
    assert!(page.contains("HASIL TIDAK PASTI") && page.contains("helper timed out"));
    assert!(page.contains("<dt>File dipindahkan</dt><dd>tidak diketahui</dd>"));

    // The same when the action code itself stops.
    let a = Approval::new();
    a.mode("panic");
    let reply = a.send(&a.plan, &a.full(&a.fresh(), &a.plan));
    assert!(reply.status == 500 && reply.body.contains("hasilnya tidak pasti"));
    assert!(!reply.body.contains("<form") && !reply.body.contains("memindahkan file apa pun"));
    assert!(a.approve_token(&a.plan).is_none());
    assert_eq!(a.calls(), 1);

    // The move worked, but its result could not be recorded.
    let a = Approval::new();
    a.mode("seal");
    let reply = a.send(&a.plan, &a.full(&a.fresh(), &a.plan));
    fs::set_permissions(&a.server.dir, fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(reply.status, 500, "{}", reply.body);
    assert!(
        reply.body.contains("mungkin sudah terjadi") && reply.body.contains("trash/a &lt;b&gt;")
    );
    assert!(reply.body.contains("HASIL BELUM TERCATAT") && !reply.body.contains("<form"));
    assert!(!reply.body.contains("ada file yang dipindahkan"));
    assert!(a.approve_token(&a.plan).is_none());

    // A journal that was lost is not "never attempted" either.
    let a = Approval::new();
    assert_eq!(a.send(&a.plan, &a.full(&a.fresh(), &a.plan)).status, 303);
    let journal = a.server.dir.join(format!("{}.outcome.json", a.plan.id));
    fs::remove_file(&journal).unwrap_or_else(|e| panic!("{e}"));
    let page = a.show(&a.plan).body;
    assert!(page.contains("Belum ada hasil yang tercatat") && !page.contains("<form"));
    assert!(!page.contains("Belum ada file yang dipindahkan"));

    // A journal that cannot be read is not "never attempted".
    let a = Approval::new();
    let token = a.fresh();
    let journal = a.server.dir.join(format!("{}.outcome.json", a.plan.id));
    fs::write(&journal, "{").unwrap_or_else(|e| panic!("{e}"));
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|e| panic!("{e}"));
    let reply = a.send(&a.plan, &a.full(&token, &a.plan));
    assert!(reply.status == 500 && reply.body.contains("tidak bisa dibaca"));
    assert!(!reply.body.contains("<form") && a.approve_token(&a.plan).is_none());
    assert_eq!(a.calls(), 0);
}

/// Waits up to 20 seconds.
fn until(done: impl Fn() -> bool) -> bool {
    (0..2000).any(|_| {
        std::thread::sleep(Duration::from_millis(10));
        done()
    })
}

#[test]
fn a_late_wrong_approval_never_says_that_nothing_moved() {
    let a = Approval::new();
    a.mode("hold");
    let (during, after) = (a.fresh(), a.fresh());
    let wrong = |token: &str| {
        format!(
            "token={}&approve_token={token}&backup=yes&code=nope",
            a.token
        )
    };
    let body = a.full(&a.fresh(), &a.plan);
    std::thread::scope(|s| {
        let moving = s.spawn(|| a.send(&a.plan, &body));
        assert!(until(|| a.calls() == 1));
        let reply = a.send(&a.plan, &wrong(&during));
        assert_eq!(reply.status, 422);
        assert!(reply.body.contains("HASIL BELUM TERCATAT"));
        assert!(!reply.body.contains("ada file yang dipindahkan"));
        a.release();
        assert_eq!(moving.join().map(|r| r.status).unwrap_or_default(), 303);
    });
    let reply = a.send(&a.plan, &wrong(&after));
    assert!(reply.status == 422 && reply.body.contains("SELESAI"));
    assert!(
        reply
            .body
            .contains("Permintaan ini tidak memindahkan file apa pun")
    );
    assert!(!reply.body.contains("ada file yang dipindahkan") && !reply.body.contains("<form"));
    assert_eq!(a.calls(), 1);
}

#[test]
fn double_clicks_and_closed_browsers_still_move_once() {
    // Two open forms sent together: one native call, and no false claim.
    let a = Approval::new();
    a.mode("hold");
    let bodies = [a.full(&a.fresh(), &a.plan), a.full(&a.fresh(), &a.plan)];
    let replies: Vec<Reply> = std::thread::scope(|s| {
        let sent: Vec<_> = bodies
            .iter()
            .map(|b| s.spawn(|| a.send(&a.plan, b)))
            .collect();
        // The one that lost answers while the other still moves the file.
        let lost = until(|| a.calls() == 1 && sent.iter().any(|t| t.is_finished()));
        a.release();
        assert!(lost);
        sent.into_iter()
            .map(|t| t.join().unwrap_or_else(|_| panic!("request failed")))
            .collect()
    });
    let mut statuses: Vec<u16> = replies.iter().map(|r| r.status).collect();
    statuses.sort_unstable();
    assert_eq!(statuses, [303, 500]);
    for reply in replies.iter().filter(|r| r.status == 500) {
        assert!(
            !reply.body.contains("ada file yang dipindahkan"),
            "{}",
            reply.body
        );
        assert!(!reply.body.contains("<form"));
    }
    assert_eq!(a.calls(), 1);

    // The browser goes away during the move: it still ends in the journal, and the
    // server keeps answering meanwhile.
    let a = Approval::new();
    a.mode("hold");
    let body = a.full(&a.fresh(), &a.plan);
    let mut stream = TcpStream::connect(a.server.addr).unwrap_or_else(|e| panic!("{e}"));
    let request = format!(
        "POST /plans/{}/apply HTTP/1.1\r\nHost: {}\r\n{}\r\n{}\r\n{FORM}\r\nContent-Length: {}\r\n\r\n{body}",
        a.plan.id,
        a.server.addr,
        a.cookie,
        a.origin,
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(until(|| a.calls() == 1));
    drop(stream);
    assert!(a.show(&a.plan).body.contains("HASIL BELUM TERCATAT"));
    a.release();
    assert!(until(|| a
        .outcome()
        .is_some_and(|o| o.status == "COMPLETED")));
    assert!(a.show(&a.plan).body.contains("SELESAI"));
    assert_eq!(a.calls(), 1);
}

#[test]
fn pages_are_english_until_the_reader_switches() {
    let server = start();
    let cookie = sign_in_only(&server);
    let english = get(&server, "/s/scan-a", &[&cookie]);
    assert!(english.body.contains(r#"<html lang="en">"#) && english.body.contains("SUMMARY"));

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
    assert!(page.contains(r#"<html lang="id">"#) && page.contains("RINGKASAN"));
    let back = get(&server, "/?lang=en", &[&both]);
    assert!(
        back.header("set-cookie")
            .unwrap_or_default()
            .starts_with("ad_lang=en;")
    );

    // A refused form is shown at its own address; the link leads to its page.
    let origin = format!("Origin: http://{}", server.addr);
    let signed = [cookie.as_str(), FORM, origin.as_str()];
    let path = "/s/scan-a/cancel";
    let refused = post(
        &server,
        path,
        &signed,
        &format!("token={}", form_token(&server, &cookie)),
    );
    assert!(refused.status == 400 && refused.body.contains("Tick the confirmation first"));
    let reply = get(&server, &format!("{path}?lang=id"), &[&cookie]);
    assert_eq!(reply.header("location"), Some("/s/scan-a"));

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
