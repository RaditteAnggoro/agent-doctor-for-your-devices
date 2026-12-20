//! Server-rendered retro phosphor UI: HTML built in Rust, no JavaScript.
//!
//! Pure functions from model values to HTML strings; no I/O. `ad-server` calls
//! them and serves `static/app.css`. Report values are untrusted and always pass
//! through [`html::esc`]. Pages show evidence, unknowns and recorded review
//! choices. The only controls (ADR 0005) start or cancel a read-only scan (stage
//! U1), record a review decision or close a session's review (stage U2), or, only
//! with `--enable-actions`, save a plan for one exact file (stage U3) and approve
//! it (stage U4): plain `POST` forms carrying the server's form token.
//! Every page function takes the display language first: English or Indonesian.
//! Both languages sit side by side in this file; sentences stored in a report or
//! plan are translated by `ad_lang` and the saved text never changes.
//! Display settings (CRT effect, light theme) are CSS-only checkboxes; motion
//! effects stop under `prefers-reduced-motion`.

mod html;

use std::fmt::{self, Write};

use ad_lang::Lang;
use ad_model::{
    ActionOutcome, Decision, FeatureResult, File, Finding, Fingerprint, Plan, Report, ReviewState,
};
use html::{bytes, code, esc, known, say, url_part};

/// One saved session in the list. Unreadable sessions carry `error`.
#[derive(Debug, Clone, Default)]
pub struct SessionRow {
    pub id: String,
    pub timestamp: Option<String>,
    pub features: Vec<String>,
    pub findings: Option<usize>,
    pub status: Option<String>,
    pub error: Option<String>,
}

/// Features with their English and Indonesian label.
const FEATURES: [(&str, &str, &str); 4] = [
    ("junk", "Junk", "Sampah"),
    ("duplicates", "Duplicates", "Duplikat"),
    ("applications", "Applications", "Aplikasi"),
    ("performance", "Performance", "Performa"),
];

fn feature_label(lang: Lang, feature: &str) -> String {
    FEATURES
        .iter()
        .find(|(key, ..)| *key == feature)
        .map_or_else(
            || esc(feature),
            |(_, en, id)| lang.pick(*en, *id).to_owned(),
        )
}

fn state_label(lang: Lang, state: &str) -> String {
    match state {
        "NEEDS_REVIEW" => lang.pick("NEEDS REVIEW", "PERLU DITINJAU").into(),
        other => code(lang, other),
    }
}

/// The title of a finding. An application's title is its name, so it is never
/// looked up as a sentence.
fn title(lang: Lang, f: &Finding) -> String {
    if f.application.is_some() {
        esc(&f.title)
    } else {
        say(lang, &f.title)
    }
}

fn state_class(state: &str) -> &'static str {
    match state {
        "BLOCKED" => "st-blocked",
        "OBSERVE" => "st-observe",
        "NEEDS_REVIEW" => "st-review",
        _ => "st-other",
    }
}

/// Go's review decisions.
const CHOICES: [&str; 4] = ["keep", "review-later", "skip", "mark-reviewed"];

/// The label of a review decision and its short meaning.
fn choice(lang: Lang, decision: &str) -> Option<(&'static str, &'static str)> {
    let (en, id) = match decision {
        "keep" => (
            ("keep", "leave this file, nothing to do"),
            ("simpan", "biarkan file ini, tidak perlu ditindak"),
        ),
        "review-later" => (
            ("review later", "not sure yet, check again later"),
            ("tinjau nanti", "belum yakin, cek lagi nanti"),
        ),
        "skip" => (
            ("skip", "ignore this finding"),
            ("lewati", "abaikan temuan ini"),
        ),
        "mark-reviewed" => (
            ("reviewed", "checked, done"),
            ("sudah ditinjau", "sudah kucek, selesai"),
        ),
        _ => return None,
    };
    Some(lang.pick(en, id))
}

fn review_label(lang: Lang, decision: &str) -> String {
    choice(lang, decision).map_or_else(|| esc(decision), |(label, _)| label.to_owned())
}

/// Filters of a feature page, from its query string.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Filter<'a> {
    /// Decision-preparation state: `NEEDS_REVIEW`, `BLOCKED` or `OBSERVE`.
    pub state: Option<&'a str>,
    /// Recorded review choice: a Go decision, or `none` for not decided yet.
    pub choice: Option<&'a str>,
}

impl<'a> Filter<'a> {
    /// Reads `state=` and `choice=` from a raw query, ignoring unknown values.
    pub fn from_query(query: &'a str) -> Self {
        let mut filter = Self::default();
        for pair in query.split('&') {
            if let Some(v) = pair.strip_prefix("state=")
                && matches!(v, "NEEDS_REVIEW" | "BLOCKED" | "OBSERVE")
            {
                filter.state = Some(v);
            }
            if let Some(v) = pair.strip_prefix("choice=")
                && (v == "none" || CHOICES.contains(&v))
            {
                filter.choice = Some(v);
            }
        }
        filter
    }

    fn href(self, base: &str) -> String {
        let parts: Vec<String> = [("state", self.state), ("choice", self.choice)]
            .into_iter()
            .filter_map(|(k, v)| Some(format!("{k}={}", v?)))
            .collect();
        if parts.is_empty() {
            base.to_owned()
        } else {
            format!("{base}?{}", parts.join("&amp;"))
        }
    }
}

/// The review form of a finding page; without it the page is read-only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReviewForm<'a> {
    /// The server's form token.
    pub token: &'a str,
    /// The decision was just saved: show a confirmation.
    pub saved: bool,
    /// Single-use token for the plan form; `None` without `--enable-actions`.
    pub plan_token: Option<&'a str>,
}

impl fmt::Debug for ReviewForm<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print the tokens.
        f.debug_struct("ReviewForm")
            .field("saved", &self.saved)
            .finish_non_exhaustive()
    }
}

struct Nav<'a> {
    report: Option<&'a Report>,
    active: &'a str,
    /// Seconds after which the page reloads itself (scan progress), no script.
    refresh: Option<u32>,
}

fn page(lang: Lang, title: &str, crumbs: &str, nav: &Nav<'_>, body: &str) -> String {
    let mut tabs = String::new();
    let mut fkeys = format!(
        r#"<a href="/"><b>F1</b>{sessions}</a><a href="/scan"><b>F9</b>{scan}</a>"#,
        sessions = lang.pick("Sessions", "Sesi"),
        scan = lang.pick("Scan", "Pindai")
    );
    if let Some(report) = nav.report {
        let id = url_part(&report.scan_id);
        let mut entries = vec![(
            format!("/s/{id}"),
            "summary".to_owned(),
            lang.pick("Summary", "Ringkasan").to_owned(),
        )];
        for result in &report.results {
            entries.push((
                format!("/s/{id}/f/{}", url_part(&result.feature)),
                result.feature.clone(),
                feature_label(lang, &result.feature),
            ));
        }
        for (i, (href, key, label)) in entries.iter().enumerate() {
            let current = if *key == nav.active {
                r#" aria-current="page""#
            } else {
                ""
            };
            let _ = write!(tabs, r#"<a href="{href}"{current}>{label}</a>"#);
            let _ = write!(fkeys, r#"<a href="{href}"><b>F{}</b>{label}</a>"#, i + 2);
        }
    }
    let nav_html = if tabs.is_empty() {
        String::new()
    } else {
        format!(
            r#"<nav class="tabs" aria-label="{label}">{tabs}</nav>"#,
            label = lang.pick("Session sections", "Bagian sesi")
        )
    };
    let refresh = nav
        .refresh
        .map(|secs| format!(r#"<meta http-equiv="refresh" content="{secs}">"#))
        .unwrap_or_default();
    let mut languages = String::new();
    for (to, name) in [(Lang::En, "English"), (Lang::Id, "Bahasa Indonesia")] {
        let current = if to == lang {
            r#" aria-current="true""#
        } else {
            ""
        };
        let to = to.code();
        let _ = write!(
            languages,
            r#"<a href="?lang={to}" lang="{to}" hreflang="{to}" title="{name}"{current}>{}</a>"#,
            to.to_uppercase()
        );
    }
    format!(
        r##"<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="utf-8">{refresh}
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>{title} · Agent Doctor</title>
<link rel="stylesheet" href="/assets/app.css">
</head>
<body>
<a class="skip" href="#main">{skip}</a>
<input type="checkbox" id="fx" class="toggle" checked aria-label="{crt}">
<input type="checkbox" id="light" class="toggle" aria-label="{theme}">
<div class="screen">
<header class="bar">
<a class="brand" href="/">AGENT&nbsp;DOCTOR</a>
<span class="badge">{badge}</span>
<span class="crumbs">{crumbs}</span>
<span class="switches"><label for="fx">CRT</label><label for="light">{light}</label></span>
<nav class="switches langs" aria-label="{language}">{languages}</nav>
</header>
{nav_html}
<main id="main">
{body}
</main>
<footer class="fkeys" aria-label="{shortcuts}">{fkeys}</footer>
</div>
</body>
</html>
"##,
        lang = lang.code(),
        skip = lang.pick("Skip to content", "Langsung ke isi"),
        crt = lang.pick("CRT effect", "Efek CRT"),
        theme = lang.pick("Light theme", "Tema terang"),
        badge = lang.pick("SCANS ONLY READ", "PINDAIAN HANYA BACA"),
        light = lang.pick("LIGHT", "TERANG"),
        language = lang.pick("Language", "Bahasa"),
        shortcuts = lang.pick("Shortcuts", "Pintasan")
    )
}

/// `/`: every saved session.
pub fn sessions_page(lang: Lang, rows: &[SessionRow]) -> String {
    let mut body = format!(
        r#"<h1><span class="prompt">&gt;</span> {heading}</h1><p><a class="btn" href="/scan">{scan}</a></p>"#,
        heading = lang.pick("SAVED SESSIONS", "SESI TERSIMPAN"),
        scan = lang.pick("Scan a new folder", "Pindai folder baru")
    );
    if rows.is_empty() {
        body.push_str(&format!(
            r#"<section class="panel empty"><p>{none}</p>
<p><a class="btn" href="/scan">{scan}</a></p>
<p class="dim">{or} <code>agent-doctor scan … --store</code>{then}</p></section>"#,
            none = lang.pick("No saved sessions yet.", "Belum ada sesi tersimpan."),
            scan = lang.pick("Scan a folder", "Pindai folder"),
            or = lang.pick("Or from a terminal:", "Atau dari terminal:"),
            then = lang.pick(", then reload this page.", ", lalu muat ulang halaman ini.")
        ));
    } else {
        body.push_str(
            &format!(r#"<div class="table-wrap"><table><caption>{caption}</caption>
<thead><tr><th scope="col">{id}</th><th scope="col">{time}</th><th scope="col">{features}</th><th scope="col" class="num">{findings}</th><th scope="col">Status</th></tr></thead><tbody>"#, caption = lang.pick("Scans saved on this device", "Pindaian yang disimpan di perangkat ini"), id = lang.pick("Scan ID", "ID pindaian"), time = lang.pick("Time (UTC)", "Waktu (UTC)"), features = lang.pick("Features", "Fitur"), findings = lang.pick("Findings", "Temuan")),
        );
        for row in rows {
            let link = format!(r#"<a href="/s/{}">{}</a>"#, url_part(&row.id), esc(&row.id));
            if let Some(error) = &row.error {
                let _ = write!(
                    body,
                    r#"<tr><th scope="row">{}</th><td colspan="4" class="warn">{unreadable} {}</td></tr>"#,
                    esc(&row.id),
                    say(lang, error),
                    unreadable = lang.pick("Cannot be read:", "Tidak dapat dibaca:")
                );
                continue;
            }
            let features: Vec<String> = row
                .features
                .iter()
                .map(|f| feature_label(lang, f))
                .collect();
            let _ = write!(
                body,
                r#"<tr><th scope="row">{link}</th><td>{}</td><td>{}</td><td class="num">{}</td><td>{}</td></tr>"#,
                row.timestamp.as_deref().map_or_else(|| "—".into(), esc),
                features.join(", "),
                known(lang, row.findings),
                row.status
                    .as_deref()
                    .map_or_else(|| "—".into(), |s| code(lang, s)),
            );
        }
        body.push_str("</tbody></table></div>");
    }
    body.push_str(&notice(lang));
    page(
        lang,
        lang.pick("Sessions", "Sesi"),
        lang.pick("SESSIONS", "SESI"),
        &Nav {
            report: None,
            active: "",
            refresh: None,
        },
        &body,
    )
}

/// Shown on every page except the plan page, so it must hold with actions enabled.
fn notice(lang: Lang) -> String {
    format!(r#"<p class="notice">{text}</p>"#, text = lang.pick("Scans only read. Nothing on this page deletes, moves, stops or changes a file, app or process.", "Pindaian hanya membaca. Dari halaman ini tidak ada file, aplikasi, atau proses yang dihapus, dipindahkan, dihentikan, atau diubah."))
}

fn decisions(report: &Report) -> impl Iterator<Item = &Decision> {
    report
        .results
        .iter()
        .flat_map(|r| r.findings.iter())
        .filter_map(|f| f.decision.as_ref())
}

/// `/s/{id}`: summary, coverage and storage map of one session. With a form
/// token, an active session offers to close its review (Go `session cancel`).
pub fn summary_page(
    lang: Lang,
    report: &Report,
    review: &ReviewState,
    token: Option<&str>,
) -> String {
    let total: usize = report.results.iter().map(|r| r.findings.len()).sum();
    let count = |state: &str| decisions(report).filter(|d| d.state == state).count();
    let decided = review.decisions.len().min(total);
    let mut body = format!(
        r#"<h1><span class="prompt">&gt;</span> {heading} <span class="id">{}</span></h1>
<p class="meta">{} · {} {} · {}</p>
<section class="tiles" aria-label="{figures}">
<div class="tile"><span class="k">{findings}</span><span class="v">{total}</span></div>
<div class="tile st-review"><span class="k">{needs}</span><span class="v">{}</span></div>
<div class="tile st-blocked"><span class="k">{blocked}</span><span class="v">{}</span></div>
<div class="tile st-observe"><span class="k">{observe}</span><span class="v">{}</span></div>
<div class="tile"><span class="k">{done}</span><span class="v">{decided}/{total}</span></div>
</section>"#,
        esc(&report.scan_id),
        esc(&report.timestamp.to_rfc3339_utc()),
        esc(&report.product),
        esc(&report.version),
        esc(&report.method),
        count("NEEDS_REVIEW"),
        count("BLOCKED"),
        count("OBSERVE"),
        heading = lang.pick("SUMMARY", "RINGKASAN"),
        figures = lang.pick("Key figures", "Angka utama"),
        findings = lang.pick("FINDINGS", "TEMUAN"),
        needs = lang.pick("NEEDS REVIEW", "PERLU DITINJAU"),
        blocked = lang.pick("BLOCKED", "DIBLOKIR"),
        observe = lang.pick("OBSERVE", "AMATI"),
        done = lang.pick("DECIDED", "SUDAH DIPUTUSKAN")
    );
    body.push_str(&storage_map(lang, report));
    body.push_str(
        &format!(r#"<section class="panel"><h2>{heading}</h2><div class="table-wrap"><table>
<thead><tr><th scope="col">{feature}</th><th scope="col">{support}</th><th scope="col">{coverage}</th><th scope="col" class="num">{visited}</th><th scope="col" class="num">{inaccessible}</th><th scope="col" class="num">{skipped}</th><th scope="col" class="num">{findings}</th><th scope="col" class="num">{warnings}</th></tr></thead><tbody>"#, heading = lang.pick("Coverage by feature", "Cakupan per fitur"), feature = lang.pick("Feature", "Fitur"), support = lang.pick("Support", "Dukungan"), coverage = lang.pick("Coverage", "Cakupan"), visited = lang.pick("Visited", "Dikunjungi"), inaccessible = lang.pick("Inaccessible", "Tak terjangkau"), skipped = lang.pick("Skipped", "Dilewati"), findings = lang.pick("Findings", "Temuan"), warnings = lang.pick("Warnings", "Peringatan")),
    );
    for r in &report.results {
        let _ = write!(
            body,
            r#"<tr><th scope="row"><a href="/s/{}/f/{}">{}</a></th><td>{}</td><td>{}</td><td class="num">{}</td><td class="num">{}</td><td class="num">{}</td><td class="num">{}</td><td class="num">{}</td></tr>"#,
            url_part(&report.scan_id),
            url_part(&r.feature),
            feature_label(lang, &r.feature),
            code(lang, &r.support),
            code(lang, &r.coverage.status),
            r.coverage.visited,
            r.coverage.inaccessible,
            r.coverage.skipped,
            r.findings.len(),
            r.warnings.len() + r.errors.len(),
        );
    }
    body.push_str("</tbody></table></div></section>");

    let env = &report.environment;
    let scope = &report.scope;
    let _ = write!(
        body,
        r#"<section class="panel cols"><div><h2>{environment}</h2><dl>
<dt>{system}</dt><dd>{} {} ({})</dd><dt>{arch}</dt><dd>{}</dd><dt>{kind}</dt><dd>{}</dd><dt>{permissions}</dt><dd>{}</dd></dl></div>
<div><h2>{scope}</h2><dl><dt>{roots}</dt><dd>{}</dd><dt>{exclusions}</dt><dd>{}</dd>
<dt>{limits}</dt><dd>{} {files} · {depth} {} · {}</dd><dt>{duration}</dt><dd>{:.2} {seconds}</dd></dl></div></section>"#,
        esc(&env.os),
        esc(&env.os_version),
        esc(&env.host_os),
        esc(&env.architecture),
        esc(&env.kind),
        say(lang, &report.permissions),
        list_inline(&scope.roots),
        list_inline(&scope.exclusions),
        scope.max_files,
        scope.max_depth,
        if scope.max_bytes > 0 {
            bytes(scope.max_bytes)
        } else {
            lang.pick("no byte limit", "tanpa batas byte").into()
        },
        report.elapsed_seconds,
        environment = lang.pick("Environment", "Lingkungan"),
        system = lang.pick("System", "Sistem"),
        arch = lang.pick("Architecture", "Arsitektur"),
        kind = lang.pick("Type", "Jenis"),
        permissions = lang.pick("Permissions", "Izin"),
        scope = lang.pick("Scan scope", "Cakupan pindaian"),
        roots = lang.pick("Folders", "Folder"),
        exclusions = lang.pick("Exclusions", "Pengecualian"),
        limits = lang.pick("Limits", "Batas"),
        files = lang.pick("files", "file"),
        depth = lang.pick("depth", "kedalaman"),
        duration = lang.pick("Duration", "Durasi"),
        seconds = lang.pick("seconds", "detik")
    );
    if !report.accuracy_notes.is_empty() {
        body.push_str(&format!(
            r#"<section class="panel"><h2>{heading}</h2>"#,
            heading = lang.pick("Accuracy notes", "Catatan akurasi")
        ));
        body.push_str(&bullets(lang, &report.accuracy_notes));
        body.push_str("</section>");
    }
    body.push_str(&review_session(lang, report, review, token));
    body.push_str(&notice(lang));
    page(
        lang,
        &format!(
            "{heading} {}",
            esc(&report.scan_id),
            heading = lang.pick("Summary", "Ringkasan")
        ),
        &format!(
            "{session} ▸ {}",
            esc(&report.scan_id),
            session = lang.pick("SESSION", "SESI")
        ),
        &Nav {
            report: Some(report),
            active: "summary",
            refresh: None,
        },
        &body,
    )
}

fn list_inline(items: &[String]) -> String {
    if items.is_empty() {
        "—".into()
    } else {
        items
            .iter()
            .map(|s| format!("<code>{}</code>", esc(s)))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Sentences written by this tool.
fn bullets(lang: Lang, items: &[String]) -> String {
    let mut out = String::from("<ul>");
    for item in items {
        let _ = write!(out, "<li>{}</li>", say(lang, item));
    }
    out.push_str("</ul>");
    out
}

/// Horizontal bar of potential logical bytes per feature, as SVG.
fn storage_map(lang: Lang, report: &Report) -> String {
    let mut parts: Vec<(String, i64)> = report
        .results
        .iter()
        .map(|r| {
            let sum = r
                .findings
                .iter()
                .filter_map(|f| f.decision.as_ref()?.potential_logical_bytes)
                .filter(|n| *n > 0)
                .fold(0i64, i64::saturating_add);
            (r.feature.clone(), sum)
        })
        .filter(|(_, sum)| *sum > 0)
        .collect();
    parts.sort_by_key(|part| std::cmp::Reverse(part.1));
    let total = parts
        .iter()
        .map(|(_, n)| *n)
        .fold(0i64, i64::saturating_add);
    let mut out = format!(
        r#"<section class="panel"><h2>{heading}</h2>"#,
        heading = lang.pick("Storage map", "Peta penyimpanan")
    );
    if total == 0 {
        out.push_str(&format!(
            "<p>{none}</p></section>",
            none = lang.pick(
                "No measured logical size to review.",
                "Tidak ada ukuran logis yang terukur untuk ditinjau."
            )
        ));
        return out;
    }
    let _ = write!(
        out,
        r#"<p class="big">{} <span class="dim">{label}</span></p>
<svg class="map" viewBox="0 0 1000 40" preserveAspectRatio="none" role="img" aria-labelledby="map-desc">
<desc id="map-desc">{desc}</desc>"#,
        bytes(total),
        label = lang.pick("logical size to review", "ukuran logis untuk ditinjau"),
        desc = lang.pick(
            "Logical size by feature",
            "Pembagian ukuran logis per fitur"
        )
    );
    let mut x = 0.0f64;
    let mut legend = String::from(r#"<ul class="legend">"#);
    for (i, (feature, n)) in parts.iter().enumerate() {
        #[allow(clippy::cast_precision_loss)]
        let width = (*n as f64 / total as f64) * 1000.0;
        let _ = write!(
            out,
            r#"<rect class="seg s{}" x="{x:.1}" y="0" width="{:.1}" height="40"><title>{}: {}</title></rect>"#,
            i % 4,
            width.max(2.0),
            feature_label(lang, feature),
            bytes(*n)
        );
        let _ = write!(
            legend,
            r#"<li><span class="sw s{}"></span>{} <b>{}</b></li>"#,
            i % 4,
            feature_label(lang, feature),
            bytes(*n)
        );
        x += width;
    }
    legend.push_str("</ul>");
    out.push_str("</svg>");
    out.push_str(&legend);
    out.push_str(
        &format!(r#"<p class="dim">{note}</p></section>"#, note = lang.pick("Logical size is a starting point for review, not a promise of space you get back: hardlinks, clones, snapshots and cloud sync can change the number.", "Ukuran logis adalah titik awal peninjauan, bukan jaminan ruang yang kembali: hardlink, klon, snapshot, dan sinkronisasi cloud bisa membuat angkanya berbeda.")),
    );
    out
}

/// The summary's review-session panel: closed, or a form to close it.
fn review_session(
    lang: Lang,
    report: &Report,
    review: &ReviewState,
    token: Option<&str>,
) -> String {
    if review.status == "CANCELLED" {
        return format!(r#"<section class="panel"><h2>{heading}</h2><p><b>{closed}</b> {text}</p></section>"#, heading = lang.pick("Review session", "Sesi tinjauan"), closed = lang.pick("Closed.", "Ditutup."), text = lang.pick("The report and decisions can still be read and exported, but decisions can no longer change.", "Laporan dan keputusan tetap bisa dibaca dan diekspor, tapi keputusan tidak bisa diubah lagi."));
    }
    let Some(token) = token else {
        return String::new();
    };
    format!(
        r#"<details class="panel"><summary>{close}</summary>
<form class="form" method="post" action="/s/{}/cancel">
<input type="hidden" name="token" value="{}">
<p>{meaning} <code>agent-doctor session cancel</code>. {kept}</p>
<label class="check"><input type="checkbox" name="confirm" value="yes" required><span>{confirm}</span></label>
<p><button class="btn ghost" type="submit">{close}</button></p>
</form></details>"#,
        url_part(&report.scan_id),
        esc(token),
        close = lang.pick("Close the review session", "Tutup sesi tinjauan"),
        meaning = lang.pick(
            "After closing, decisions can no longer be added or changed, as with",
            "Menutup sesi berarti keputusan tidak bisa diubah atau ditambah lagi, sama seperti"
        ),
        kept = lang.pick(
            "The report stays saved and no file changes.",
            "Laporan tetap tersimpan dan tidak ada file yang berubah."
        ),
        confirm = lang.pick(
            "I understand that this session cannot be reopened.",
            "Aku paham sesi ini tidak bisa dibuka lagi."
        )
    )
}

/// `/s/{id}/f/{feature}`: findings of one feature, optionally filtered by
/// decision state and by recorded review choice.
pub fn feature_page(
    lang: Lang,
    report: &Report,
    review: &ReviewState,
    feature: &str,
    filter: Filter<'_>,
) -> Option<String> {
    let result = report.results.iter().find(|r| r.feature == feature)?;
    let id = url_part(&report.scan_id);
    let base = format!("/s/{id}/f/{}", url_part(feature));
    let mut body = format!(
        r#"<h1><span class="prompt">&gt;</span> {heading} · {}</h1>
<p class="meta">{} · {coverage} {} · {}</p>"#,
        feature_label(lang, feature),
        code(lang, &result.support),
        code(lang, &result.coverage.status),
        say(lang, &result.collection_method),
        heading = lang.pick("FINDINGS", "TEMUAN"),
        coverage = lang.pick("coverage", "cakupan")
    );
    let choice_of = |f: &Finding| {
        review
            .decisions
            .get(&f.id)
            .map_or("none", |d| d.decision.as_str())
    };
    let state_ok = |f: &Finding, s: Option<&str>| s.is_none_or(|s| decision_state(f) == s);
    let choice_ok = |f: &Finding, c: Option<&str>| c.is_none_or(|c| choice_of(f) == c);
    let current = |on: bool| if on { r#" aria-current="true""# } else { "" };
    body.push_str(&format!(
        r#"<nav class="chips" aria-label="{label}">"#,
        label = lang.pick("Filter by state", "Saring menurut keadaan")
    ));
    for (value, label) in [
        (None, lang.pick("ALL", "SEMUA").to_owned()),
        (Some("NEEDS_REVIEW"), state_label(lang, "NEEDS_REVIEW")),
        (Some("BLOCKED"), state_label(lang, "BLOCKED")),
        (Some("OBSERVE"), state_label(lang, "OBSERVE")),
    ] {
        let n = result
            .findings
            .iter()
            .filter(|f| state_ok(f, value) && choice_ok(f, filter.choice))
            .count();
        let href = Filter {
            state: value,
            ..filter
        }
        .href(&base);
        let on = current(value == filter.state);
        let _ = write!(body, r#"<a href="{href}"{on}>{label} <b>{n}</b></a>"#);
    }
    body.push_str(&format!(
        r#"</nav><nav class="chips" aria-label="{label}">"#,
        label = lang.pick("Filter by your decision", "Saring menurut keputusanmu")
    ));
    let choices = [
        (
            None,
            lang.pick("ALL DECISIONS", "SEMUA KEPUTUSAN").to_owned(),
        ),
        (Some("none"), lang.pick("UNDECIDED", "BELUM").to_owned()),
    ]
    .into_iter()
    .chain(
        CHOICES
            .iter()
            .map(|key| (Some(*key), review_label(lang, key).to_uppercase())),
    );
    for (value, label) in choices {
        let n = result
            .findings
            .iter()
            .filter(|f| state_ok(f, filter.state) && choice_ok(f, value))
            .count();
        let href = Filter {
            choice: value,
            ..filter
        }
        .href(&base);
        let on = current(value == filter.choice);
        let _ = write!(body, r#"<a href="{href}"{on}>{label} <b>{n}</b></a>"#);
    }
    body.push_str("</nav>");
    let shown: Vec<&Finding> = result
        .findings
        .iter()
        .filter(|f| state_ok(f, filter.state) && choice_ok(f, filter.choice))
        .collect();
    if shown.is_empty() {
        body.push_str(&format!(
            r#"<section class="panel empty"><p>{none}</p></section>"#,
            none = lang.pick(
                "No findings for this choice.",
                "Tidak ada temuan untuk pilihan ini."
            )
        ));
    } else {
        let perf = feature == "performance";
        let _ = write!(
            body,
            r#"<div class="table-wrap"><table><thead><tr><th scope="col">ID</th><th scope="col">{title}</th><th scope="col">{state}</th><th scope="col">{risk}</th><th scope="col" class="num">{}</th><th scope="col">{review}</th></tr></thead><tbody>"#,
            if perf {
                lang.pick("Resources", "Sumber daya")
            } else {
                lang.pick("Logical size", "Ukuran logis")
            },
            title = lang.pick("Title", "Judul"),
            state = lang.pick("State", "Keadaan"),
            risk = lang.pick("Risk", "Risiko"),
            review = lang.pick("Review", "Tinjauan")
        );
        for f in shown {
            let decision = review.decisions.get(&f.id).map_or_else(
                || {
                    format!(
                        r#"<span class="dim">{none}</span>"#,
                        none = lang.pick("none", "belum")
                    )
                },
                |d| review_label(lang, &d.decision),
            );
            let state = decision_state(f);
            let measure = if perf {
                performance_cell(lang, f)
            } else {
                f.decision
                    .as_ref()
                    .and_then(|d| d.potential_logical_bytes)
                    .map_or_else(|| unknown(lang), bytes)
            };
            let _ = write!(
                body,
                r#"<tr><th scope="row"><a href="/s/{id}/d/{}">{}</a></th><td>{}</td><td><span class="pill {}">{}</span></td><td>{}</td><td class="num">{measure}</td><td>{decision}</td></tr>"#,
                url_part(&f.id),
                esc(&f.id),
                title(lang, f),
                state_class(state),
                state_label(lang, state),
                code(lang, &f.risk),
            );
        }
        body.push_str("</tbody></table></div>");
    }
    body.push_str(&result_messages(lang, result));
    body.push_str(&notice(lang));
    Some(page(
        lang,
        &format!(
            "{findings} {}",
            feature_label(lang, feature),
            findings = lang.pick("Findings", "Temuan")
        ),
        &format!(
            "{session} ▸ {} ▸ {}",
            esc(&report.scan_id),
            feature_label(lang, feature),
            session = lang.pick("SESSION", "SESI")
        ),
        &Nav {
            report: Some(report),
            active: feature,
            refresh: None,
        },
        &body,
    ))
}

fn decision_state(f: &Finding) -> &str {
    f.decision.as_ref().map_or("", |d| d.state.as_str())
}

fn unknown(lang: Lang) -> String {
    lang.pick("unknown", "tidak diketahui").to_owned()
}

fn performance_cell(lang: Lang, f: &Finding) -> String {
    let Some(p) = &f.performance else {
        return "—".into();
    };
    let mut parts = Vec::new();
    if let Some(cpu) = p.cpu_percent {
        parts.push(format!("CPU {cpu:.1}% {}", meter(cpu / 100.0)));
    }
    if let Some(rss) = p.rss_bytes {
        parts.push(format!("RSS {}", bytes(rss)));
    }
    if let (Some(total), Some(available)) = (p.memory_total_bytes, p.memory_available_bytes)
        && total > 0
    {
        #[allow(clippy::cast_precision_loss)]
        let used = 1.0 - available as f64 / total as f64;
        parts.push(format!(
            "{used} {:.0}% {}",
            used * 100.0,
            meter(used),
            used = lang.pick("RAM used", "RAM terpakai")
        ));
    }
    if parts.is_empty() {
        unknown(lang)
    } else {
        parts.join("<br>")
    }
}

/// A small inline bar for a fraction 0–1.
fn meter(fraction: f64) -> String {
    let f = if fraction.is_finite() {
        fraction.clamp(0.0, 1.0)
    } else {
        0.0
    };
    format!(
        r#"<svg class="meter" viewBox="0 0 100 8" aria-hidden="true"><rect class="track" width="100" height="8"/><rect class="fill" width="{:.1}" height="8"/></svg>"#,
        f * 100.0
    )
}

fn result_messages(lang: Lang, result: &FeatureResult) -> String {
    let mut out = String::new();
    for (title, items) in [
        (lang.pick("Errors", "Galat"), &result.errors),
        (lang.pick("Warnings", "Peringatan"), &result.warnings),
        (
            lang.pick("Observations", "Pengamatan"),
            &result.observations,
        ),
    ] {
        if !items.is_empty() {
            let _ = write!(
                out,
                r#"<section class="panel"><h2>{title}</h2>{}</section>"#,
                bullets(lang, items)
            );
        }
    }
    out
}

/// `/s/{id}/d/{finding}`: one finding with its evidence and decision panel.
/// With a [`ReviewForm`], an active session offers Go's four review decisions.
pub fn finding_page(
    lang: Lang,
    report: &Report,
    review: &ReviewState,
    finding_id: &str,
    form: Option<ReviewForm<'_>>,
) -> Option<String> {
    let f = report.finding(finding_id)?;
    let mut body = format!(
        r#"<h1><span class="prompt">&gt;</span> {} <span class="id">{}</span></h1>
<p class="meta">{} · {risk} {} · {confidence} {} · {advice} {}</p>
<div class="cols">
<section class="panel"><h2>{evidence}</h2><dl><dt>{why}</dt><dd>{}</dd></dl>{}"#,
        title(lang, f),
        esc(&f.id),
        feature_label(lang, &f.feature),
        code(lang, &f.risk),
        code(lang, &f.confidence),
        code(lang, &f.recommendation),
        say(lang, &f.why_flagged),
        bullets(lang, &f.evidence),
        risk = lang.pick("risk", "risiko"),
        confidence = lang.pick("confidence", "keyakinan"),
        advice = lang.pick("recommendation", "rekomendasi"),
        evidence = lang.pick("Evidence", "Bukti"),
        why = lang.pick("Why it is listed", "Alasan ditandai")
    );
    if !f.paths.is_empty() {
        body.push_str(&format!(
            "<h3>{paths}</h3><ul class=\"paths\">",
            paths = lang.pick("Paths", "Lokasi")
        ));
        for p in &f.paths {
            let _ = write!(body, "<li><code>{}</code></li>", esc(p));
        }
        body.push_str("</ul>");
    }
    body.push_str(&details(lang, f));
    let _ = write!(
        body,
        r#"<h3>{limits}</h3>{}<dl><dt>{consequences}</dt><dd>{}</dd><dt>{manual}</dt><dd>{}</dd></dl></section>"#,
        bullets(lang, &f.limitations),
        say(lang, &f.possible_consequences),
        say(lang, &f.manual_inspection),
        limits = lang.pick("Limitations", "Batasan"),
        consequences = lang.pick("Possible consequences", "Kemungkinan akibat"),
        manual = lang.pick("Manual inspection", "Pemeriksaan manual")
    );

    body.push_str(&format!(
        r#"<section class="panel decision"><h2>{heading}</h2>"#,
        heading = lang.pick("Decision preparation", "Persiapan keputusan")
    ));
    match &f.decision {
        Some(d) => {
            let _ = write!(
                body,
                r#"<p><span class="pill {}">{}</span> {suggested} <b>{}</b> · {kind} {}</p>"#,
                state_class(&d.state),
                state_label(lang, &d.state),
                code(lang, &d.suggested_choice),
                code(lang, &d.action_type),
                suggested = lang.pick("suggestion:", "saran:"),
                kind = lang.pick("type:", "jenis:")
            );
            for (title, items) in [
                (lang.pick("Reasons", "Alasan"), &d.reasons),
                (
                    lang.pick("Missing evidence", "Bukti yang belum ada"),
                    &d.missing_evidence,
                ),
                (
                    lang.pick("Before any action", "Penghalang tindakan"),
                    &d.action_blockers,
                ),
                (
                    lang.pick("Questions for you", "Pertanyaan untukmu"),
                    &d.questions,
                ),
                (lang.pick("Next steps", "Langkah berikutnya"), &d.next_steps),
            ] {
                if !items.is_empty() {
                    let _ = write!(body, "<h3>{title}</h3>{}", bullets(lang, items));
                }
            }
        }
        None => body.push_str(&format!(
            "<p>{none}</p>",
            none = lang.pick(
                "This report has no decision preparation.",
                "Tidak ada persiapan keputusan di laporan ini."
            )
        )),
    }
    let recorded = review.decisions.get(&f.id);
    body.push_str(&format!(
        r#"<h3 id="decision">{heading}</h3>"#,
        heading = lang.pick("Recorded decision", "Pilihan tercatat")
    ));
    if form.is_some_and(|form| form.saved) {
        body.push_str(&format!(
            r#"<p class="ok" role="status">{saved}</p>"#,
            saved = lang.pick(
                "Decision saved. No file was changed.",
                "Keputusan tersimpan. Tidak ada file yang diubah."
            )
        ));
    }
    match recorded {
        Some(d) => {
            let _ = write!(
                body,
                r#"<p><b>{}</b> · {}</p>{}"#,
                review_label(lang, &d.decision),
                esc(&d.updated_at.to_rfc3339_utc()),
                if d.note.is_empty() {
                    String::new()
                } else {
                    format!("<blockquote>{}</blockquote>", esc(&d.note))
                },
            );
        }
        None => body.push_str(&format!(
            r#"<p class="dim">{none}</p>"#,
            none = lang.pick("None yet.", "Belum ada.")
        )),
    }
    match form {
        _ if review.status == "CANCELLED" => body.push_str(&format!(
            r#"<p class="dim">{closed}</p>"#,
            closed = lang.pick(
                "This review session is closed; decisions can no longer change.",
                "Sesi tinjauan ini sudah ditutup; keputusan tidak bisa diubah lagi."
            )
        )),
        Some(form) => body.push_str(&review_form(lang, report, f, recorded, form.token)),
        None => body.push_str(&format!(
            r#"<p class="dim">{record} <code>agent-doctor review</code>.</p>"#,
            record = lang.pick("Record it with", "Catat dengan")
        )),
    }
    body.push_str(
        &format!(r#"<p class="notice">{notice}</p></section></div>"#, notice = lang.pick("This suggestion is not an approval. A decision here is only recorded in the session; no file is deleted or moved. A later action needs a plan with an exact target and your own confirmation.", "Saran ini bukan persetujuan. Keputusan di sini hanya dicatat di sesi; tidak ada file yang dihapus atau dipindahkan. Tindakan nanti butuh rencana dengan target pasti dan konfirmasimu sendiri.")),
    );
    if let Some(form) = form
        && let Some(plan_token) = form.plan_token
        && review.status != "CANCELLED"
    {
        body.push_str(&plan_form(lang, report, f, form.token, plan_token));
    }
    Some(page(
        lang,
        &format!("{} {}", esc(&f.id), title(lang, f)),
        &format!(
            "{session} ▸ {} ▸ {}",
            esc(&report.scan_id),
            esc(&f.id),
            session = lang.pick("SESSION", "SESI")
        ),
        &Nav {
            report: Some(report),
            active: &f.feature,
            refresh: None,
        },
        &body,
    ))
}

fn review_form(
    lang: Lang,
    report: &Report,
    f: &Finding,
    recorded: Option<&ad_model::ReviewDecision>,
    token: &str,
) -> String {
    let mut radios = String::new();
    for key in CHOICES {
        let (label, meaning) = choice(lang, key).unwrap_or_default();
        let checked = if recorded.is_some_and(|d| d.decision == key) {
            " checked"
        } else {
            ""
        };
        let _ = write!(
            radios,
            r#"<label class="check"><input type="radio" name="decision" value="{key}" required{checked}><span>{} <span class="dim">({meaning})</span></span></label>"#,
            capitalize(label),
        );
    }
    format!(
        r#"<form class="form" method="post" action="/s/{}/d/{}/review">
<input type="hidden" name="token" value="{}">
<fieldset><legend>{}</legend>
{radios}
</fieldset>
<label for="note">{note} <span class="dim">{optional}</span></label>
<textarea id="note" name="note" rows="3" maxlength="8192" spellcheck="false">{}</textarea>
<p><button class="btn" type="submit">{save}</button></p>
</form>"#,
        url_part(&report.scan_id),
        url_part(&f.id),
        esc(token),
        if recorded.is_some() {
            lang.pick("Change your decision", "Ubah keputusanmu")
        } else {
            lang.pick("Your decision", "Keputusanmu")
        },
        esc(recorded.map_or("", |d| d.note.as_str())),
        note = lang.pick("Note", "Catatan"),
        optional = lang.pick(
            "(optional, at most 8192 bytes)",
            "(opsional, maks. 8192 byte)"
        ),
        save = lang.pick("Save decision", "Simpan keputusan")
    )
}

/// Choices for a plan. Files are sent as positions in the saved finding, so the
/// form cannot name any other path, and none is chosen in advance.
fn plan_form(lang: Lang, report: &Report, f: &Finding, token: &str, plan_token: &str) -> String {
    let head = format!(
        r#"<section class="panel" id="plan"><h2>{heading}</h2>"#,
        heading = lang.pick("Plan a move to the Trash", "Rencana pindah ke Trash")
    );
    if f.application.is_some() {
        return format!(
            r#"{head}<p class="dim">{text}</p></section>"#,
            text = lang.pick(
                "This page has no plans for applications yet.",
                "Rencana untuk aplikasi belum ada di tampilan ini."
            )
        );
    }
    if f.decision.as_ref().is_some_and(|d| d.state == "BLOCKED") {
        return format!(
            r#"{head}<p class="dim">{text}</p></section>"#, text = lang.pick("This finding is blocked, so it cannot have a plan. See Before any action above.", "Temuan ini diblokir, jadi tidak bisa dibuatkan rencana. Lihat bagian Penghalang tindakan di atas."));
    }
    let mut choices = String::new();
    if let Some(d) = &f.duplicate {
        for (name, legend) in [
            ("target", lang.pick("Copy to move", "Salinan yang dipindah")),
            (
                "keep",
                lang.pick("Copy to keep", "Salinan yang tetap disimpan"),
            ),
        ] {
            let _ = write!(choices, "<fieldset><legend>{legend}</legend>");
            for (i, member) in d.members.iter().enumerate() {
                let hint = if name == "keep" && member.path == d.suggested_retain {
                    format!(
                        r#" <span class="dim">{hint}</span>"#,
                        hint = lang.pick("(suggested to keep)", "(usulan dipertahankan)")
                    )
                } else {
                    String::new()
                };
                let _ = write!(
                    choices,
                    r#"<label class="check"><input type="radio" name="{name}" value="{i}" required><span><code>{}</code>{hint}</span></label>"#,
                    esc(&member.path),
                );
            }
            choices.push_str("</fieldset>");
        }
    } else if let Some(j) = &f.junk {
        let _ = write!(
            choices,
            "<p>File: <code>{}</code> ({})</p>",
            esc(&j.file.path),
            bytes(j.file.size)
        );
    } else {
        return String::new();
    }
    format!(
        r#"{head}
<form class="form" method="post" action="/s/{}/d/{}/plan">
<input type="hidden" name="token" value="{}">
<input type="hidden" name="plan_token" value="{}">
{choices}
<label class="check"><input type="checkbox" name="backup" value="yes" required><span>{backup}</span></label>
<p><button class="btn" type="submit">{create}</button></p>
</form>
<p class="notice">{notice}</p></section>"#,
        url_part(&report.scan_id),
        url_part(&f.id),
        esc(token),
        esc(plan_token), backup = lang.pick("I checked my backups and this file does not need to be kept.", "Aku sudah cek cadangannya dan file ini memang tidak perlu disimpan."), create = lang.pick("Create plan", "Buat rencana"), notice = lang.pick("Creating a plan only reads this file and saves a private record. No file moves before you approve the plan on the next page.", "Membuat rencana hanya membaca file ini dan menyimpan catatan pribadi. Tidak ada file yang dipindahkan sebelum kamu menyetujui rencananya di halaman berikutnya."))
}

fn fingerprint_rows(lang: Lang, title: &str, f: &Fingerprint) -> String {
    format!(
        r#"<h3>{title}</h3><dl><dt>{path}</dt><dd><code>{}</code></dd><dt>{size}</dt><dd>{} ({} {unit})</dd><dt>{modified}</dt><dd>{}</dd><dt>{identity}</dt><dd><code>{}</code></dd><dt>{digest}</dt><dd><code class="digest">{}</code></dd></dl>"#,
        esc(&f.path),
        bytes(f.logical_bytes),
        f.logical_bytes,
        esc(&f.modified.to_rfc3339_utc()),
        esc(&f.identity),
        esc(&f.sha256),
        path = lang.pick("Exact path", "Lokasi persis"),
        size = lang.pick("Logical size", "Ukuran logis"),
        unit = lang.pick("bytes", "byte"),
        modified = lang.pick("Modified", "Diubah"),
        identity = lang.pick("Identity", "Identitas"),
        digest = lang.pick("Content SHA-256", "SHA-256 isi")
    )
}

/// What can be said about a saved plan, and whether it can be approved here.
pub enum PlanState<'a> {
    /// Never attempted and still valid: show the approval form.
    Ready {
        /// The server's form token.
        token: &'a str,
        /// Single-use token bound to this plan and its hash.
        approve_token: &'a str,
    },
    Expired,
    /// An app bundle: the UI has no form for it.
    CliOnly,
    /// No journal entry, but an attempt may be under way or may have failed to
    /// record itself.
    Unsettled,
    Attempted(&'a ActionOutcome),
    /// The journal entry exists but cannot be used, with the reason.
    Unreadable(&'a str),
}

impl fmt::Debug for PlanState<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print the tokens.
        f.write_str(match self {
            Self::Ready { .. } => "Ready",
            Self::Expired => "Expired",
            Self::CliOnly => "CliOnly",
            Self::Unsettled => "Unsettled",
            Self::Attempted(_) => "Attempted",
            Self::Unreadable(_) => "Unreadable",
        })
    }
}

/// What the user types to approve a plan: the start of its hash.
pub fn approval_code(plan: &Plan) -> &str {
    plan.approval_hash.get(..8).unwrap_or_default()
}

fn approval_form(lang: Lang, plan: &Plan, token: &str, approve_token: &str) -> String {
    format!(
        r#"<section class="panel" id="approve"><h2>{heading}</h2>
<form class="form" method="post" action="/plans/{}/apply">
<input type="hidden" name="token" value="{}">
<input type="hidden" name="approve_token" value="{}">
<p>{target} <code>{}</code></p>
<label class="check"><input type="checkbox" name="backup" value="yes" required><span>{backup}</span></label>
<label for="code">{type_code} <code>{}</code></label>
<input type="text" id="code" name="code" required maxlength="16" autocomplete="off" autocapitalize="none" spellcheck="false">
<p><button class="btn" type="submit">{go}</button></p>
</form>
<p class="notice">{notice}</p></section>"#,
        url_part(&plan.id),
        esc(token),
        esc(approve_token),
        esc(&plan.target.path),
        esc(approval_code(plan)), heading = lang.pick("Approve this plan", "Setujui rencana ini"), target = lang.pick("File to move:", "File yang dipindah:"), backup = lang.pick("I read this plan and checked my backups.", "Aku sudah baca rencana ini dan sudah cek cadangannya."), type_code = lang.pick("Type the first 8 characters of the plan hash:", "Ketik 8 karakter pertama hash rencana:"), go = lang.pick("Move to Trash", "Pindahkan ke Trash"), notice = lang.pick("The file is checked once more before it moves. A plan runs only once, and nothing is deleted permanently.", "Filenya diperiksa sekali lagi sebelum dipindah. Satu rencana hanya bisa dijalankan sekali, dan tidak ada yang dihapus permanen."))
}

/// The advice for every unclear result.
fn inspect(lang: Lang) -> &'static str {
    lang.pick("Check the original location and the Trash first. Do not try again before you know where the file is.", "Periksa lokasi asal dan Trash dulu. Jangan diulang sebelum jelas filenya ada di mana.")
}

/// The journal entry in plain words, then as recorded.
fn outcome_panel(lang: Lang, o: &ActionOutcome) -> String {
    let inspect = inspect(lang);
    let (class, label, meaning) = match o.status.as_str() {
        "COMPLETED" => (
            "st-review",
            lang.pick("DONE", "SELESAI"),
            lang.pick("Moved to the Trash. To restore it, move it from the Trash back to its original location. Do not empty the Trash before you are sure.", "Sudah dipindahkan ke Trash. Untuk memulihkan, pindahkan lagi dari Trash ke lokasi asal. Jangan kosongkan Trash sebelum kamu yakin.").to_owned(),
        ),
        "NOT_DISPATCHED" => (
            "st-blocked",
            lang.pick("NOT RUN", "TIDAK DIJALANKAN"),
            lang.pick("No file was moved. Create a new plan if you still need it.", "Tidak ada file yang dipindahkan. Buat rencana baru kalau masih perlu.").to_owned(),
        ),
        "STARTED" => (
            "st-observe",
            lang.pick("RESULT NOT RECORDED YET", "HASIL BELUM TERCATAT"),
            format!("{text} {inspect}", text = lang.pick("The move started, but its result is not recorded yet. If it has only just started, reload this page. If it stays like this:", "Pemindahan sudah dimulai, tapi hasilnya belum tercatat. Kalau baru saja dimulai, muat ulang halaman ini. Kalau tetap begini:")),
        ),
        _ => (
            "st-observe",
            lang.pick("RESULT UNCERTAIN", "HASIL TIDAK PASTI"),
            format!("{text} {inspect}", text = lang.pick("The move was tried, but its result could not be confirmed.", "Pemindahan sudah dicoba, tapi hasilnya tidak bisa dipastikan.")),
        ),
    };
    let finished = if o.status == "STARTED" {
        lang.pick("not recorded yet", "belum tercatat").to_owned()
    } else {
        esc(&o.finished.to_rfc3339_utc())
    };
    // The recorded counts start at zero, which says nothing about an unclear result.
    let settled = matches!(o.status.as_str(), "COMPLETED" | "NOT_DISPATCHED");
    let moved = |count: i64| known(lang, settled.then_some(count));
    let location = if o.trash_location.is_empty() {
        lang.pick("not recorded", "tidak tercatat").to_owned()
    } else {
        format!("<code>{}</code>", esc(&o.trash_location))
    };
    format!(
        r#"<section class="panel" id="result" role="status"><h2>{heading}</h2><p><span class="pill {class}">{label}</span></p><p>{meaning}</p>
<dl><dt>{original}</dt><dd><code>{}</code></dd><dt>{in_trash}</dt><dd>{location}</dd><dt>{journal}</dt><dd><code>{}</code></dd><dt>{started}</dt><dd>{}</dd><dt>{done}</dt><dd>{finished}</dd><dt>{files}</dt><dd>{}</dd><dt>{apps}</dt><dd>{}</dd><dt>{deleted}</dt><dd>{}</dd><dt>{note}</dt><dd>{}</dd></dl></section>"#,
        esc(&o.target),
        esc(&o.status),
        esc(&o.started.to_rfc3339_utc()),
        moved(o.files_trashed),
        moved(o.app_bundles_trashed),
        o.permanent_deletions,
        say(lang, &o.message),
        heading = lang.pick("Result", "Hasil"),
        original = lang.pick("Original location", "Lokasi asal"),
        in_trash = lang.pick("Location in the Trash", "Lokasi di Trash"),
        journal = lang.pick("Journal status", "Status jurnal"),
        started = lang.pick("Started", "Dimulai"),
        done = lang.pick("Finished", "Selesai"),
        files = lang.pick("Files moved", "File dipindahkan"),
        apps = lang.pick("Apps moved", "Aplikasi dipindahkan"),
        deleted = lang.pick("Deleted permanently", "Dihapus permanen"),
        note = lang.pick("Note", "Catatan")
    )
}

/// `/plans/{id}`: everything the approval hash covers, and the result once the
/// plan was attempted. `problem` says why the last request did nothing more.
pub fn plan_page(lang: Lang, plan: &Plan, state: &PlanState<'_>, problem: Option<&str>) -> String {
    let untouched = format!(
        r#"<p class="ok" role="status">{text}</p>"#,
        text = lang.pick(
            "No file has been moved yet.",
            "Belum ada file yang dipindahkan."
        )
    );
    let status = match state {
        PlanState::Ready { .. } | PlanState::CliOnly => format!(
            r#"{untouched}<p><span class="pill st-review">{valid}</span> {until} {}</p>"#,
            esc(&plan.expires.to_rfc3339_utc()), valid = lang.pick("VALID", "BERLAKU"), until = lang.pick("until", "sampai")),
        PlanState::Expired => format!(
            r#"{untouched}<p><span class="pill st-blocked">{expired}</span> {again}</p>"#, expired = lang.pick("EXPIRED", "KEDALUWARSA"), again = lang.pick("create a new plan if you still need it", "buat rencana baru kalau masih perlu")),
        PlanState::Unsettled => format!(
            r#"<p>{none} <a href="/plans/{}">{reload}</a> {soon} {}</p>"#,
            url_part(&plan.id),
            inspect(lang), none = lang.pick("No result is recorded yet. If you have just approved it,", "Belum ada hasil yang tercatat. Kalau kamu baru saja menyetujuinya,"), reload = lang.pick("reload this page", "muat ulang halaman ini"), soon = lang.pick("in a moment. If it stays like this:", "sebentar lagi. Kalau tetap begini:")),
        PlanState::Attempted(outcome) => outcome_panel(lang, outcome),
        PlanState::Unreadable(why) => format!(
            r#"<section class="panel alert" role="alert"><p>{text} {}</p></section>"#,
            say(lang, why), text = lang.pick("The journal of this plan cannot be read, so the result is unknown. Check the original location and the Trash, and do not try again.", "Jurnal rencana ini tidak bisa dibaca, jadi hasilnya tidak diketahui. Periksa lokasi asal dan Trash, dan jangan diulang.")),
    };
    let problem = problem.map_or_else(String::new, |why| {
        format!(
            r#"<section class="panel alert" role="alert"><p>{}</p></section>"#,
            esc(why)
        )
    });
    let last = match state {
        PlanState::Ready {
            token,
            approve_token,
        } => approval_form(lang, plan, token, approve_token),
        PlanState::CliOnly => {
            format!(
                r#"<p class="notice">{text}</p>"#,
                text = lang.pick(
                    "A plan for an app can only be run from the CLI.",
                    "Rencana untuk aplikasi hanya bisa dijalankan lewat CLI."
                )
            )
        }
        _ => String::new(),
    };
    let action = match plan.action.as_str() {
        "TRASH_FILE" => lang
            .pick("Move one file to the Trash", "Pindahkan satu file ke Trash")
            .to_owned(),
        "UNINSTALL_APP_BUNDLE" => lang
            .pick(
                "Move one app bundle to the Trash",
                "Pindahkan satu bundel aplikasi ke Trash",
            )
            .to_owned(),
        other => esc(other),
    };
    let back = format!(
        "/s/{}/d/{}",
        url_part(&plan.scan_id),
        url_part(&plan.finding_id)
    );
    let mut body = format!(
        r#"<h1><span class="prompt">&gt;</span> {heading} <span class="id">{}</span></h1>
{problem}{status}
<div class="cols">
<section class="panel"><h2>{contents}</h2><p><b>{action}</b></p>{}"#,
        esc(&plan.id),
        fingerprint_rows(
            lang,
            lang.pick("File to move", "File yang dipindah"),
            &plan.target
        ),
        heading = lang.pick("PLAN", "RENCANA"),
        contents = lang.pick("What the plan does", "Isi rencana")
    );
    if let Some(retain) = &plan.retain {
        body.push_str(&fingerprint_rows(
            lang,
            lang.pick("Copy to keep", "Salinan yang tetap disimpan"),
            retain,
        ));
    }
    let _ = write!(
        body,
        r#"</section>
<section class="panel"><h2>{read}</h2><h3>{consequences}</h3>{}<h3>{recovery}</h3><p>{}</p>
<h3>{origin}</h3><dl><dt>{scan}</dt><dd>{}</dd><dt>{finding}</dt><dd><a href="{back}">{}</a></dd><dt>{root}</dt><dd><code>{}</code></dd><dt>{created}</dt><dd>{}</dd><dt>{backup}</dt><dd>{}</dd><dt>{budget}</dt><dd>{}</dd></dl>
<h3>{hash}</h3><p><code class="digest">{}</code></p><p class="dim">{hash_note}</p></section></div>
{last}
<p><a href="{back}">{return_link}</a></p>"#,
        bullets(lang, &plan.consequences),
        say(lang, &plan.recovery),
        esc(&plan.scan_id),
        esc(&plan.finding_id),
        esc(&plan.approved_root),
        esc(&plan.created.to_rfc3339_utc()),
        yes_no(lang, Some(plan.backup_reviewed)),
        bytes(plan.max_read_bytes),
        esc(&plan.approval_hash), read = lang.pick("Read this first", "Yang perlu kamu baca"), consequences = lang.pick("Consequences", "Akibat"), recovery = lang.pick("How to restore", "Cara memulihkan"), origin = lang.pick("Origin", "Asal"), scan = lang.pick("Scan", "Pindaian"), finding = lang.pick("Finding", "Temuan"), root = lang.pick("Approved folder", "Folder yang disetujui"), created = lang.pick("Created", "Dibuat"), backup = lang.pick("Backups checked", "Cadangan sudah dicek"), budget = lang.pick("Read limit", "Batas baca"), hash = lang.pick("Plan hash", "Hash rencana"), hash_note = lang.pick("This hash covers the whole plan. If any part changes, it no longer matches.", "Hash ini mewakili seluruh isi rencana. Kalau satu bagian saja berubah, hash-nya tidak cocok lagi."), return_link = lang.pick("Back to the finding", "Kembali ke temuan"));
    page(
        lang,
        &format!(
            "{plan} {}",
            esc(&plan.id),
            plan = lang.pick("Plan", "Rencana")
        ),
        &format!(
            "{plan} ▸ {}",
            esc(&plan.id),
            plan = lang.pick("PLAN", "RENCANA")
        ),
        &Nav {
            report: None,
            active: "",
            refresh: None,
        },
        &body,
    )
}

fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

fn yes_no(lang: Lang, value: Option<bool>) -> &'static str {
    match value {
        Some(true) => lang.pick("yes", "ya"),
        Some(false) => lang.pick("no", "tidak"),
        None => lang.pick("unknown", "tidak diketahui"),
    }
}

fn file_rows(lang: Lang, file: &File) -> String {
    format!(
        r#"<dt>{path}</dt><dd><code>{}</code></dd><dt>{size}</dt><dd>{}</dd><dt>{modified}</dt><dd>{}</dd>
<dt>Hardlink</dt><dd>{}</dd><dt>Symlink</dt><dd>{}</dd><dt>Cloud</dt><dd>{}</dd>"#,
        esc(&file.path),
        bytes(file.size),
        esc(&file.modified.to_rfc3339_utc()),
        yes_no(lang, file.hardlink),
        yes_no(lang, Some(file.symlink)),
        yes_no(lang, Some(file.cloud)),
        path = lang.pick("Path", "Lokasi"),
        size = lang.pick("Size", "Ukuran"),
        modified = lang.pick("Modified", "Diubah")
    )
}

fn details(lang: Lang, f: &Finding) -> String {
    let mut out = String::new();
    if let Some(j) = &f.junk {
        let _ = write!(
            out,
            "<h3>File</h3><dl>{}<dt>{category}</dt><dd>{}</dd><dt>{status}</dt><dd>{}</dd><dt>{backup}</dt><dd>{}</dd></dl>",
            file_rows(lang, &j.file),
            code(lang, &j.category),
            code(lang, &j.review_status),
            yes_no(lang, Some(j.backup)),
            category = lang.pick("Category", "Kategori"),
            status = lang.pick("Review status", "Status tinjauan"),
            backup = lang.pick("Backup", "Cadangan")
        );
    }
    if let Some(d) = &f.duplicate {
        let _ = write!(
            out,
            r#"<h3>{copies}</h3><p>{} · {} · <code class="digest">{}</code></p><p>{suggested} <code>{}</code> — {}</p>"#,
            code(lang, &d.match_type),
            esc(&d.hash_algorithm),
            esc(&d.digest),
            esc(&d.suggested_retain),
            say(lang, &d.retain_reason),
            copies = lang.pick("Copies", "Salinan"),
            suggested = lang.pick(
                "Suggested to keep (neutral):",
                "Usulan dipertahankan (netral):"
            )
        );
        for (i, member) in d.members.iter().enumerate() {
            let _ = write!(
                out,
                "<h4>{copy} {}</h4><dl>{}</dl>",
                i + 1,
                file_rows(lang, member),
                copy = lang.pick("Copy", "Salinan")
            );
        }
    }
    if let Some(a) = &f.application {
        let _ = write!(
            out,
            "<h3>{app}</h3><dl><dt>{name}</dt><dd>{} {}</dd><dt>{location}</dt><dd><code>{}</code></dd><dt>{size}</dt><dd>{} ({}; {})</dd><dt>{used}</dt><dd>{} — {}</dd><dt>{running}</dt><dd>{}</dd><dt>{uninstall}</dt><dd>{}</dd></dl>",
            esc(&a.name),
            a.version.as_deref().map(esc).unwrap_or_default(),
            a.location.as_deref().map_or_else(|| unknown(lang), esc),
            a.install_size_bytes.map_or_else(|| unknown(lang), bytes),
            say(lang, &a.size_method),
            code(lang, &a.size_status),
            a.last_usage
                .map_or_else(|| unknown(lang), |t| esc(&t.to_rfc3339_utc())),
            say(lang, &a.usage_provenance),
            yes_no(lang, a.running),
            say(lang, &a.uninstall_method),
            app = lang.pick("Application", "Aplikasi"),
            name = lang.pick("Name", "Nama"),
            location = lang.pick("Location", "Lokasi"),
            size = lang.pick("Size", "Ukuran"),
            used = lang.pick("Last used", "Terakhir dipakai"),
            running = lang.pick("Running", "Sedang berjalan"),
            uninstall = lang.pick("How to uninstall", "Cara copot")
        );
    }
    if let Some(p) = &f.performance {
        let _ = write!(
            out,
            "<h3>{heading}</h3><dl><dt>{process}</dt><dd>{} (PID {})</dd><dt>CPU</dt><dd>{} — {}</dd><dt>RSS</dt><dd>{}</dd><dt>{memory}</dt><dd>{}</dd><dt>{pressure}</dt><dd>{}</dd><dt>{window}</dt><dd>{:.1} {seconds}</dd></dl>",
            p.process_name.as_deref().map_or_else(|| "—".into(), esc),
            known(lang, p.pid),
            p.cpu_percent
                .map_or_else(|| unknown(lang), |c| format!("{c:.1}%")),
            say(lang, &p.cpu_semantics),
            p.rss_bytes.map_or_else(|| unknown(lang), bytes),
            p.memory_available_bytes
                .map_or_else(|| unknown(lang), bytes),
            p.memory_pressure_level
                .as_deref()
                .map_or_else(|| say(lang, &p.memory_pressure_reason), esc),
            p.observation_seconds,
            heading = lang.pick("Resources", "Sumber daya"),
            process = lang.pick("Process", "Proses"),
            memory = lang.pick("Available memory", "Memori tersedia"),
            pressure = lang.pick("Memory pressure", "Tekanan memori"),
            window = lang.pick("Observed for", "Lama pengamatan"),
            seconds = lang.pick("seconds", "detik")
        );
    }
    out
}

/// Values of the scan form, kept as typed so a refused form can be shown again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanForm {
    pub root: String,
    /// Keys of the ticked features.
    pub features: Vec<String>,
    pub max_files: String,
    pub max_depth: String,
    pub max_mib: String,
    pub timeout_secs: String,
}

impl Default for ScanForm {
    fn default() -> Self {
        Self {
            root: String::new(),
            features: vec!["junk".into(), "duplicates".into()],
            max_files: "10000".into(),
            max_depth: "12".into(),
            max_mib: "1024".into(),
            timeout_secs: "30".into(),
        }
    }
}

/// A suggested folder: label and absolute path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickRoot {
    pub label: String,
    pub path: String,
}

/// `/scan`: choose a folder and start a read-only scan.
pub fn scan_page(
    lang: Lang,
    form: &ScanForm,
    quick: &[QuickRoot],
    token: &str,
    error: Option<&str>,
) -> String {
    let mut body = format!(
        r#"<h1><span class="prompt">&gt;</span> {heading}</h1>"#,
        heading = lang.pick("SCAN THIS DEVICE", "PINDAI PERANGKAT")
    );
    if let Some(error) = error {
        let _ = write!(
            body,
            r#"<section class="panel alert" role="alert"><p><b>{refused}</b> {}</p></section>"#,
            say(lang, error),
            refused = lang.pick("Cannot scan yet:", "Belum bisa dipindai:")
        );
    }
    let mut features = String::new();
    for (key, en, id) in FEATURES {
        let label = lang.pick(en, id);
        let hint = match key {
            "junk" => lang.pick(
                "temporary files, caches, unfinished downloads; needs a folder",
                "file sementara, cache, unduhan setengah jadi; perlu folder",
            ),
            "duplicates" => lang.pick(
                "files with exactly the same content, checked with SHA-256; needs a folder",
                "isi file persis sama, dicek SHA-256; perlu folder",
            ),
            "applications" => lang.pick(
                "size, version and when last opened",
                "ukuran, versi, dan kapan terakhir dibuka",
            ),
            _ => lang.pick(
                "CPU, memory, disk and startup items; measured for about 3 seconds",
                "CPU, memori, disk, dan item startup; diukur sekitar 3 detik",
            ),
        };
        let checked = if form.features.iter().any(|f| f == key) {
            " checked"
        } else {
            ""
        };
        let _ = writeln!(
            features,
            r#"<label class="check"><input type="checkbox" name="feature" value="{key}"{checked}><span>{label} <span class="dim">({hint})</span></span></label>"#
        );
    }
    let mut chips = String::new();
    for q in quick {
        let _ = write!(
            chips,
            r#"<a class="btn ghost" href="/scan?root={}">{}</a>"#,
            query_part(&q.path),
            esc(&q.label)
        );
    }
    let quick_html = if chips.is_empty() {
        String::new()
    } else {
        format!(
            r#"<p class="chips" aria-label="{label}">{chips}</p>"#,
            label = lang.pick("Common folders", "Folder umum")
        )
    };
    let _ = write!(
        body,
        r#"<form class="panel form" method="post" action="/scan">
<input type="hidden" name="token" value="{token}">
<label for="root">{folder} <span class="dim">{folder_hint}</span></label>
<input id="root" name="root" type="text" value="{root}" placeholder="/Users/{name}/Downloads" autocomplete="off" spellcheck="false">
{quick_html}
<fieldset><legend>{look_for}</legend>
{features}</fieldset>
<details><summary>{limits}</summary>
<div class="limits">
<label for="max_files">{max_files}</label><input id="max_files" name="max_files" type="number" min="1" max="100000" value="{files}">
<label for="max_depth">{max_depth}</label><input id="max_depth" name="max_depth" type="number" min="0" max="64" value="{depth}">
<label for="max_mib">{max_read}</label><input id="max_mib" name="max_mib" type="number" min="0" max="65536" value="{mib}">
<label for="timeout_secs">{max_time}</label><input id="timeout_secs" name="timeout_secs" type="number" min="1" max="600" value="{timeout}">
</div></details>
<p><button class="btn" type="submit">{start}</button></p>
</form>
<p class="notice">{notice}</p>"#,
        token = esc(token),
        root = esc(&form.root),
        files = esc(&form.max_files),
        depth = esc(&form.max_depth),
        mib = esc(&form.max_mib),
        timeout = esc(&form.timeout_secs), folder = lang.pick("Folder to scan", "Folder yang dipindai"), folder_hint = lang.pick("(full path; leave empty for Applications or Performance only)", "(path lengkap; kosongkan kalau cuma cek Aplikasi atau Performa)"), name = lang.pick("name", "nama"), look_for = lang.pick("What to look for", "Yang dicari"), limits = lang.pick("Scan limits", "Batas pindaian"), max_files = lang.pick("Max. entries", "Maks. entri"), max_depth = lang.pick("Max. folder depth", "Maks. kedalaman folder"), max_read = lang.pick("Max. read for hashing (MiB)", "Maks. baca untuk hash (MiB)"), max_time = lang.pick("Time limit (seconds)", "Batas waktu (detik)"), start = lang.pick("Start scan", "Mulai pindai"), notice = lang.pick("Junk and Duplicates read only the folder you choose, follow no links, and skip system, cloud and protected folders. Applications and Performance read app and process information on this device, without opening personal files or stopping anything. The result is saved as a private session on this device. No file is deleted or moved.", "Sampah dan Duplikat hanya membaca folder yang kamu pilih, tidak mengikuti link, dan melewati folder sistem, cloud, serta yang dilindungi. Aplikasi dan Performa membaca info aplikasi dan proses di perangkat ini, tanpa membuka isi file pribadi atau menghentikan apa pun. Hasilnya disimpan sebagai sesi pribadi di perangkat ini. Tidak ada file yang dihapus atau dipindahkan."));
    page(
        lang,
        lang.pick("Scan", "Pindai"),
        lang.pick("SCAN", "PINDAI"),
        &Nav {
            report: None,
            active: "",
            refresh: None,
        },
        &body,
    )
}

/// A scan in progress, for [`scan_running_page`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanProgress {
    pub roots: Vec<String>,
    pub features: Vec<String>,
    pub elapsed_secs: u64,
    pub timeout_secs: u64,
    pub cancelling: bool,
}

/// `/scan/status` while a scan runs: reloads itself every two seconds (long
/// enough to press Stop between reloads), no script.
pub fn scan_running_page(lang: Lang, progress: &ScanProgress, token: &str) -> String {
    let features: Vec<String> = progress
        .features
        .iter()
        .map(|f| feature_label(lang, f))
        .collect();
    let roots: Vec<String> = progress
        .roots
        .iter()
        .map(|r| format!("<code>{}</code>", esc(r)))
        .collect();
    let state = if progress.cancelling {
        lang.pick(
            "Stopping… what was found so far is still saved as a partial scan.",
            "Menghentikan… hasil sejauh ini tetap disimpan sebagai pindaian sebagian.",
        )
    } else {
        lang.pick(
            "Scanning. This page updates itself every 2 seconds.",
            "Sedang memindai. Halaman ini memperbarui diri tiap 2 detik.",
        )
    };
    let cancel = if progress.cancelling {
        String::new()
    } else {
        format!(
            r#"<form method="post" action="/scan/cancel"><input type="hidden" name="token" value="{}"><button class="btn ghost" type="submit">{stop}</button></form>"#,
            esc(token),
            stop = lang.pick("Stop the scan", "Hentikan pindaian")
        )
    };
    let body = format!(
        r#"<h1><span class="prompt">&gt;</span> {heading}<span class="cursor" aria-hidden="true">_</span></h1>
<section class="panel" aria-live="polite"><p>{state}</p>
<dl>{roots}<dt>{checks}</dt><dd>{features}</dd><dt>{running}</dt><dd>{elapsed} {of} {timeout} {unit}</dd></dl>
{cancel}</section>
<p class="notice">{notice}</p>"#,
        roots = if roots.is_empty() {
            String::new()
        } else {
            format!("<dt>Folder</dt><dd>{}</dd>", roots.join("<br>"))
        },
        features = features.join(", "),
        elapsed = progress.elapsed_secs,
        timeout = progress.timeout_secs, heading = lang.pick("SCANNING", "MEMINDAI"), checks = lang.pick("Features", "Fitur"), running = lang.pick("Running for", "Berjalan"), of = lang.pick("s of at most", "dtk dari batas"), unit = lang.pick("s", "dtk"), notice = lang.pick("Scans only read. If the server is stopped now, no half-finished session is saved.", "Pindaian hanya membaca. Kalau server dihentikan sekarang, tidak ada sesi setengah jadi yang tersimpan."));
    page(
        lang,
        lang.pick("Scanning", "Memindai"),
        lang.pick("SCAN", "PINDAI"),
        &Nav {
            report: None,
            active: "",
            refresh: Some(2),
        },
        &body,
    )
}

/// `/scan/status` after a scan that could not be saved.
pub fn scan_failed_page(lang: Lang, message: &str) -> String {
    let body = format!(
        r#"<h1><span class="prompt">&gt;</span> {heading}</h1><section class="panel alert" role="alert"><p>{}</p><p><a href="/scan">{again}</a> · <a href="/">{list}</a></p></section>"#,
        say(lang, message),
        heading = lang.pick("SCAN FAILED", "PINDAIAN GAGAL"),
        again = lang.pick("Try again", "Coba lagi"),
        list = lang.pick("Sessions", "Daftar sesi")
    );
    page(
        lang,
        lang.pick("Scan failed", "Pindaian gagal"),
        lang.pick("SCAN", "PINDAI"),
        &Nav {
            report: None,
            active: "",
            refresh: None,
        },
        &body,
    )
}

/// Percent-encodes `text` for a query value (everything but unreserved bytes).
fn query_part(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// A plain error page in the same frame.
pub fn error_page(lang: Lang, title: &str, message: &str) -> String {
    let body = format!(
        r#"<h1><span class="prompt">&gt;</span> {}</h1><section class="panel"><p>{}</p><p><a href="/">{list}</a></p></section>"#,
        esc(title),
        say(lang, message),
        list = lang.pick("Back to the sessions", "Kembali ke daftar sesi")
    );
    page(
        lang,
        &esc(title),
        lang.pick("ERROR", "GALAT"),
        &Nav {
            report: None,
            active: "",
            refresh: None,
        },
        &body,
    )
}

#[cfg(test)]
mod tests;
