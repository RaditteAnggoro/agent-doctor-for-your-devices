//! Server-rendered retro phosphor UI: HTML built in Rust, no JavaScript.
//!
//! Pure functions from model values to HTML strings; no I/O. `ad-server` calls
//! them and serves `static/app.css`. Report values are untrusted and always pass
//! through [`html::esc`]. Pages show evidence, unknowns and recorded review
//! choices. The only controls (ADR 0005) start or cancel a read-only scan (stage
//! U1), record a review decision or close a session's review (stage U2), or, only
//! with `--enable-actions`, save a plan for one exact file (stage U3) and approve
//! it (stage U4): plain `POST` forms carrying the server's form token.
//! Display settings (CRT effect, light theme) are CSS-only checkboxes; motion
//! effects stop under `prefers-reduced-motion`.

mod html;

use std::fmt::{self, Write};

use ad_model::{
    ActionOutcome, Decision, FeatureResult, File, Finding, Fingerprint, Plan, Report, ReviewState,
};
use html::{bytes, esc, known, url_part};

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

const FEATURES: [(&str, &str); 4] = [
    ("junk", "Sampah"),
    ("duplicates", "Duplikat"),
    ("applications", "Aplikasi"),
    ("performance", "Performa"),
];

fn feature_label(feature: &str) -> String {
    FEATURES
        .iter()
        .find(|(key, _)| *key == feature)
        .map_or_else(|| esc(feature), |(_, label)| (*label).to_owned())
}

fn state_label(state: &str) -> String {
    match state {
        "NEEDS_REVIEW" => "PERLU DITINJAU".into(),
        "BLOCKED" => "DIBLOKIR".into(),
        "OBSERVE" => "AMATI".into(),
        other => esc(other),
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

/// Go's review decisions with their label and a short meaning.
const CHOICES: [(&str, &str, &str); 4] = [
    ("keep", "simpan", "biarkan file ini, tidak perlu ditindak"),
    (
        "review-later",
        "tinjau nanti",
        "belum yakin, cek lagi nanti",
    ),
    ("skip", "lewati", "abaikan temuan ini"),
    ("mark-reviewed", "sudah ditinjau", "sudah kucek, selesai"),
];

fn review_label(decision: &str) -> String {
    CHOICES
        .iter()
        .find(|(key, ..)| *key == decision)
        .map_or_else(|| esc(decision), |(_, label, _)| (*label).to_owned())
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
                && (v == "none" || CHOICES.iter().any(|(key, ..)| *key == v))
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

fn page(title: &str, crumbs: &str, nav: &Nav<'_>, body: &str) -> String {
    let mut tabs = String::new();
    let mut fkeys =
        String::from(r#"<a href="/"><b>F1</b>Sesi</a><a href="/scan"><b>F9</b>Pindai</a>"#);
    if let Some(report) = nav.report {
        let id = url_part(&report.scan_id);
        let mut entries = vec![(
            format!("/s/{id}"),
            "ringkasan".to_owned(),
            "Ringkasan".to_owned(),
        )];
        for result in &report.results {
            entries.push((
                format!("/s/{id}/f/{}", url_part(&result.feature)),
                result.feature.clone(),
                feature_label(&result.feature),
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
        format!(r#"<nav class="tabs" aria-label="Bagian sesi">{tabs}</nav>"#)
    };
    let refresh = nav
        .refresh
        .map(|secs| format!(r#"<meta http-equiv="refresh" content="{secs}">"#))
        .unwrap_or_default();
    format!(
        r##"<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">{refresh}
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>{title} · Agent Doctor</title>
<link rel="stylesheet" href="/assets/app.css">
</head>
<body>
<a class="skip" href="#main">Langsung ke isi</a>
<input type="checkbox" id="fx" class="toggle" checked aria-label="Efek CRT">
<input type="checkbox" id="light" class="toggle" aria-label="Tema terang">
<div class="screen">
<header class="bar">
<a class="brand" href="/">AGENT&nbsp;DOCTOR</a>
<span class="badge">PINDAIAN HANYA BACA</span>
<span class="crumbs">{crumbs}</span>
<span class="switches"><label for="fx">CRT</label><label for="light">TERANG</label></span>
</header>
{nav_html}
<main id="main">
{body}
</main>
<footer class="fkeys" aria-label="Pintasan">{fkeys}</footer>
</div>
</body>
</html>
"##
    )
}

/// `/`: every saved session.
pub fn sessions_page(rows: &[SessionRow]) -> String {
    let mut body = String::from(
        r#"<h1><span class="prompt">&gt;</span> SESI TERSIMPAN</h1><p><a class="btn" href="/scan">Pindai folder baru</a></p>"#,
    );
    if rows.is_empty() {
        body.push_str(
            r#"<section class="panel empty"><p>Belum ada sesi tersimpan.</p>
<p><a class="btn" href="/scan">Pindai folder</a></p>
<p class="dim">Atau dari terminal: <code>agent-doctor scan … --store</code>, lalu muat ulang halaman ini.</p></section>"#,
        );
    } else {
        body.push_str(
            r#"<div class="table-wrap"><table><caption>Pindaian yang disimpan di perangkat ini</caption>
<thead><tr><th scope="col">ID pindaian</th><th scope="col">Waktu (UTC)</th><th scope="col">Fitur</th><th scope="col" class="num">Temuan</th><th scope="col">Status</th></tr></thead><tbody>"#,
        );
        for row in rows {
            let link = format!(r#"<a href="/s/{}">{}</a>"#, url_part(&row.id), esc(&row.id));
            if let Some(error) = &row.error {
                let _ = write!(
                    body,
                    r#"<tr><th scope="row">{}</th><td colspan="4" class="warn">Tidak dapat dibaca: {}</td></tr>"#,
                    esc(&row.id),
                    esc(error)
                );
                continue;
            }
            let features: Vec<String> = row.features.iter().map(|f| feature_label(f)).collect();
            let _ = write!(
                body,
                r#"<tr><th scope="row">{link}</th><td>{}</td><td>{}</td><td class="num">{}</td><td>{}</td></tr>"#,
                row.timestamp.as_deref().map_or_else(|| "—".into(), esc),
                features.join(", "),
                known(row.findings),
                row.status.as_deref().map_or_else(|| "—".into(), esc),
            );
        }
        body.push_str("</tbody></table></div>");
    }
    body.push_str(NOTICE);
    page(
        "Sesi",
        "SESI",
        &Nav {
            report: None,
            active: "",
            refresh: None,
        },
        &body,
    )
}

/// Shown on every page except the plan page, so it must hold with actions enabled.
const NOTICE: &str = r#"<p class="notice">Pindaian hanya membaca. Dari halaman ini tidak ada file, aplikasi, atau proses yang dihapus, dipindahkan, dihentikan, atau diubah.</p>"#;

fn decisions(report: &Report) -> impl Iterator<Item = &Decision> {
    report
        .results
        .iter()
        .flat_map(|r| r.findings.iter())
        .filter_map(|f| f.decision.as_ref())
}

/// `/s/{id}`: summary, coverage and storage map of one session. With a form
/// token, an active session offers to close its review (Go `session cancel`).
pub fn summary_page(report: &Report, review: &ReviewState, token: Option<&str>) -> String {
    let total: usize = report.results.iter().map(|r| r.findings.len()).sum();
    let count = |state: &str| decisions(report).filter(|d| d.state == state).count();
    let decided = review.decisions.len().min(total);
    let mut body = format!(
        r#"<h1><span class="prompt">&gt;</span> RINGKASAN <span class="id">{}</span></h1>
<p class="meta">{} · {} {} · {}</p>
<section class="tiles" aria-label="Angka utama">
<div class="tile"><span class="k">TEMUAN</span><span class="v">{total}</span></div>
<div class="tile st-review"><span class="k">PERLU DITINJAU</span><span class="v">{}</span></div>
<div class="tile st-blocked"><span class="k">DIBLOKIR</span><span class="v">{}</span></div>
<div class="tile st-observe"><span class="k">AMATI</span><span class="v">{}</span></div>
<div class="tile"><span class="k">SUDAH DIPUTUSKAN</span><span class="v">{decided}/{total}</span></div>
</section>"#,
        esc(&report.scan_id),
        esc(&report.timestamp.to_rfc3339_utc()),
        esc(&report.product),
        esc(&report.version),
        esc(&report.method),
        count("NEEDS_REVIEW"),
        count("BLOCKED"),
        count("OBSERVE"),
    );
    body.push_str(&storage_map(report));
    body.push_str(
        r#"<section class="panel"><h2>Cakupan per fitur</h2><div class="table-wrap"><table>
<thead><tr><th scope="col">Fitur</th><th scope="col">Dukungan</th><th scope="col">Cakupan</th><th scope="col" class="num">Dikunjungi</th><th scope="col" class="num">Tak terjangkau</th><th scope="col" class="num">Dilewati</th><th scope="col" class="num">Temuan</th><th scope="col" class="num">Peringatan</th></tr></thead><tbody>"#,
    );
    for r in &report.results {
        let _ = write!(
            body,
            r#"<tr><th scope="row"><a href="/s/{}/f/{}">{}</a></th><td>{}</td><td>{}</td><td class="num">{}</td><td class="num">{}</td><td class="num">{}</td><td class="num">{}</td><td class="num">{}</td></tr>"#,
            url_part(&report.scan_id),
            url_part(&r.feature),
            feature_label(&r.feature),
            esc(&r.support),
            esc(&r.coverage.status),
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
        r#"<section class="panel cols"><div><h2>Lingkungan</h2><dl>
<dt>Sistem</dt><dd>{} {} ({})</dd><dt>Arsitektur</dt><dd>{}</dd><dt>Jenis</dt><dd>{}</dd><dt>Izin</dt><dd>{}</dd></dl></div>
<div><h2>Cakupan pindaian</h2><dl><dt>Akar</dt><dd>{}</dd><dt>Pengecualian</dt><dd>{}</dd>
<dt>Batas</dt><dd>{} berkas · kedalaman {} · {}</dd><dt>Durasi</dt><dd>{:.2} detik</dd></dl></div></section>"#,
        esc(&env.os),
        esc(&env.os_version),
        esc(&env.host_os),
        esc(&env.architecture),
        esc(&env.kind),
        esc(&report.permissions),
        list_inline(&scope.roots),
        list_inline(&scope.exclusions),
        scope.max_files,
        scope.max_depth,
        if scope.max_bytes > 0 {
            bytes(scope.max_bytes)
        } else {
            "tanpa batas byte".into()
        },
        report.elapsed_seconds,
    );
    if !report.accuracy_notes.is_empty() {
        body.push_str(r#"<section class="panel"><h2>Catatan akurasi</h2>"#);
        body.push_str(&bullets(&report.accuracy_notes));
        body.push_str("</section>");
    }
    body.push_str(&review_session(report, review, token));
    body.push_str(NOTICE);
    page(
        &format!("Ringkasan {}", esc(&report.scan_id)),
        &format!("SESI ▸ {}", esc(&report.scan_id)),
        &Nav {
            report: Some(report),
            active: "ringkasan",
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

fn bullets(items: &[String]) -> String {
    let mut out = String::from("<ul>");
    for item in items {
        let _ = write!(out, "<li>{}</li>", esc(item));
    }
    out.push_str("</ul>");
    out
}

/// Horizontal bar of potential logical bytes per feature, as SVG.
fn storage_map(report: &Report) -> String {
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
    let mut out = String::from(r#"<section class="panel"><h2>Peta penyimpanan</h2>"#);
    if total == 0 {
        out.push_str("<p>Tidak ada ukuran logis yang terukur untuk ditinjau.</p></section>");
        return out;
    }
    let _ = write!(
        out,
        r#"<p class="big">{} <span class="dim">ukuran logis untuk ditinjau</span></p>
<svg class="map" viewBox="0 0 1000 40" preserveAspectRatio="none" role="img" aria-labelledby="map-desc">
<desc id="map-desc">Pembagian ukuran logis per fitur</desc>"#,
        bytes(total)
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
            feature_label(feature),
            bytes(*n)
        );
        let _ = write!(
            legend,
            r#"<li><span class="sw s{}"></span>{} <b>{}</b></li>"#,
            i % 4,
            feature_label(feature),
            bytes(*n)
        );
        x += width;
    }
    legend.push_str("</ul>");
    out.push_str("</svg>");
    out.push_str(&legend);
    out.push_str(
        r#"<p class="dim">Ukuran logis adalah titik awal peninjauan, bukan jaminan ruang yang kembali: hardlink, klon, snapshot, dan sinkronisasi cloud bisa membuat angkanya berbeda.</p></section>"#,
    );
    out
}

/// The summary's review-session panel: closed, or a form to close it.
fn review_session(report: &Report, review: &ReviewState, token: Option<&str>) -> String {
    if review.status == "CANCELLED" {
        return r#"<section class="panel"><h2>Sesi review</h2><p><b>Ditutup.</b> Laporan dan keputusan tetap bisa dibaca dan diekspor, tapi keputusan tidak bisa diubah lagi.</p></section>"#.into();
    }
    let Some(token) = token else {
        return String::new();
    };
    format!(
        r#"<details class="panel"><summary>Tutup sesi review</summary>
<form class="form" method="post" action="/s/{}/cancel">
<input type="hidden" name="token" value="{}">
<p>Menutup sesi berarti keputusan tidak bisa diubah atau ditambah lagi, sama seperti <code>agent-doctor session cancel</code>. Laporan tetap tersimpan dan tidak ada file yang berubah.</p>
<label class="check"><input type="checkbox" name="confirm" value="yes" required><span>Saya paham sesi ini tidak bisa dibuka lagi.</span></label>
<p><button class="btn ghost" type="submit">Tutup sesi review</button></p>
</form></details>"#,
        url_part(&report.scan_id),
        esc(token),
    )
}

/// `/s/{id}/f/{feature}`: findings of one feature, optionally filtered by
/// decision state and by recorded review choice.
pub fn feature_page(
    report: &Report,
    review: &ReviewState,
    feature: &str,
    filter: Filter<'_>,
) -> Option<String> {
    let result = report.results.iter().find(|r| r.feature == feature)?;
    let id = url_part(&report.scan_id);
    let base = format!("/s/{id}/f/{}", url_part(feature));
    let mut body = format!(
        r#"<h1><span class="prompt">&gt;</span> TEMUAN · {}</h1>
<p class="meta">{} · cakupan {} · {}</p>"#,
        feature_label(feature),
        esc(&result.support),
        esc(&result.coverage.status),
        esc(&result.collection_method)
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
    body.push_str(r#"<nav class="chips" aria-label="Saring menurut keadaan">"#);
    for (value, label) in [
        (None, "SEMUA"),
        (Some("NEEDS_REVIEW"), "PERLU DITINJAU"),
        (Some("BLOCKED"), "DIBLOKIR"),
        (Some("OBSERVE"), "AMATI"),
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
    body.push_str(r#"</nav><nav class="chips" aria-label="Saring menurut keputusanmu">"#);
    let choices = [
        (None, "SEMUA KEPUTUSAN".to_owned()),
        (Some("none"), "BELUM".to_owned()),
    ]
    .into_iter()
    .chain(
        CHOICES
            .iter()
            .map(|(key, label, _)| (Some(*key), label.to_uppercase())),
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
        body.push_str(
            r#"<section class="panel empty"><p>Tidak ada temuan untuk pilihan ini.</p></section>"#,
        );
    } else {
        let perf = feature == "performance";
        let _ = write!(
            body,
            r#"<div class="table-wrap"><table><thead><tr><th scope="col">ID</th><th scope="col">Judul</th><th scope="col">Keadaan</th><th scope="col">Risiko</th><th scope="col" class="num">{}</th><th scope="col">Tinjauan</th></tr></thead><tbody>"#,
            if perf { "Sumber daya" } else { "Ukuran logis" }
        );
        for f in shown {
            let decision = review.decisions.get(&f.id).map_or_else(
                || r#"<span class="dim">belum</span>"#.to_owned(),
                |d| review_label(&d.decision),
            );
            let state = decision_state(f);
            let measure = if perf {
                performance_cell(f)
            } else {
                f.decision
                    .as_ref()
                    .and_then(|d| d.potential_logical_bytes)
                    .map_or_else(|| "tidak diketahui".into(), bytes)
            };
            let _ = write!(
                body,
                r#"<tr><th scope="row"><a href="/s/{id}/d/{}">{}</a></th><td>{}</td><td><span class="pill {}">{}</span></td><td>{}</td><td class="num">{measure}</td><td>{decision}</td></tr>"#,
                url_part(&f.id),
                esc(&f.id),
                esc(&f.title),
                state_class(state),
                state_label(state),
                esc(&f.risk),
            );
        }
        body.push_str("</tbody></table></div>");
    }
    body.push_str(&result_messages(result));
    body.push_str(NOTICE);
    Some(page(
        &format!("Temuan {}", feature_label(feature)),
        &format!(
            "SESI ▸ {} ▸ {}",
            esc(&report.scan_id),
            feature_label(feature)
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

fn performance_cell(f: &Finding) -> String {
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
        parts.push(format!("RAM terpakai {:.0}% {}", used * 100.0, meter(used)));
    }
    if parts.is_empty() {
        "tidak diketahui".into()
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

fn result_messages(result: &FeatureResult) -> String {
    let mut out = String::new();
    for (title, items) in [
        ("Galat", &result.errors),
        ("Peringatan", &result.warnings),
        ("Pengamatan", &result.observations),
    ] {
        if !items.is_empty() {
            let _ = write!(
                out,
                r#"<section class="panel"><h2>{title}</h2>{}</section>"#,
                bullets(items)
            );
        }
    }
    out
}

/// `/s/{id}/d/{finding}`: one finding with its evidence and decision panel.
/// With a [`ReviewForm`], an active session offers Go's four review decisions.
pub fn finding_page(
    report: &Report,
    review: &ReviewState,
    finding_id: &str,
    form: Option<ReviewForm<'_>>,
) -> Option<String> {
    let f = report.finding(finding_id)?;
    let mut body = format!(
        r#"<h1><span class="prompt">&gt;</span> {} <span class="id">{}</span></h1>
<p class="meta">{} · risiko {} · keyakinan {} · rekomendasi {}</p>
<div class="cols">
<section class="panel"><h2>Bukti</h2><dl><dt>Alasan ditandai</dt><dd>{}</dd></dl>{}"#,
        esc(&f.title),
        esc(&f.id),
        feature_label(&f.feature),
        esc(&f.risk),
        esc(&f.confidence),
        esc(&f.recommendation),
        esc(&f.why_flagged),
        bullets(&f.evidence),
    );
    if !f.paths.is_empty() {
        body.push_str("<h3>Jalur</h3><ul class=\"paths\">");
        for p in &f.paths {
            let _ = write!(body, "<li><code>{}</code></li>", esc(p));
        }
        body.push_str("</ul>");
    }
    body.push_str(&details(f));
    let _ = write!(
        body,
        r#"<h3>Batasan</h3>{}<dl><dt>Kemungkinan akibat</dt><dd>{}</dd><dt>Pemeriksaan manual</dt><dd>{}</dd></dl></section>"#,
        bullets(&f.limitations),
        esc(&f.possible_consequences),
        esc(&f.manual_inspection),
    );

    body.push_str(r#"<section class="panel decision"><h2>Persiapan keputusan</h2>"#);
    match &f.decision {
        Some(d) => {
            let _ = write!(
                body,
                r#"<p><span class="pill {}">{}</span> saran: <b>{}</b> · jenis: {}</p>"#,
                state_class(&d.state),
                state_label(&d.state),
                esc(&d.suggested_choice),
                esc(&d.action_type),
            );
            for (title, items) in [
                ("Alasan", &d.reasons),
                ("Bukti yang belum ada", &d.missing_evidence),
                ("Penghalang tindakan", &d.action_blockers),
                ("Pertanyaan untuk Anda", &d.questions),
                ("Langkah berikutnya", &d.next_steps),
            ] {
                if !items.is_empty() {
                    let _ = write!(body, "<h3>{title}</h3>{}", bullets(items));
                }
            }
        }
        None => body.push_str("<p>Tidak ada persiapan keputusan di laporan ini.</p>"),
    }
    let recorded = review.decisions.get(&f.id);
    body.push_str(r#"<h3 id="keputusan">Pilihan tercatat</h3>"#);
    if form.is_some_and(|form| form.saved) {
        body.push_str(
            r#"<p class="ok" role="status">Keputusan tersimpan. Tidak ada file yang diubah.</p>"#,
        );
    }
    match recorded {
        Some(d) => {
            let _ = write!(
                body,
                r#"<p><b>{}</b> · {}</p>{}"#,
                review_label(&d.decision),
                esc(&d.updated_at.to_rfc3339_utc()),
                if d.note.is_empty() {
                    String::new()
                } else {
                    format!("<blockquote>{}</blockquote>", esc(&d.note))
                },
            );
        }
        None => body.push_str(r#"<p class="dim">Belum ada.</p>"#),
    }
    match form {
        _ if review.status == "CANCELLED" => body.push_str(
            r#"<p class="dim">Sesi review ini sudah ditutup; keputusan tidak bisa diubah lagi.</p>"#,
        ),
        Some(form) => body.push_str(&review_form(report, f, recorded, form.token)),
        None => body.push_str(
            r#"<p class="dim">Catat dengan <code>agent-doctor review</code>.</p>"#,
        ),
    }
    body.push_str(
        r#"<p class="notice">Saran ini bukan persetujuan. Keputusan di sini hanya dicatat di sesi; tidak ada file yang dihapus atau dipindahkan. Tindakan nanti butuh rencana dengan target pasti dan konfirmasimu sendiri.</p></section></div>"#,
    );
    if let Some(form) = form
        && let Some(plan_token) = form.plan_token
        && review.status != "CANCELLED"
    {
        body.push_str(&plan_form(report, f, form.token, plan_token));
    }
    Some(page(
        &format!("{} {}", esc(&f.id), esc(&f.title)),
        &format!("SESI ▸ {} ▸ {}", esc(&report.scan_id), esc(&f.id)),
        &Nav {
            report: Some(report),
            active: &f.feature,
            refresh: None,
        },
        &body,
    ))
}

fn review_form(
    report: &Report,
    f: &Finding,
    recorded: Option<&ad_model::ReviewDecision>,
    token: &str,
) -> String {
    let mut radios = String::new();
    for (key, label, meaning) in CHOICES {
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
<label for="note">Catatan <span class="dim">(opsional, maks. 8192 byte)</span></label>
<textarea id="note" name="note" rows="3" maxlength="8192" spellcheck="false">{}</textarea>
<p><button class="btn" type="submit">Simpan keputusan</button></p>
</form>"#,
        url_part(&report.scan_id),
        url_part(&f.id),
        esc(token),
        if recorded.is_some() {
            "Ubah keputusanmu"
        } else {
            "Keputusanmu"
        },
        esc(recorded.map_or("", |d| d.note.as_str())),
    )
}

/// Choices for a plan. Files are sent as positions in the saved finding, so the
/// form cannot name any other path, and none is chosen in advance.
fn plan_form(report: &Report, f: &Finding, token: &str, plan_token: &str) -> String {
    const HEAD: &str = r#"<section class="panel" id="rencana"><h2>Rencana pindah ke Trash</h2>"#;
    if f.application.is_some() {
        return format!(
            r#"{HEAD}<p class="dim">Rencana untuk aplikasi belum ada di tampilan ini.</p></section>"#
        );
    }
    if f.decision.as_ref().is_some_and(|d| d.state == "BLOCKED") {
        return format!(
            r#"{HEAD}<p class="dim">Temuan ini diblokir, jadi tidak bisa dibuatkan rencana. Lihat bagian Penghalang tindakan di atas.</p></section>"#
        );
    }
    let mut choices = String::new();
    if let Some(d) = &f.duplicate {
        for (name, legend) in [
            ("target", "Salinan yang dipindah"),
            ("keep", "Salinan yang tetap disimpan"),
        ] {
            let _ = write!(choices, "<fieldset><legend>{legend}</legend>");
            for (i, member) in d.members.iter().enumerate() {
                let hint = if name == "keep" && member.path == d.suggested_retain {
                    r#" <span class="dim">(usulan dipertahankan)</span>"#
                } else {
                    ""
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
        r#"{HEAD}
<form class="form" method="post" action="/s/{}/d/{}/plan">
<input type="hidden" name="token" value="{}">
<input type="hidden" name="plan_token" value="{}">
{choices}
<label class="check"><input type="checkbox" name="backup" value="yes" required><span>Aku sudah cek cadangannya dan file ini memang tidak perlu disimpan.</span></label>
<p><button class="btn" type="submit">Buat rencana</button></p>
</form>
<p class="notice">Membuat rencana hanya membaca file ini dan menyimpan catatan pribadi. Tidak ada file yang dipindahkan sebelum kamu menyetujui rencananya di halaman berikutnya.</p></section>"#,
        url_part(&report.scan_id),
        url_part(&f.id),
        esc(token),
        esc(plan_token),
    )
}

fn fingerprint_rows(title: &str, f: &Fingerprint) -> String {
    format!(
        r#"<h3>{title}</h3><dl><dt>Jalur persis</dt><dd><code>{}</code></dd><dt>Ukuran logis</dt><dd>{} ({} byte)</dd><dt>Diubah</dt><dd>{}</dd><dt>Identitas</dt><dd><code>{}</code></dd><dt>SHA-256 isi</dt><dd><code class="digest">{}</code></dd></dl>"#,
        esc(&f.path),
        bytes(f.logical_bytes),
        f.logical_bytes,
        esc(&f.modified.to_rfc3339_utc()),
        esc(&f.identity),
        esc(&f.sha256),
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

fn approval_form(plan: &Plan, token: &str, approve_token: &str) -> String {
    format!(
        r#"<section class="panel" id="setujui"><h2>Setujui rencana ini</h2>
<form class="form" method="post" action="/plans/{}/apply">
<input type="hidden" name="token" value="{}">
<input type="hidden" name="approve_token" value="{}">
<p>File yang dipindah: <code>{}</code></p>
<label class="check"><input type="checkbox" name="backup" value="yes" required><span>Aku sudah baca rencana ini dan sudah cek cadangannya.</span></label>
<label for="code">Ketik 8 karakter pertama hash rencana: <code>{}</code></label>
<input type="text" id="code" name="code" required maxlength="16" autocomplete="off" autocapitalize="none" spellcheck="false">
<p><button class="btn" type="submit">Pindahkan ke Trash</button></p>
</form>
<p class="notice">Filenya diperiksa sekali lagi sebelum dipindah. Satu rencana hanya bisa dijalankan sekali, dan tidak ada yang dihapus permanen.</p></section>"#,
        url_part(&plan.id),
        esc(token),
        esc(approve_token),
        esc(&plan.target.path),
        esc(approval_code(plan)),
    )
}

const INSPECT: &str =
    "Periksa lokasi asal dan Trash dulu. Jangan diulang sebelum jelas filenya ada di mana.";

/// The journal entry in plain words, then as recorded.
fn outcome_panel(o: &ActionOutcome) -> String {
    let (class, label, meaning) = match o.status.as_str() {
        "COMPLETED" => (
            "st-review",
            "SELESAI",
            "Sudah dipindahkan ke Trash. Untuk memulihkan, pindahkan lagi dari Trash ke lokasi asal. Jangan kosongkan Trash sebelum kamu yakin.".to_owned(),
        ),
        "NOT_DISPATCHED" => (
            "st-blocked",
            "TIDAK DIJALANKAN",
            "Tidak ada file yang dipindahkan. Buat rencana baru kalau masih perlu.".to_owned(),
        ),
        "STARTED" => (
            "st-observe",
            "HASIL BELUM TERCATAT",
            format!("Pemindahan sudah dimulai, tapi hasilnya belum tercatat. Kalau baru saja dimulai, muat ulang halaman ini. Kalau tetap begini: {INSPECT}"),
        ),
        _ => (
            "st-observe",
            "HASIL TIDAK PASTI",
            format!("Pemindahan sudah dicoba, tapi hasilnya tidak bisa dipastikan. {INSPECT}"),
        ),
    };
    let finished = if o.status == "STARTED" {
        "belum tercatat".to_owned()
    } else {
        esc(&o.finished.to_rfc3339_utc())
    };
    // The recorded counts start at zero, which says nothing about an unclear result.
    let settled = matches!(o.status.as_str(), "COMPLETED" | "NOT_DISPATCHED");
    let moved = |count: i64| known(settled.then_some(count));
    let location = if o.trash_location.is_empty() {
        "tidak tercatat".to_owned()
    } else {
        format!("<code>{}</code>", esc(&o.trash_location))
    };
    format!(
        r#"<section class="panel" id="hasil" role="status"><h2>Hasil</h2><p><span class="pill {class}">{label}</span></p><p>{meaning}</p>
<dl><dt>Lokasi asal</dt><dd><code>{}</code></dd><dt>Lokasi di Trash</dt><dd>{location}</dd><dt>Status jurnal</dt><dd>{}</dd><dt>Dimulai</dt><dd>{}</dd><dt>Selesai</dt><dd>{finished}</dd><dt>File dipindahkan</dt><dd>{}</dd><dt>Aplikasi dipindahkan</dt><dd>{}</dd><dt>Dihapus permanen</dt><dd>{}</dd><dt>Catatan</dt><dd>{}</dd></dl></section>"#,
        esc(&o.target),
        esc(&o.status),
        esc(&o.started.to_rfc3339_utc()),
        moved(o.files_trashed),
        moved(o.app_bundles_trashed),
        o.permanent_deletions,
        esc(&o.message),
    )
}

/// `/plans/{id}`: everything the approval hash covers, and the result once the
/// plan was attempted. `problem` says why the last request did nothing more.
pub fn plan_page(plan: &Plan, state: &PlanState<'_>, problem: Option<&str>) -> String {
    const UNTOUCHED: &str = r#"<p class="ok" role="status">Belum ada file yang dipindahkan.</p>"#;
    let status = match state {
        PlanState::Ready { .. } | PlanState::CliOnly => format!(
            r#"{UNTOUCHED}<p><span class="pill st-review">BERLAKU</span> sampai {}</p>"#,
            esc(&plan.expires.to_rfc3339_utc())
        ),
        PlanState::Expired => format!(
            r#"{UNTOUCHED}<p><span class="pill st-blocked">KEDALUWARSA</span> buat rencana baru kalau masih perlu</p>"#
        ),
        PlanState::Unsettled => format!(
            r#"<p>Belum ada hasil yang tercatat. Kalau kamu baru saja menyetujuinya, <a href="/plans/{}">muat ulang halaman ini</a> sebentar lagi. Kalau tetap begini: {INSPECT}</p>"#,
            url_part(&plan.id)
        ),
        PlanState::Attempted(outcome) => outcome_panel(outcome),
        PlanState::Unreadable(why) => format!(
            r#"<section class="panel alert" role="alert"><p>Jurnal rencana ini tidak bisa dibaca, jadi hasilnya tidak diketahui. Periksa lokasi asal dan Trash, dan jangan diulang. {}</p></section>"#,
            esc(why)
        ),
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
        } => approval_form(plan, token, approve_token),
        PlanState::CliOnly => {
            r#"<p class="notice">Rencana untuk aplikasi hanya bisa dijalankan lewat CLI.</p>"#
                .to_owned()
        }
        _ => String::new(),
    };
    let action = match plan.action.as_str() {
        "TRASH_FILE" => "Pindahkan satu file ke Trash".to_owned(),
        "UNINSTALL_APP_BUNDLE" => "Pindahkan satu bundel aplikasi ke Trash".to_owned(),
        other => esc(other),
    };
    let back = format!(
        "/s/{}/d/{}",
        url_part(&plan.scan_id),
        url_part(&plan.finding_id)
    );
    let mut body = format!(
        r#"<h1><span class="prompt">&gt;</span> RENCANA <span class="id">{}</span></h1>
{problem}{status}
<div class="cols">
<section class="panel"><h2>Isi rencana</h2><p><b>{action}</b></p>{}"#,
        esc(&plan.id),
        fingerprint_rows("File yang dipindah", &plan.target),
    );
    if let Some(retain) = &plan.retain {
        body.push_str(&fingerprint_rows("Salinan yang tetap disimpan", retain));
    }
    let _ = write!(
        body,
        r#"</section>
<section class="panel"><h2>Yang perlu kamu baca</h2><h3>Akibat</h3>{}<h3>Cara memulihkan</h3><p>{}</p>
<h3>Asal</h3><dl><dt>Pindaian</dt><dd>{}</dd><dt>Temuan</dt><dd><a href="{back}">{}</a></dd><dt>Folder yang disetujui</dt><dd><code>{}</code></dd><dt>Dibuat</dt><dd>{}</dd><dt>Cadangan sudah dicek</dt><dd>{}</dd><dt>Batas baca</dt><dd>{}</dd></dl>
<h3>Hash rencana</h3><p><code class="digest">{}</code></p><p class="dim">Hash ini mewakili seluruh isi rencana. Kalau satu bagian saja berubah, hash-nya tidak cocok lagi.</p></section></div>
{last}
<p><a href="{back}">Kembali ke temuan</a></p>"#,
        bullets(&plan.consequences),
        esc(&plan.recovery),
        esc(&plan.scan_id),
        esc(&plan.finding_id),
        esc(&plan.approved_root),
        esc(&plan.created.to_rfc3339_utc()),
        yes_no(Some(plan.backup_reviewed)),
        bytes(plan.max_read_bytes),
        esc(&plan.approval_hash),
    );
    page(
        &format!("Rencana {}", esc(&plan.id)),
        &format!("RENCANA ▸ {}", esc(&plan.id)),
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

fn yes_no(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "ya",
        Some(false) => "tidak",
        None => "tidak diketahui",
    }
}

fn file_rows(file: &File) -> String {
    format!(
        r#"<dt>Jalur</dt><dd><code>{}</code></dd><dt>Ukuran</dt><dd>{}</dd><dt>Diubah</dt><dd>{}</dd>
<dt>Hardlink</dt><dd>{}</dd><dt>Symlink</dt><dd>{}</dd><dt>Cloud</dt><dd>{}</dd>"#,
        esc(&file.path),
        bytes(file.size),
        esc(&file.modified.to_rfc3339_utc()),
        yes_no(file.hardlink),
        yes_no(Some(file.symlink)),
        yes_no(Some(file.cloud)),
    )
}

fn details(f: &Finding) -> String {
    let mut out = String::new();
    if let Some(j) = &f.junk {
        let _ = write!(
            out,
            "<h3>Berkas</h3><dl>{}<dt>Kategori</dt><dd>{}</dd><dt>Status tinjauan</dt><dd>{}</dd><dt>Cadangan</dt><dd>{}</dd></dl>",
            file_rows(&j.file),
            esc(&j.category),
            esc(&j.review_status),
            yes_no(Some(j.backup)),
        );
    }
    if let Some(d) = &f.duplicate {
        let _ = write!(
            out,
            r#"<h3>Salinan</h3><p>{} · {} · <code class="digest">{}</code></p><p>Usulan dipertahankan (netral): <code>{}</code> — {}</p>"#,
            esc(&d.match_type),
            esc(&d.hash_algorithm),
            esc(&d.digest),
            esc(&d.suggested_retain),
            esc(&d.retain_reason),
        );
        for (i, member) in d.members.iter().enumerate() {
            let _ = write!(
                out,
                "<h4>Salinan {}</h4><dl>{}</dl>",
                i + 1,
                file_rows(member)
            );
        }
    }
    if let Some(a) = &f.application {
        let _ = write!(
            out,
            "<h3>Aplikasi</h3><dl><dt>Nama</dt><dd>{} {}</dd><dt>Lokasi</dt><dd><code>{}</code></dd><dt>Ukuran</dt><dd>{} ({}; {})</dd><dt>Terakhir dipakai</dt><dd>{} — {}</dd><dt>Sedang berjalan</dt><dd>{}</dd><dt>Cara copot</dt><dd>{}</dd></dl>",
            esc(&a.name),
            a.version.as_deref().map(esc).unwrap_or_default(),
            a.location
                .as_deref()
                .map_or_else(|| "tidak diketahui".into(), esc),
            a.install_size_bytes
                .map_or_else(|| "tidak diketahui".into(), bytes),
            esc(&a.size_method),
            esc(&a.size_status),
            a.last_usage
                .map_or_else(|| "tidak diketahui".into(), |t| esc(&t.to_rfc3339_utc())),
            esc(&a.usage_provenance),
            yes_no(a.running),
            esc(&a.uninstall_method),
        );
    }
    if let Some(p) = &f.performance {
        let _ = write!(
            out,
            "<h3>Sumber daya</h3><dl><dt>Proses</dt><dd>{} (PID {})</dd><dt>CPU</dt><dd>{} — {}</dd><dt>RSS</dt><dd>{}</dd><dt>Memori tersedia</dt><dd>{}</dd><dt>Tekanan memori</dt><dd>{}</dd><dt>Lama pengamatan</dt><dd>{:.1} detik</dd></dl>",
            p.process_name.as_deref().map_or_else(|| "—".into(), esc),
            known(p.pid),
            p.cpu_percent
                .map_or_else(|| "tidak diketahui".into(), |c| format!("{c:.1}%")),
            esc(&p.cpu_semantics),
            p.rss_bytes.map_or_else(|| "tidak diketahui".into(), bytes),
            p.memory_available_bytes
                .map_or_else(|| "tidak diketahui".into(), bytes),
            p.memory_pressure_level
                .as_deref()
                .map_or_else(|| esc(&p.memory_pressure_reason), esc),
            p.observation_seconds,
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
pub fn scan_page(form: &ScanForm, quick: &[QuickRoot], token: &str, error: Option<&str>) -> String {
    let mut body = String::from(r#"<h1><span class="prompt">&gt;</span> PINDAI PERANGKAT</h1>"#);
    if let Some(error) = error {
        let _ = write!(
            body,
            r#"<section class="panel alert" role="alert"><p><b>Belum bisa dipindai:</b> {}</p></section>"#,
            esc(error)
        );
    }
    let mut features = String::new();
    for (key, label) in FEATURES {
        let hint = match key {
            "junk" => "file sementara, cache, unduhan setengah jadi; perlu folder",
            "duplicates" => "isi file persis sama, dicek SHA-256; perlu folder",
            "applications" => "ukuran, versi, dan kapan terakhir dibuka",
            _ => "CPU, memori, disk, dan item startup; diukur sekitar 3 detik",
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
        format!(r#"<p class="chips" aria-label="Folder umum">{chips}</p>"#)
    };
    let _ = write!(
        body,
        r#"<form class="panel form" method="post" action="/scan">
<input type="hidden" name="token" value="{token}">
<label for="root">Folder yang dipindai <span class="dim">(path lengkap; kosongkan kalau cuma cek Aplikasi atau Performa)</span></label>
<input id="root" name="root" type="text" value="{root}" placeholder="/Users/nama/Downloads" autocomplete="off" spellcheck="false">
{quick_html}
<fieldset><legend>Yang dicari</legend>
{features}</fieldset>
<details><summary>Batas pindaian</summary>
<div class="limits">
<label for="max_files">Maks. entri</label><input id="max_files" name="max_files" type="number" min="1" max="100000" value="{files}">
<label for="max_depth">Maks. kedalaman folder</label><input id="max_depth" name="max_depth" type="number" min="0" max="64" value="{depth}">
<label for="max_mib">Maks. baca untuk hash (MiB)</label><input id="max_mib" name="max_mib" type="number" min="0" max="65536" value="{mib}">
<label for="timeout_secs">Batas waktu (detik)</label><input id="timeout_secs" name="timeout_secs" type="number" min="1" max="600" value="{timeout}">
</div></details>
<p><button class="btn" type="submit">Mulai pindai</button></p>
</form>
<p class="notice">Sampah dan Duplikat hanya membaca folder yang kamu pilih, tidak mengikuti link, dan melewati folder sistem, cloud, serta yang dilindungi. Aplikasi dan Performa membaca info aplikasi dan proses di perangkat ini, tanpa membuka isi file pribadi atau menghentikan apa pun. Hasilnya disimpan sebagai sesi pribadi di perangkat ini. Tidak ada file yang dihapus atau dipindahkan.</p>"#,
        token = esc(token),
        root = esc(&form.root),
        files = esc(&form.max_files),
        depth = esc(&form.max_depth),
        mib = esc(&form.max_mib),
        timeout = esc(&form.timeout_secs),
    );
    page(
        "Pindai",
        "PINDAI",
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
pub fn scan_running_page(progress: &ScanProgress, token: &str) -> String {
    let features: Vec<String> = progress.features.iter().map(|f| feature_label(f)).collect();
    let roots: Vec<String> = progress
        .roots
        .iter()
        .map(|r| format!("<code>{}</code>", esc(r)))
        .collect();
    let state = if progress.cancelling {
        "Menghentikan… hasil sejauh ini tetap disimpan sebagai pindaian sebagian."
    } else {
        "Sedang memindai. Halaman ini memperbarui diri tiap 2 detik."
    };
    let cancel = if progress.cancelling {
        String::new()
    } else {
        format!(
            r#"<form method="post" action="/scan/cancel"><input type="hidden" name="token" value="{}"><button class="btn ghost" type="submit">Hentikan pindaian</button></form>"#,
            esc(token)
        )
    };
    let body = format!(
        r#"<h1><span class="prompt">&gt;</span> MEMINDAI<span class="cursor" aria-hidden="true">_</span></h1>
<section class="panel" aria-live="polite"><p>{state}</p>
<dl>{roots}<dt>Fitur</dt><dd>{features}</dd><dt>Berjalan</dt><dd>{elapsed} dtk dari batas {timeout} dtk</dd></dl>
{cancel}</section>
<p class="notice">Pindaian hanya membaca. Kalau server dihentikan sekarang, tidak ada sesi setengah jadi yang tersimpan.</p>"#,
        roots = if roots.is_empty() {
            String::new()
        } else {
            format!("<dt>Folder</dt><dd>{}</dd>", roots.join("<br>"))
        },
        features = features.join(", "),
        elapsed = progress.elapsed_secs,
        timeout = progress.timeout_secs,
    );
    page(
        "Memindai",
        "PINDAI",
        &Nav {
            report: None,
            active: "",
            refresh: Some(2),
        },
        &body,
    )
}

/// `/scan/status` after a scan that could not be saved.
pub fn scan_failed_page(message: &str) -> String {
    let body = format!(
        r#"<h1><span class="prompt">&gt;</span> PINDAIAN GAGAL</h1><section class="panel alert" role="alert"><p>{}</p><p><a href="/scan">Coba lagi</a> · <a href="/">Daftar sesi</a></p></section>"#,
        esc(message)
    );
    page(
        "Pindaian gagal",
        "PINDAI",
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
pub fn error_page(title: &str, message: &str) -> String {
    let body = format!(
        r#"<h1><span class="prompt">&gt;</span> {}</h1><section class="panel"><p>{}</p><p><a href="/">Kembali ke daftar sesi</a></p></section>"#,
        esc(title),
        esc(message)
    );
    page(
        &esc(title),
        "GALAT",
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
