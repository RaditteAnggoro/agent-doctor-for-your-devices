//! Server-rendered UI in the retro phosphor look: HTML built in Rust, no JavaScript.
//!
//! One path (ADR 0009): choose a folder, see what was found, tick files or take
//! all of them, confirm once, done. Pages show names, places and sizes; IDs,
//! hashes and evidence are in the full report, one link away.
//!
//! Pure functions from model values to HTML strings; no I/O. `ad-server` calls
//! them and serves `static/app.css`. Report values are untrusted and always pass
//! through [`html::esc`]. Forms are plain `POST` forms with the server's form
//! token. Every page function takes the display language first; both languages sit
//! side by side in this file.

mod choice;
mod html;

use std::collections::HashSet;
use std::fmt::Write;

use ad_lang::Lang;
use ad_model::{FeatureResult, Finding, Report, Timestamp};
use html::{attr, bytes, esc, say, url_part};

pub use choice::{Choices, Group, Item, MAX_FILES, State, Target};

/// One saved scan in the list of earlier scans. Unreadable ones carry `error`.
#[derive(Debug, Clone, Default)]
pub struct Earlier {
    pub id: String,
    pub when: Timestamp,
    pub roots: Vec<String>,
    pub features: Vec<String>,
    pub error: Option<String>,
}

/// A suggested folder: label and absolute path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickRoot {
    pub label: String,
    pub path: String,
}

/// Earlier scans shown on the start page.
const EARLIER: usize = 8;
/// Rows of the process list.
const PROCESSES: usize = 10;

fn page(lang: Lang, title: &str, refresh: bool, body: &str) -> String {
    let refresh = if refresh {
        r#"<meta http-equiv="refresh" content="2">"#
    } else {
        ""
    };
    let mut languages = String::new();
    for (to, name) in [(Lang::En, "English"), (Lang::Id, "Indonesia")] {
        let current = if to == lang {
            r#" aria-current="true""#
        } else {
            ""
        };
        let to = to.code();
        let _ = write!(
            languages,
            r#"<a href="?lang={to}" lang="{to}" hreflang="{to}"{current}>{name}</a>"#
        );
    }
    format!(
        r##"<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="utf-8">{refresh}
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<title>{title} · Agent Doctor</title>
<link rel="stylesheet" href="/assets/app.css">
</head>
<body>
<a class="skip" href="#main">{skip}</a>
<header class="bar"><a class="brand" href="/">AGENT&nbsp;DOCTOR</a><nav class="langs" aria-label="{language}">{languages}</nav></header>
<main id="main">
{body}
</main>
</body>
</html>
"##,
        lang = lang.code(),
        title = esc(title),
        skip = lang.pick("Skip to content", "Langsung ke isi"),
        language = lang.pick("Language", "Bahasa"),
    )
}

fn token_field(token: &str) -> String {
    format!(
        r#"<input type="hidden" name="token" value="{}">"#,
        esc(token)
    )
}

fn alert(text: &str) -> String {
    format!(r#"<p class="alert" role="alert">{text}</p>"#)
}

/// `3 files`, `1 file`.
fn files(lang: Lang, n: usize) -> String {
    match (lang, n) {
        (Lang::En, 1) => "1 file".into(),
        (Lang::En, n) => format!("{n} files"),
        (Lang::Id, n) => format!("{n} file"),
    }
}

/// How long ago, in the largest fitting unit.
fn ago(lang: Lang, then: &Timestamp, now: &Timestamp) -> String {
    const MINUTE: i64 = 60;
    const HOUR: i64 = 60 * MINUTE;
    const DAY: i64 = 24 * HOUR;
    let secs = now.nanos_since(then) / 1_000_000_000;
    let (n, en, id) = match secs {
        ..MINUTE => return lang.pick("just now", "baru saja").into(),
        MINUTE..HOUR => (secs / MINUTE, "minute", "menit"),
        HOUR..DAY => (secs / HOUR, "hour", "jam"),
        _ if secs < 60 * DAY => (secs / DAY, "day", "hari"),
        _ if secs < 730 * DAY => (secs / (30 * DAY), "month", "bulan"),
        _ => (secs / (365 * DAY), "year", "tahun"),
    };
    match lang {
        Lang::En => format!("{n} {en}{} ago", if n == 1 { "" } else { "s" }),
        Lang::Id => format!("{n} {id} lalu"),
    }
}

/// The last part of a path.
fn name(path: &str) -> &str {
    path.rsplit(['/', '\\'])
        .find(|part| !part.is_empty())
        .unwrap_or(path)
}

/// The folder of a file, counted from the scanned folder.
fn place(path: &str, roots: &[String]) -> String {
    let folder = path
        .rfind(['/', '\\'])
        .map_or("", |at| path.get(..at).unwrap_or_default());
    roots
        .iter()
        .find_map(|root| {
            let rest = folder.strip_prefix(root.as_str())?;
            (rest.is_empty() || rest.starts_with(['/', '\\']))
                .then(|| format!("{}{rest}", name(root)))
        })
        .unwrap_or_else(|| folder.to_owned())
}

fn feature_label(lang: Lang, feature: &str) -> &'static str {
    match feature {
        "junk" => lang.pick("old files", "file lama"),
        "duplicates" => lang.pick("duplicates", "duplikat"),
        "applications" => lang.pick("apps", "aplikasi"),
        "performance" => lang.pick("performance", "performa"),
        _ => "",
    }
}

/// What a scan looked at: its folders, or else its checks.
fn subject(lang: Lang, roots: &[String], features: &[String]) -> String {
    if roots.is_empty() {
        let labels: Vec<_> = features.iter().map(|f| feature_label(lang, f)).collect();
        capitalize(&labels.join(", "))
    } else {
        let names: Vec<_> = roots.iter().map(|root| name(root)).collect();
        names.join(", ")
    }
}

fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

/// Files whose last move has no certain result.
fn unsure(lang: Lang, paths: &[&str]) -> String {
    if paths.is_empty() {
        return String::new();
    }
    let mut out = alert(lang.pick(
        "It is not certain whether these files moved to the Trash. Look in their folder and in the Trash. To try again, scan the folder again.",
        "Belum pasti file ini sudah pindah ke Trash atau belum. Cek foldernya dan Trash. Kalau mau mencoba lagi, pindai lagi foldernya.",
    ));
    out.push_str(r#"<ul class="plain">"#);
    for path in paths {
        let _ = write!(out, "<li>{}</li>", esc(path));
    }
    out.push_str("</ul>");
    out
}

/// What the start page shows.
#[derive(Debug, Clone, Copy, Default)]
pub struct Home<'a> {
    pub quick: &'a [QuickRoot],
    /// Newest first.
    pub earlier: &'a [Earlier],
    /// The folder typed before, when that scan was refused, and why.
    pub root: &'a str,
    pub error: Option<&'a str>,
    /// Paths of recent moves without a certain result.
    pub unsure: &'a [&'a str],
}

/// `/`: choose what to look at. One press starts a read-only scan.
pub fn home_page(lang: Lang, home: &Home<'_>, now: &Timestamp, token: &str) -> String {
    let token = token_field(token);
    let mut body = format!(
        r#"<h1>{}</h1><p class="lead">{}</p>"#,
        lang.pick("What should we clean up?", "Mau bersihkan yang mana?"),
        lang.pick(
            "Finds old leftovers and duplicate files. Nothing is deleted until you say so.",
            "Mencari sisa file lama dan file dobel. Tidak ada yang dihapus sebelum kamu setuju."
        )
    );
    if let Some(error) = home.error {
        body.push_str(&alert(&say(lang, error)));
    }
    body.push_str(&unsure(lang, home.unsure));
    if !home.quick.is_empty() {
        let _ = write!(
            body,
            r#"<form class="quick" method="post" action="/scan">{token}"#
        );
        for q in home.quick {
            let _ = write!(
                body,
                r#"<button class="card" name="root" value="{}">{}</button>"#,
                attr(&q.path),
                esc(&q.label)
            );
        }
        body.push_str("</form>");
    }
    let _ = write!(
        body,
        r#"<div class="split"><div><form class="other" method="post" action="/scan">{token}<label for="root">{other}</label>
<div class="row"><input id="root" name="root" type="text" value="{root}" placeholder="/Users/{who}/Movies" required autocomplete="off" autocapitalize="none" spellcheck="false"><button class="btn">{scan}</button></div></form>
<form class="also" method="post" action="/scan">{token}<span>{check}</span><button class="link" name="feature" value="applications">{apps}</button><button class="link" name="feature" value="performance">{speed}</button></form></div>"#,
        other = lang.pick("Another folder", "Folder lain"),
        root = attr(home.root),
        who = lang.pick("name", "nama"),
        scan = lang.pick("Scan", "Pindai"),
        check = lang.pick("Or check:", "Atau cek:"),
        apps = lang.pick("Big and unused apps", "Aplikasi besar dan jarang dipakai"),
        speed = lang.pick("Why is it slow?", "Kenapa lambat?"),
    );
    let readable = || home.earlier.iter().filter(|e| e.error.is_none());
    if readable().next().is_some() {
        let _ = write!(
            body,
            r#"<section class="earlier"><h2>{}</h2><ul>"#,
            lang.pick("Earlier scans", "Pindaian sebelumnya")
        );
        // Only the newest scan of the same folders or checks.
        let mut seen = HashSet::new();
        let newest = readable().filter(|e| seen.insert((&e.roots, &e.features)));
        for e in newest.take(EARLIER) {
            let _ = write!(
                body,
                r#"<li><a href="/s/{}">{}</a> <span class="dim">{}</span></li>"#,
                url_part(&e.id),
                esc(&subject(lang, &e.roots, &e.features)),
                ago(lang, &e.when, now)
            );
        }
        body.push_str("</ul></section>");
    }
    body.push_str("</div>");
    let broken = home.earlier.iter().filter(|e| e.error.is_some()).count();
    if broken > 0 {
        let _ = write!(
            body,
            r#"<p class="dim">{}</p>"#,
            match lang {
                Lang::En => format!("Saved scans that cannot be read: {broken}"),
                Lang::Id => format!("Pindaian tersimpan yang tidak bisa dibaca: {broken}"),
            }
        );
    }
    page(lang, lang.pick("Start", "Mulai"), false, &body)
}

/// Something that takes a while.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Work {
    Scanning { subject: Vec<String>, secs: u64 },
    Checking { done: usize, total: usize },
    Moving { done: usize, total: usize },
}

/// Shown while something runs: reloads itself every two seconds, long enough to
/// press Stop between reloads, and needs no script.
pub fn working_page(lang: Lang, work: &Work, stopping: bool, token: &str) -> String {
    let count = |done: usize, total: usize| match lang {
        Lang::En => format!("{done} of {total}"),
        Lang::Id => format!("{done} dari {total}"),
    };
    let (title, detail, stop) = match work {
        Work::Scanning { subject, secs } => (
            lang.pick("Looking around", "Sedang mencari"),
            match lang {
                Lang::En => format!("{} · {secs} s", subject.join(", ")),
                Lang::Id => format!("{} · {secs} detik", subject.join(", ")),
            },
            "/scan/cancel",
        ),
        Work::Checking { done, total } => (
            lang.pick("Checking the files", "Memeriksa file"),
            count(*done, *total),
            "/clean/stop",
        ),
        Work::Moving { done, total } => (
            lang.pick("Moving to the Trash", "Memindahkan ke Trash"),
            count(*done, *total),
            "/clean/stop",
        ),
    };
    let meter = match work {
        Work::Checking { done, total } | Work::Moving { done, total } if *total > 0 => {
            format!(r#"<progress max="{total}" value="{done}" aria-label="{title}"></progress>"#)
        }
        _ => String::new(),
    };
    let last = if stopping {
        format!(
            r#"<p class="dim">{}</p>"#,
            lang.pick("Stopping…", "Menghentikan…")
        )
    } else {
        format!(
            r#"<form method="post" action="{stop}">{}<button class="btn ghost">{}</button></form>"#,
            token_field(token),
            lang.pick("Stop", "Berhenti")
        )
    };
    let body = format!(
        r#"<section class="center"><h1>{title}<span class="cursor" aria-hidden="true">_</span></h1><p class="lead">{}</p>{meter}{last}</section>"#,
        esc(&detail)
    );
    page(lang, title, true, &body)
}

/// Whether the results page can offer deleting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offer {
    Delete,
    /// Plans need a scan of the last 24 hours and an open session.
    Old,
    /// The server was started without `--enable-actions`.
    Off,
}

/// Why the results are shown again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Note {
    NothingPicked,
    /// The picked files are not offered any more.
    Outdated,
    Expired,
}

impl Note {
    /// The query string of a redirect to the results.
    pub fn query(self) -> &'static str {
        match self {
            Self::NothingPicked => "note=none",
            Self::Outdated => "note=outdated",
            Self::Expired => "note=expired",
        }
    }

    pub fn from_query(query: &str) -> Option<Self> {
        [Self::NothingPicked, Self::Outdated, Self::Expired]
            .into_iter()
            .find(|note| query.split('&').any(|pair| pair == note.query()))
    }
}

fn kind(lang: Lang, category: &str) -> &'static str {
    match category {
        "temporary_file" => lang.pick("temporary file", "file sementara"),
        "user_cache" => lang.pick("cache", "cache"),
        "installer" => lang.pick("installer", "installer"),
        "log" => lang.pick("log", "log"),
        _ => "",
    }
}

/// One file with its place and size, and a checkbox when it can be picked.
fn row(
    lang: Lang,
    report: &Report,
    item: &Item<'_>,
    now: &Timestamp,
    offer: Offer,
    stays: bool,
) -> String {
    let mut about = vec![esc(&place(&item.file.path, &report.scope.roots))];
    let kind = kind(lang, item.category);
    if !kind.is_empty() {
        about.push(kind.into());
    }
    let when = if item.file.modified.is_zero() {
        String::new()
    } else {
        ago(lang, &item.file.modified, now)
    };
    let tag = if stays {
        format!(
            r#" <span class="tag">{}</span>"#,
            lang.pick("stays", "disimpan")
        )
    } else {
        String::new()
    };
    let text = format!(
        r#"<span class="name">{}{tag}</span><span class="about">{}</span><span class="when">{when}</span><span class="size">{}</span>"#,
        esc(name(&item.file.path)),
        about.join(" · "),
        bytes(item.file.size)
    );
    if offer == Offer::Delete {
        format!(
            r#"<li><label><input type="checkbox" name="pick" value="{}">{text}</label></li>"#,
            esc(&item.key)
        )
    } else {
        format!(r#"<li><div>{text}</div></li>"#)
    }
}

/// Column names above the first list.
fn columns(lang: Lang, offer: Offer) -> String {
    let pick = if offer == Offer::Delete {
        r#"<span class="pick"></span>"#
    } else {
        ""
    };
    format!(
        r#"<div class="columns" aria-hidden="true">{pick}<span class="name">{}</span><span class="about">{}</span><span class="when">{}</span><span class="size">{}</span></div>"#,
        lang.pick("Name", "Nama"),
        lang.pick("Where", "Tempat"),
        lang.pick("Last changed", "Terakhir diubah"),
        lang.pick("Size", "Ukuran")
    )
}

fn file_sections(
    lang: Lang,
    report: &Report,
    choices: &Choices<'_>,
    now: &Timestamp,
    offer: Offer,
) -> String {
    let mut out = columns(lang, offer);
    if !choices.junk.is_empty() {
        let _ = write!(
            out,
            r#"<section><h2>{}</h2><ul class="files">"#,
            lang.pick("Old leftovers", "Sisa file lama")
        );
        for item in &choices.junk {
            out.push_str(&row(lang, report, item, now, offer, false));
        }
        out.push_str("</ul></section>");
    }
    if !choices.groups.is_empty() {
        let _ = write!(
            out,
            r#"<section><h2>{}</h2><p class="dim">{}</p>"#,
            lang.pick("Duplicates", "File dobel"),
            lang.pick(
                "Exactly the same content. One copy always stays.",
                "Isinya persis sama. Satu salinan selalu disimpan."
            )
        );
        for group in &choices.groups {
            out.push_str(r#"<ul class="files group">"#);
            for (at, item) in group.copies.iter().enumerate() {
                out.push_str(&row(lang, report, item, now, offer, at == group.keep));
            }
            out.push_str("</ul>");
        }
        out.push_str("</section>");
    }
    out
}

/// A check that did not finish, in plain words.
fn coverage(lang: Lang, report: &Report) -> String {
    let status = |wanted: &str| {
        let mut results = report.results.iter();
        results.any(|r| r.coverage.status == wanted)
    };
    let text = if status("PERMISSION_DENIED") {
        lang.pick("This device did not allow reading that folder. On a Mac, allow your terminal app under System Settings, Privacy & Security, Files and Folders. Then scan again.", "Perangkat ini tidak mengizinkan folder itu dibaca. Di Mac, izinkan aplikasi terminalmu di Pengaturan Sistem, Privasi & Keamanan, File dan Folder. Lalu pindai lagi.")
    } else if status("UNSUPPORTED") || status("FAILED") {
        lang.pick(
            "Part of this check did not work on this device.",
            "Sebagian pemeriksaan ini tidak bisa jalan di perangkat ini.",
        )
    } else if status("CANCELLED") || status("SKIPPED") {
        lang.pick(
            "The scan was stopped early, so there may be more.",
            "Pindaian berhenti lebih awal, jadi mungkin masih ada yang lain.",
        )
    } else if status("PARTIAL") {
        lang.pick(
            "Some places could not be read, so there may be more.",
            "Ada tempat yang tidak bisa dibaca, jadi mungkin masih ada yang lain.",
        )
    } else {
        return String::new();
    };
    format!(r#"<p class="note">{}</p>"#, esc(text))
}

/// `/s/{id}`: what a scan found, with one form to delete some or all of it.
pub fn results_page(
    lang: Lang,
    report: &Report,
    choices: &Choices<'_>,
    offer: Offer,
    note: Option<Note>,
    now: &Timestamp,
    token: &str,
) -> String {
    let id = url_part(&report.scan_id);
    let scanned = |feature: &str| report.results.iter().find(|r| r.feature == feature);
    let has_files = scanned("junk").is_some() || scanned("duplicates").is_some();
    let (count, size) = choices.all();
    let title = if !has_files {
        if scanned("applications").is_some() {
            lang.pick("Your apps", "Aplikasimu").to_owned()
        } else {
            lang.pick("How this device is doing", "Kondisi perangkat ini")
                .to_owned()
        }
    } else if count == 0 {
        lang.pick("Nothing to clean up", "Tidak ada yang perlu dibersihkan")
            .to_owned()
    } else {
        match lang {
            Lang::En => format!("{} you could delete", files(lang, count)),
            Lang::Id => format!("{} bisa dihapus", files(lang, count)),
        }
    };
    let mut about = vec![
        esc(&subject(
            lang,
            &report.scope.roots,
            &report.selected_features,
        )),
        ago(lang, &report.timestamp, now),
    ];
    if count > 0 && offer != Offer::Delete {
        about.insert(0, format!("<b>{}</b>", bytes(size)));
    }
    let mut body = format!(
        r#"<h1>{title}</h1><p class="lead">{}</p>"#,
        about.join(" · ")
    );
    body.push_str(&match note {
        Some(Note::NothingPicked) => alert(lang.pick(
            "Tick at least one file first, or choose Delete all.",
            "Centang dulu minimal satu file, atau pilih Hapus semua.",
        )),
        Some(Note::Outdated) => alert(lang.pick(
            "The files you picked are gone or have to stay. This list is up to date.",
            "File yang kamu pilih sudah tidak ada atau harus tetap ada. Daftar ini sudah yang terbaru.",
        )),
        Some(Note::Expired) => alert(lang.pick(
            "That confirmation was open too long, so nothing was deleted. Choose again.",
            "Halaman konfirmasinya terlalu lama terbuka, jadi tidak ada yang dihapus. Pilih lagi.",
        )),
        None => String::new(),
    });
    body.push_str(&unsure(lang, &choices.unsure));
    body.push_str(&coverage(lang, report));
    let sections = file_sections(lang, report, choices, now, offer);
    if count > 0 {
        match offer {
            Offer::Delete => {
                let _ = write!(
                    body,
                    r#"<form class="split results" method="post" action="/s/{id}/clean">{}<div>{sections}</div>
<aside class="panel"><p class="dim">{free}</p><p class="total">{size}</p><button class="btn danger some" name="what" value="picked">{some}</button><button class="btn danger ghost" name="what" value="all">{all}</button><p class="dim">{backup}</p></aside></form>"#,
                    token_field(token),
                    free = lang.pick("You could free up", "Bisa melegakan"),
                    size = bytes(size),
                    some = lang.pick("Delete selected", "Hapus yang dipilih"),
                    all = match lang {
                        Lang::En => format!("Delete all ({count})"),
                        Lang::Id => format!("Hapus semua ({count})"),
                    },
                    backup = lang.pick(
                        "Only delete what you no longer need or have backed up.",
                        "Hapus yang sudah tidak perlu atau ada cadangannya saja."
                    ),
                );
            }
            Offer::Old => {
                body.push_str(&sections);
                body.push_str(&again(lang, report, token));
            }
            Offer::Off => {
                body.push_str(&sections);
                let _ = write!(
                    body,
                    r#"<p class="note">{} <code>agent-doctor-ui --enable-actions</code></p>"#,
                    lang.pick(
                        "To delete from this page, start the app with:",
                        "Supaya bisa menghapus dari halaman ini, jalankan aplikasinya dengan:"
                    )
                );
            }
        }
    }
    if choices.protected > 0 {
        let _ = write!(
            body,
            r#"<p class="dim">{}</p>"#,
            match lang {
                Lang::En => format!(
                    "Protected and left alone: {}",
                    files(lang, choices.protected)
                ),
                Lang::Id => format!(
                    "Dilindungi dan tidak disentuh: {}",
                    files(lang, choices.protected)
                ),
            }
        );
    }
    if choices.last > 0 {
        let _ = write!(
            body,
            r#"<p class="dim">{}</p>"#,
            match lang {
                Lang::En => format!(
                    "Kept because the other copies are gone: {}",
                    files(lang, choices.last)
                ),
                Lang::Id => format!(
                    "Disimpan karena salinan lainnya sudah tidak ada: {}",
                    files(lang, choices.last)
                ),
            }
        );
    }
    if let Some(result) = scanned("applications") {
        body.push_str(&apps(lang, result, now, has_files));
    }
    if let Some(result) = scanned("performance") {
        body.push_str(&speed(lang, result, has_files));
    }
    let _ = write!(
        body,
        r#"<p class="foot"><a href="/">{}</a> <a href="/s/{id}/report">{}</a></p>"#,
        lang.pick("Scan something else", "Pindai yang lain"),
        lang.pick("Full report", "Laporan lengkap")
    );
    page(lang, &title, false, &body)
}

/// Deleting needs a fresh scan: one button for the same folders.
fn again(lang: Lang, report: &Report, token: &str) -> String {
    let text = lang.pick(
        "This scan is too old to delete from.",
        "Pindaian ini sudah terlalu lama untuk dipakai menghapus.",
    );
    // The form takes one folder; the CLI can scan several at once.
    let [root] = report.scope.roots.as_slice() else {
        return format!(
            r#"<p class="note">{text} <a href="/">{}</a></p>"#,
            lang.pick("Scan again", "Pindai lagi")
        );
    };
    format!(
        r#"<form class="note" method="post" action="/scan">{}<p>{text}</p><button class="btn" name="root" value="{}">{}</button></form>"#,
        token_field(token),
        attr(root),
        lang.pick("Scan again", "Pindai lagi")
    )
}

fn heading(show: bool, text: &str) -> String {
    if show {
        format!("<h2>{text}</h2>")
    } else {
        String::new()
    }
}

fn unknown(lang: Lang) -> String {
    lang.pick("unknown", "tidak diketahui").into()
}

/// The user's own apps, largest first.
fn apps(lang: Lang, result: &FeatureResult, now: &Timestamp, titled: bool) -> String {
    let all = result
        .findings
        .iter()
        .filter_map(|f| f.application.as_ref());
    let mut own: Vec<_> = all
        .filter(|a| a.system_app != Some(true) && a.app_role != "HELPER")
        .collect();
    own.sort_by_key(|a| std::cmp::Reverse(a.install_size_bytes));
    let mut out = format!(
        r#"<section>{}<p class="dim">{}</p><ul class="files">"#,
        heading(titled, lang.pick("Apps", "Aplikasi")),
        lang.pick(
            "To remove one, use its own uninstaller or move it from Applications to the Trash.",
            "Untuk mencopot, pakai uninstaller bawaannya atau pindahkan dari folder Aplikasi ke Trash."
        )
    );
    for a in own {
        let used = match (&a.last_usage, lang) {
            (Some(at), Lang::En) => format!("last opened {}", ago(lang, at, now)),
            (Some(at), Lang::Id) => format!("terakhir dibuka {}", ago(lang, at, now)),
            (None, _) => lang
                .pick("last opened: unknown", "terakhir dibuka: tidak diketahui")
                .into(),
        };
        let _ = write!(
            out,
            r#"<li><div><span class="name">{}</span><span class="about">{used}</span><span class="size">{}</span></div></li>"#,
            esc(&a.name),
            a.install_size_bytes.map_or_else(|| unknown(lang), bytes)
        );
    }
    out.push_str("</ul></section>");
    out
}

fn tile(label: &str, value: &str) -> String {
    format!(r#"<div class="tile"><span class="dim">{label}</span><b>{value}</b></div>"#)
}

/// Memory, disk, the busiest processes and what starts with the device.
fn speed(lang: Lang, result: &FeatureResult, titled: bool) -> String {
    let samples = || {
        result
            .findings
            .iter()
            .filter_map(|f: &Finding| f.performance.as_ref())
    };
    let mut out = format!(
        "<section>{}",
        heading(titled, lang.pick("Performance", "Performa"))
    );
    let mut tiles = String::new();
    for p in samples() {
        if let (Some(total), Some(free)) = (p.memory_total_bytes, p.memory_available_bytes)
            && total > 0
        {
            #[allow(clippy::cast_precision_loss)]
            let used = (1.0 - free as f64 / total as f64) * 100.0;
            tiles.push_str(&tile(
                lang.pick("Memory in use", "Memori terpakai"),
                &format!("{used:.0}%"),
            ));
        }
        if let Some(free) = p.disk_available_bytes {
            tiles.push_str(&tile(
                lang.pick("Free storage", "Sisa penyimpanan"),
                &bytes(free),
            ));
        }
    }
    if !tiles.is_empty() {
        let _ = write!(out, r#"<div class="tiles">{tiles}</div>"#);
    }
    let mut busy: Vec<_> = samples().filter(|p| p.pid.is_some()).collect();
    busy.sort_by(|a, b| {
        let cpu = |p: &ad_model::Performance| p.cpu_percent.unwrap_or(-1.0);
        cpu(b).total_cmp(&cpu(a))
    });
    if !busy.is_empty() {
        let _ = write!(
            out,
            r#"<h2>{}</h2><p class="dim">{}</p><ul class="files">"#,
            lang.pick("Busiest right now", "Paling sibuk saat ini"),
            lang.pick(
                "If you do not need one, save your work and quit it yourself.",
                "Kalau ada yang tidak kamu perlukan, simpan kerjaanmu lalu tutup sendiri."
            )
        );
        for p in busy.into_iter().take(PROCESSES) {
            let _ = write!(
                out,
                r#"<li><div><span class="name">{}</span><span class="about">{} {}</span><span class="size">{}</span></div></li>"#,
                esc(name(p.process_name.as_deref().unwrap_or("?"))),
                lang.pick("memory", "memori"),
                p.rss_bytes.map_or_else(|| unknown(lang), bytes),
                p.cpu_percent
                    .map_or_else(|| unknown(lang), |cpu| format!("CPU {cpu:.0}%"))
            );
        }
        out.push_str("</ul>");
    }
    let starts: Vec<_> = samples()
        .filter_map(|p| p.startup_source.as_deref())
        .collect();
    if !starts.is_empty() {
        let _ = write!(
            out,
            r#"<details><summary>{} ({})</summary><ul class="plain">"#,
            lang.pick("Starts with this device", "Ikut menyala bersama perangkat"),
            starts.len()
        );
        for source in starts {
            let _ = write!(out, "<li>{}</li>", esc(name(source)));
        }
        out.push_str("</ul></details>");
    }
    out.push_str("</section>");
    out
}

/// A file and one line about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub path: String,
    /// Already in the reader's language.
    pub note: String,
    pub size: Option<i64>,
}

fn lines(list: &[Line]) -> String {
    let mut out = String::from(r#"<ul class="files">"#);
    for line in list.iter().take(MAX_FILES) {
        let note = if line.note.is_empty() {
            String::new()
        } else {
            format!(r#"<span class="more">{}</span>"#, esc(&line.note))
        };
        let _ = write!(
            out,
            r#"<li><div><span class="name">{}</span><span class="about path">{}{note}</span><span class="size">{}</span></div></li>"#,
            esc(name(&line.path)),
            esc(&line.path),
            line.size.map(bytes).unwrap_or_default()
        );
    }
    out.push_str("</ul>");
    out
}

fn skipped(lang: Lang, list: &[Line]) -> String {
    if list.is_empty() {
        return String::new();
    }
    format!(
        r#"<section><h2>{} ({})</h2>{}</section>"#,
        lang.pick("Left alone", "Tidak disentuh"),
        list.len(),
        lines(list)
    )
}

/// Files that come after the ones on this page.
fn later(lang: Lang, n: usize) -> String {
    if n == 0 {
        return String::new();
    }
    let text = match lang {
        Lang::En => format!("This is one part. Still to come: {}.", files(lang, n)),
        Lang::Id => format!("Ini baru sebagian. Masih ada {} lagi.", files(lang, n)),
    };
    format!(r#"<p class="note">{text}</p>"#)
}

/// Everything that one confirmation covers.
#[derive(Debug, Clone, Copy)]
pub struct Confirm<'a> {
    pub scan_id: &'a str,
    /// Exact files that will move.
    pub files: &'a [Line],
    /// Picked files that cannot be deleted here, and why.
    pub skipped: &'a [Line],
    /// Picked files that did not fit in this part.
    pub later: usize,
}

/// `/clean` before anything moved: every exact file, and one button.
pub fn confirm_page(lang: Lang, c: &Confirm<'_>, token: &str, approve: &str) -> String {
    let n = c.files.len();
    let size = c
        .files
        .iter()
        .filter_map(|line| line.size)
        .fold(0, i64::saturating_add);
    let back = format!("/s/{}", url_part(c.scan_id));
    if n == 0 {
        let title = lang.pick(
            "These files cannot be deleted here",
            "File ini tidak bisa dihapus dari sini",
        );
        let body = format!(
            r#"<h1>{title}</h1>{}<p><a class="btn" href="{back}">{}</a></p>{}"#,
            later(lang, c.later),
            lang.pick("Back", "Kembali"),
            skipped(lang, c.skipped)
        );
        return page(lang, title, false, &body);
    }
    let title = match lang {
        Lang::En => format!("Delete {}?", files(lang, n)),
        Lang::Id => format!("Hapus {}?", files(lang, n)),
    };
    let later = later(lang, c.later);
    let body = format!(
        r#"<h1>{title}</h1><div class="split"><div>{files}{skipped}</div>
<aside class="panel"><p class="total">{size}</p><p>{trash}</p>{later}<form method="post" action="/clean/go">{}<input type="hidden" name="approve" value="{}"><button class="btn danger">{}</button></form><a class="btn ghost" href="{back}">{}</a></aside></div>"#,
        token_field(token),
        esc(approve),
        lang.pick("Yes, delete", "Ya, hapus"),
        lang.pick("Cancel", "Batal"),
        files = lines(c.files),
        skipped = skipped(lang, c.skipped),
        size = bytes(size),
        trash = lang.pick(
            "They go to the Trash, so you can still get them back.",
            "File masuk Trash, jadi masih bisa kamu kembalikan."
        ),
    );
    page(lang, &title, false, &body)
}

/// The result of one confirmation.
#[derive(Debug, Clone, Copy)]
pub struct Done<'a> {
    pub scan_id: &'a str,
    pub moved: &'a [Line],
    pub skipped: &'a [Line],
    /// The file whose move could not be confirmed. Nothing was tried after it.
    pub unclear: Option<&'a Line>,
    /// Confirmed files that were not tried.
    pub untried: usize,
    /// What stopped it before those files, if it was not the reader.
    pub stopped: Option<&'a str>,
    /// Picked files that were not part of this confirmation.
    pub later: usize,
}

/// `/clean` afterwards.
pub fn done_page(lang: Lang, d: &Done<'_>) -> String {
    let n = d.moved.len();
    let size = d
        .moved
        .iter()
        .filter_map(|line| line.size)
        .fold(0, i64::saturating_add);
    let title = match (lang, d.unclear, n) {
        (Lang::En, Some(_), _) => "Please check one file".to_owned(),
        (Lang::Id, Some(_), _) => "Ada satu file yang perlu kamu cek".to_owned(),
        (Lang::En, None, 0) => "Nothing was deleted".to_owned(),
        (Lang::Id, None, 0) => "Tidak ada yang dihapus".to_owned(),
        (Lang::En, None, n) => format!("Done. {} deleted", files(lang, n)),
        (Lang::Id, None, n) => format!("Beres. {} dihapus", files(lang, n)),
    };
    let mut body = format!(r#"<div role="status"><h1>{title}</h1>"#);
    if n > 0 {
        let _ = write!(
            body,
            r#"<p class="lead"><b>{}</b> · {}</p>"#,
            bytes(size),
            lang.pick("Moved to the Trash. Empty it to free the space, or move a file out of it to get it back.", "Sudah dipindah ke Trash. Kosongkan Trash supaya ruangnya lega, atau keluarkan filenya kalau mau dikembalikan.")
        );
    }
    body.push_str("</div>");
    if let Some(line) = d.unclear {
        body.push_str(&alert(lang.pick("It is not certain whether this file moved. Look in its folder and in the Trash before you try again.", "Belum pasti file ini sudah pindah atau belum. Cek foldernya dan Trash dulu sebelum mencoba lagi.")));
        body.push_str(&lines(std::slice::from_ref(line)));
    }
    if let Some(why) = d.stopped {
        body.push_str(&alert(&format!(
            "{} {}",
            lang.pick("It stopped because:", "Berhenti karena:"),
            say(lang, why)
        )));
    }
    if d.untried > 0 {
        let _ = write!(
            body,
            r#"<p class="note">{}</p>"#,
            match lang {
                Lang::En => format!("Stopped early. Not touched: {}", files(lang, d.untried)),
                Lang::Id => format!(
                    "Berhenti lebih awal. Tidak disentuh: {}",
                    files(lang, d.untried)
                ),
            }
        );
    }
    body.push_str(&later(lang, d.later));
    let _ = write!(
        body,
        r#"<p class="row"><a class="btn" href="/">{}</a><a class="btn ghost" href="/s/{}">{}</a></p>{}"#,
        lang.pick("Finish", "Selesai"),
        url_part(d.scan_id),
        lang.pick("See what is left", "Lihat sisanya"),
        skipped(lang, d.skipped)
    );
    if n > 0 {
        let _ = write!(
            body,
            "<details><summary>{} ({n})</summary>{}</details>",
            lang.pick("Deleted files", "File yang dihapus"),
            lines(d.moved)
        );
    }
    page(lang, &title, false, &body)
}

/// A plain message page in the same frame.
pub fn error_page(lang: Lang, title: &str, message: &str) -> String {
    let body = format!(
        r#"<h1>{}</h1>{}<p><a class="btn" href="/">{}</a></p>"#,
        esc(title),
        alert(&say(lang, message)),
        lang.pick("Back to the start", "Kembali ke awal")
    );
    page(lang, title, false, &body)
}

#[cfg(test)]
mod tests;
