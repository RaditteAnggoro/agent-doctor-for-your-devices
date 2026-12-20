use ad_lang::Lang;
use ad_model::{Report, ReviewDecision, ReviewState, Timestamp};

use super::{
    Filter, PlanState, QuickRoot, ReviewForm, ScanForm, ScanProgress, SessionRow, error_page,
    feature_page, finding_page, plan_page, scan_failed_page, scan_page, scan_running_page,
    sessions_page, summary_page,
};

fn sample() -> Report {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/sample-findings.json"
    );
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}"))
}

fn review(report: &Report) -> ReviewState {
    let mut state = ReviewState {
        schema_version: "1.0".into(),
        scan_id: report.scan_id.clone(),
        status: "ACTIVE".into(),
        ..ReviewState::default()
    };
    state.decisions.insert(
        "J-000001".into(),
        ReviewDecision {
            decision: "keep".into(),
            note: "<b>mine</b>".into(),
            updated_at: Timestamp::parse("2026-10-29T00:00:00Z").unwrap_or_default(),
        },
    );
    state
}

/// The page never carries script, event-handler attributes, inline styles or
/// third-party URLs. Escaped text may mention them; real tags may not.
fn assert_inert(html: &str) {
    let lower = html.to_ascii_lowercase();
    for banned in [
        "<script",
        "<img",
        "<iframe",
        "javascript:",
        "http://",
        "https://",
    ] {
        assert!(!lower.contains(banned), "found {banned}");
    }
    for tag in lower.split('<').skip(1).filter_map(|s| s.split('>').next()) {
        for attribute in tag.split_whitespace().skip(1) {
            let name = attribute.split('=').next().unwrap_or_default();
            assert!(
                !name.starts_with("on") && name != "style",
                "attribute {attribute} in <{tag}>"
            );
        }
    }
    assert!(
        html.starts_with("<!DOCTYPE html>")
            && html.contains(r#"<html lang="id">"#) != html.contains(r#"<html lang="en">"#)
    );
}

#[test]
fn renders_every_page_of_the_sample_report() {
    let report = sample();
    let review = review(&report);
    let summary = summary_page(Lang::Id, &report, &review, None);
    assert_inert(&summary);
    assert!(summary.contains("RINGKASAN") && summary.contains("Peta penyimpanan"));
    assert!(
        summary.contains(r#"<span class="v">4</span>"#),
        "four findings"
    );
    assert!(summary.contains("1/4"), "one recorded choice");

    for feature in ["junk", "duplicates", "applications", "performance"] {
        let page = feature_page(Lang::Id, &report, &review, feature, Filter::default())
            .unwrap_or_default();
        assert_inert(&page);
        assert!(page.contains("TEMUAN"), "{feature}");
    }
    let junk =
        feature_page(Lang::Id, &report, &review, "junk", Filter::default()).unwrap_or_default();
    assert!(junk.contains("simpan"), "recorded review choice shown");
    assert!(feature_page(Lang::Id, &report, &review, "missing", Filter::default()).is_none());

    let detail = finding_page(Lang::Id, &report, &review, "D-000001", None).unwrap_or_default();
    assert_inert(&detail);
    assert!(detail.contains("Salinan 2") && detail.contains("/synthetic/資料/file.tmp"));
    assert!(detail.contains("bukan persetujuan"));
    assert!(finding_page(Lang::Id, &report, &review, "X-1", None).is_none());
}

#[test]
fn state_filter_limits_rows() {
    let report = sample();
    let review = review(&report);
    let blocked = feature_page(
        Lang::Id,
        &report,
        &review,
        "junk",
        Filter {
            state: Some("BLOCKED"),
            choice: None,
        },
    )
    .unwrap_or_default();
    assert!(blocked.contains("Tidak ada temuan untuk pilihan ini"));
    let open = feature_page(
        Lang::Id,
        &report,
        &review,
        "junk",
        Filter {
            state: Some("NEEDS_REVIEW"),
            choice: None,
        },
    )
    .unwrap_or_default();
    assert!(open.contains("J-000001"));
}

#[test]
fn untrusted_report_text_cannot_inject_markup() {
    let mut report = sample();
    let review = review(&report);
    let evil = r#"<script>alert(1)</script><img src=x onerror=alert(2)>"#;
    report.scan_id = evil.into();
    report.results[0].findings[0].title = format!("{evil}\u{202E}gpj.exe");
    report.results[0].findings[0].paths = vec![evil.to_owned()].into();
    for html in [
        summary_page(Lang::Id, &report, &review, None),
        feature_page(Lang::Id, &report, &review, "junk", Filter::default()).unwrap_or_default(),
        finding_page(Lang::Id, &report, &review, "J-000001", None).unwrap_or_default(),
    ] {
        assert_inert(&html);
        assert!(html.contains("&lt;script&gt;"));
    }
    let detail = finding_page(Lang::Id, &report, &review, "J-000001", None).unwrap_or_default();
    assert!(detail.contains("⟨U+202E⟩") && !detail.contains('\u{202E}'));
    assert!(
        detail.contains("&lt;b&gt;mine&lt;/b&gt;"),
        "review note escaped"
    );
}

#[test]
fn sessions_list_and_errors_render() {
    let empty = sessions_page(Lang::Id, &[]);
    assert_inert(&empty);
    assert!(empty.contains("Belum ada sesi tersimpan"));
    let rows = [
        SessionRow {
            id: "scan-a".into(),
            timestamp: Some("2026-10-29T00:00:00Z".into()),
            features: vec!["junk".into()],
            findings: Some(3),
            status: Some("ACTIVE".into()),
            error: None,
        },
        SessionRow {
            id: "scan-b".into(),
            error: Some("session file must be private (mode 0600)".into()),
            ..SessionRow::default()
        },
    ];
    let list = sessions_page(Lang::Id, &rows);
    assert_inert(&list);
    assert!(list.contains(r#"href="/s/scan-a""#) && list.contains("Sampah"));
    assert!(list.contains("Tidak dapat dibaca"));
    assert_inert(&error_page(Lang::Id, "<x>", "<y>"));
}

#[test]
fn scan_pages_escape_input_and_post_only_to_this_server() {
    let evil = r#"/x"><script>alert(1)</script>"#;
    let form = ScanForm {
        root: evil.into(),
        features: vec!["duplicates".into(), "performance".into()],
        // No space: the helper below splits attributes on whitespace.
        max_files: r#"1"onfocus="x"#.into(),
        ..ScanForm::default()
    };
    let quick = [QuickRoot {
        label: "<b>Unduhan</b>".into(),
        path: "/Users/a b/Downloads&x=<y>".into(),
    }];
    let page = scan_page(Lang::Id, &form, &quick, "tok\"en", Some("<i>refused</i>"));
    assert_inert(&page);
    assert!(page.contains(r#"value="/x&quot;&gt;&lt;script&gt;"#));
    assert!(page.contains(r#"value="1&quot;onfocus=&quot;x""#));
    assert!(page.contains(r#"name="token" value="tok&quot;en""#));
    assert!(page.contains("&lt;i&gt;refused&lt;/i&gt;") && page.contains(r#"role="alert""#));
    assert!(page.contains(r#"href="/scan?root=/Users/a%20b/Downloads%26x%3D%3Cy%3E""#));
    assert!(page.contains("&lt;b&gt;Unduhan&lt;/b&gt;"));
    // Only same-server form targets; the ticked features stay ticked.
    assert!(page.contains(r#"method="post" action="/scan""#));
    assert!(page.contains(r#"value="junk"><span>"#));
    assert!(page.contains(r#"value="duplicates" checked>"#));
    assert!(page.contains(r#"value="applications"><span>"#));
    assert!(page.contains(r#"value="performance" checked>"#));

    let running = scan_running_page(
        Lang::Id,
        &ScanProgress {
            roots: vec![evil.into()],
            features: vec!["duplicates".into()],
            elapsed_secs: 3,
            timeout_secs: 30,
            cancelling: false,
        },
        "t",
    );
    assert_inert(&running);
    assert!(running.contains(r#"<meta http-equiv="refresh" content="2">"#));
    assert!(running.contains(r#"action="/scan/cancel""#) && running.contains("3 dtk"));
    let stopping = scan_running_page(
        Lang::Id,
        &ScanProgress {
            cancelling: true,
            ..ScanProgress::default()
        },
        "t",
    );
    assert!(!stopping.contains("/scan/cancel") && stopping.contains("Menghentikan"));
    let failed = scan_failed_page(Lang::Id, "<x>");
    assert_inert(&failed);
    assert!(failed.contains("&lt;x&gt;") && !failed.contains("refresh"));
}

#[test]
fn review_form_offers_go_decisions_and_escapes_the_note() {
    let report = sample();
    let mut review = review(&report);
    let form = ReviewForm {
        token: "t\"k",
        saved: true,
        plan_token: None,
    };
    let page = finding_page(Lang::Id, &report, &review, "J-000001", Some(form)).unwrap_or_default();
    assert_inert(&page);
    assert!(
        page.contains(r#"method="post" action="/s/synthetic-scan-001/d/J-000001/review""#),
        "{page}"
    );
    assert!(page.contains(r#"name="token" value="t&quot;k""#));
    for key in ["keep", "review-later", "skip", "mark-reviewed"] {
        assert!(
            page.contains(&format!(r#"name="decision" value="{key}""#)),
            "{key}"
        );
    }
    // The recorded choice is preselected and its note is in the textarea, escaped.
    assert!(page.contains(r#"value="keep" required checked>"#));
    assert!(page.contains(">&lt;b&gt;mine&lt;/b&gt;</textarea>"));
    assert!(page.contains(r#"role="status""#) && page.contains("Keputusan tersimpan"));
    assert!(page.contains("Ubah keputusanmu"));

    let fresh = finding_page(
        Lang::Id,
        &report,
        &review,
        "D-000001",
        Some(ReviewForm {
            saved: false,
            plan_token: None,
            ..form
        }),
    )
    .unwrap_or_default();
    assert!(!fresh.contains(" checked>") && !fresh.contains(r#"role="status""#));
    assert!(fresh.contains("Belum ada.") && fresh.contains("Keputusanmu"));

    // A read-only render and a closed session offer no form.
    let read_only = finding_page(Lang::Id, &report, &review, "J-000001", None).unwrap_or_default();
    assert!(!read_only.contains("<form") && read_only.contains("agent-doctor review"));
    review.status = "CANCELLED".into();
    let closed =
        finding_page(Lang::Id, &report, &review, "J-000001", Some(form)).unwrap_or_default();
    assert!(!closed.contains("<form") && closed.contains("sudah ditutup"));
}

#[test]
fn choice_filter_and_session_close() {
    let report = sample();
    let mut review = review(&report);
    let page = |filter: Filter<'_>, review: &ReviewState| {
        feature_page(Lang::Id, &report, review, "junk", filter).unwrap_or_default()
    };
    let kept = page(
        Filter {
            state: None,
            choice: Some("keep"),
        },
        &review,
    );
    assert!(kept.contains("J-000001"));
    let undecided = page(
        Filter {
            state: None,
            choice: Some("none"),
        },
        &review,
    );
    assert!(!undecided.contains(r#"href="/s/synthetic-scan-001/d/J-000001""#));
    // Each chip keeps the other filter.
    let both = page(
        Filter {
            state: Some("BLOCKED"),
            choice: Some("skip"),
        },
        &review,
    );
    assert!(both.contains(r#"href="/s/synthetic-scan-001/f/junk?state=BLOCKED&amp;choice=keep""#));
    assert!(both.contains(r#"href="/s/synthetic-scan-001/f/junk?choice=skip""#));

    assert_eq!(
        Filter::from_query("state=BLOCKED&choice=review-later&x=1"),
        Filter {
            state: Some("BLOCKED"),
            choice: Some("review-later")
        }
    );
    assert_eq!(
        Filter::from_query("state=<x>&choice=delete"),
        Filter::default()
    );

    let summary = summary_page(Lang::Id, &report, &review, Some("tok"));
    assert_inert(&summary);
    assert!(summary.contains(r#"action="/s/synthetic-scan-001/cancel""#));
    assert!(summary.contains(r#"name="confirm" value="yes" required"#));
    assert!(!summary_page(Lang::Id, &report, &review, None).contains("<form"));
    review.status = "CANCELLED".into();
    let closed = summary_page(Lang::Id, &report, &review, Some("tok"));
    assert!(!closed.contains("<form") && closed.contains("Ditutup."));
}

#[test]
fn plan_form_needs_actions_and_names_files_by_position() {
    let report = sample();
    let mut review = review(&report);
    let form = |plan_token| {
        Some(ReviewForm {
            token: "t",
            saved: false,
            plan_token,
        })
    };
    let without =
        finding_page(Lang::Id, &report, &review, "D-000001", form(None)).unwrap_or_default();
    assert!(!without.contains("Buat rencana") && !without.contains("/plan\""));
    let page = finding_page(Lang::Id, &report, &review, "D-000001", form(Some("p\"k")))
        .unwrap_or_default();
    assert_inert(&page);
    assert!(page.contains(r#"action="/s/synthetic-scan-001/d/D-000001/plan""#));
    assert!(page.contains(r#"name="plan_token" value="p&quot;k""#));
    assert!(page.contains(r#"name="target" value="1" required>"#));
    assert!(page.contains(r#"name="keep" value="0" required>"#));
    review.status = "CANCELLED".into();
    let closed =
        finding_page(Lang::Id, &report, &review, "D-000001", form(Some("p"))).unwrap_or_default();
    assert!(!closed.contains("Buat rencana"));
}

fn sample_plan() -> ad_model::Plan {
    let time = ad_model::Timestamp::parse("2026-12-20T01:02:03Z").unwrap_or_default();
    let print = |path: &str| ad_model::Fingerprint {
        path: path.into(),
        device: "1".into(),
        identity: "1:2".into(),
        size: 2048,
        modified: time,
        sha256: "ab".repeat(32),
        logical_bytes: 2048,
        directory: false,
    };
    ad_model::Plan {
        schema_version: "2.0".into(),
        id: "plan-0123456789abcdef01234567".into(),
        scan_id: "scan-1".into(),
        finding_id: "D-000001".into(),
        action: "TRASH_FILE".into(),
        os: "darwin".into(),
        created: time,
        expires: time,
        target: print("/s/<b>x</b>\u{202e}gpj.tmp"),
        retain: Some(print("/s/keep.tmp")),
        approved_root: "/s".into(),
        max_read_bytes: 1 << 30,
        backup_reviewed: true,
        bundle_only: false,
        consequences: vec!["<i>akibat</i>".into()],
        recovery: "pulihkan".into(),
        approval_hash: "cd".repeat(32),
    }
}

#[test]
fn plan_page_shows_everything_escaped() {
    let plan = sample_plan();
    let ready = PlanState::Ready {
        token: "t",
        approve_token: "a\"k",
    };
    let page = plan_page(Lang::Id, &plan, &ready, Some("<u>alasan</u>"));
    assert_inert(&page);
    for part in [
        "&lt;b&gt;x&lt;/b&gt;",
        "⟨U+202E⟩",
        "/s/keep.tmp",
        "&lt;i&gt;akibat",
        "pulihkan",
        "2.0 KiB",
        &"cd".repeat(32),
        &"ab".repeat(32),
        "BERLAKU",
        "Belum ada file yang dipindahkan",
    ] {
        assert!(page.contains(part), "{part}");
    }
    assert!(!page.contains('\u{202e}') && page.contains("&lt;u&gt;alasan"));
    assert!(page.contains(r#"action="/plans/plan-0123456789abcdef01234567/apply""#));
    assert!(page.contains(r#"name="approve_token" value="a&quot;k""#));
    assert!(page.contains("<code>cdcdcdcd</code></label>"));

    // Only a plan that can be approved has a form.
    let outcome = |status: &str| ad_model::ActionOutcome {
        status: status.into(),
        target: "/from/<b>x</b>.tmp".into(),
        files_trashed: 7,
        trash_location: "/t/<b>x</b>.tmp".into(),
        message: "<i>catatan</i>".into(),
        ..ad_model::ActionOutcome::default()
    };
    let untouched = "Belum ada file yang dipindahkan";
    for (state, text, says_untouched) in [
        (PlanState::Expired, "KEDALUWARSA", true),
        (PlanState::CliOnly, "lewat CLI", true),
        (PlanState::Unsettled, "muat ulang halaman ini", false),
        (
            PlanState::Unreadable("<u>rusak</u>"),
            "&lt;u&gt;rusak",
            false,
        ),
        (
            PlanState::Attempted(&outcome("COMPLETED")),
            "SELESAI",
            false,
        ),
        (
            PlanState::Attempted(&outcome("NOT_DISPATCHED")),
            "TIDAK DIJALANKAN",
            false,
        ),
        (
            PlanState::Attempted(&outcome("STARTED")),
            "HASIL BELUM TERCATAT",
            false,
        ),
        (
            PlanState::Attempted(&outcome("UNKNOWN")),
            "HASIL TIDAK PASTI",
            false,
        ),
        (
            PlanState::Attempted(&outcome("<u>other</u>")),
            "HASIL TIDAK PASTI",
            false,
        ),
    ] {
        let page = plan_page(Lang::Id, &plan, &state, None);
        assert_inert(&page);
        assert!(page.contains(text), "{text}");
        assert!(!page.contains("<form"), "{text}");
        assert_eq!(page.contains(untouched), says_untouched, "{text}");
        if matches!(state, PlanState::Attempted(_)) {
            assert!(page.contains("/t/&lt;b&gt;x") && page.contains("&lt;i&gt;catatan"));
            assert!(page.contains("/from/&lt;b&gt;x") && !page.contains("<u>other"));
            // A count is only a fact once the result is known.
            let known = matches!(text, "SELESAI" | "TIDAK DIJALANKAN");
            assert_eq!(page.contains("<dd>7</dd>"), known, "{text}");
            assert_eq!(page.contains("<dd>tidak diketahui</dd>"), !known, "{text}");
        }
    }
}

/// Every page of the sample report in one language.
fn pages(lang: Lang) -> Vec<(&'static str, String)> {
    let report = sample();
    let review = review(&report);
    let none = Filter::default();
    let form = Some(ReviewForm {
        token: "t",
        saved: true,
        plan_token: Some("p"),
    });
    let plan = sample_plan();
    let outcome = |status: &str| ad_model::ActionOutcome {
        status: status.into(),
        ..ad_model::ActionOutcome::default()
    };
    let ready = PlanState::Ready {
        token: "t",
        approve_token: "a",
    };
    let mut pages = vec![
        ("sessions", sessions_page(lang, &[SessionRow::default()])),
        ("no sessions", sessions_page(lang, &[])),
        ("summary", summary_page(lang, &report, &review, Some("t"))),
        (
            "scan",
            scan_page(lang, &ScanForm::default(), &[], "t", Some("x")),
        ),
        (
            "running",
            scan_running_page(lang, &ScanProgress::default(), "t"),
        ),
        ("failed", scan_failed_page(lang, "x")),
        ("error", error_page(lang, "x", "x")),
        ("plan", plan_page(lang, &plan, &ready, None)),
        ("expired", plan_page(lang, &plan, &PlanState::Expired, None)),
        ("cli", plan_page(lang, &plan, &PlanState::CliOnly, None)),
        (
            "unsettled",
            plan_page(lang, &plan, &PlanState::Unsettled, None),
        ),
        (
            "unreadable",
            plan_page(lang, &plan, &PlanState::Unreadable("x"), None),
        ),
    ];
    for status in ["COMPLETED", "NOT_DISPATCHED", "STARTED", "UNKNOWN"] {
        let outcome = outcome(status);
        let state = PlanState::Attempted(&outcome);
        pages.push(("outcome", plan_page(lang, &plan, &state, None)));
    }
    for feature in ["junk", "duplicates", "applications", "performance"] {
        let page = feature_page(lang, &report, &review, feature, none).unwrap_or_default();
        pages.push((feature, page));
    }
    for finding in report.results.iter().flat_map(|r| r.findings.iter()) {
        let page = finding_page(lang, &report, &review, &finding.id, form).unwrap_or_default();
        pages.push(("finding", page));
    }
    let mut closed = review.clone();
    closed.status = "CANCELLED".into();
    pages.push(("closed", summary_page(lang, &report, &closed, Some("t"))));
    pages
}

/// The text a reader sees or hears: element text and `aria-label`s, without
/// recorded names and paths in `<code>`.
fn words(html: &str) -> Vec<String> {
    // Sentences invented for the sample, so not in the catalog.
    let html = [
        "No actual device access",
        "Review exact path manually",
        "Synthetic temporary file for manual review",
        // Choices of the CLI, the same in both languages.
        "keep, review-later, skip, atau mark-reviewed",
        "keep atau review-later",
        "SYNTHETIC: not actual observations",
        "Synthetic category and age",
        "Loss of wanted data",
        "Use the OS interface",
        "Illustrative open metadata, not complete activity history",
        "SYNTHETIC evidence only; no device data was collected",
        "SYNTHETIC pressure source unavailable",
        "SYNTHETIC comm-only snapshot: no matching visible process",
    ]
    .iter()
    .fold(html.to_owned(), |html, invented| html.replace(invented, ""));
    let mut out = Vec::new();
    let mut code = false;
    for part in html.split('<').skip(1) {
        let (tag, text) = part.split_once('>').unwrap_or((part, ""));
        if let Some(label) = tag.split("aria-label=\"").nth(1) {
            out.push(label.split('"').next().unwrap_or_default().to_owned());
        }
        if tag.starts_with("code") {
            code = true;
        } else if tag.starts_with("/code") {
            code = false;
        }
        // The language switch names each language in itself.
        if !code && !tag.contains("hreflang") {
            out.push(text.to_owned());
        }
    }
    out.iter()
        .flat_map(|text| text.split(|c: char| !c.is_alphabetic() && c != '_'))
        .map(str::to_lowercase)
        .collect()
}

#[test]
fn pages_do_not_mix_languages() {
    let mut all = Vec::new();
    let mut check = |lang: Lang, foreign: &[&str]| {
        for (name, page) in pages(lang) {
            assert_inert(&page);
            let code = lang.code();
            assert!(page.contains(&format!(r#"<html lang="{code}">"#)), "{name}");
            all.extend(
                words(&page)
                    .into_iter()
                    .filter(|word| foreign.contains(&word.as_str()))
                    .map(|word| format!("{word} on the {name} page in {code}")),
            );
        }
    };
    check(
        Lang::En,
        &[
            "yang", "tidak", "belum", "dan", "atau", "untuk", "dari", "ini", "sudah", "bisa",
            "temuan", "rencana", "sesi", "ya", "tinjau", "ukuran", "lokasi", "hasil", "catatan",
            "pindai", "ditutup", "kembali", "simpan", "batas",
        ],
    );
    check(
        Lang::Id,
        &[
            "the", "is", "are", "not", "this", "and", "with", "of", "no", "yes", "unknown",
            "finding", "findings", "session", "sessions", "review", "size", "needs", "blocked",
            "keep", "result",
        ],
    );
    assert!(all.is_empty(), "{all:#?}");
}

#[test]
fn both_languages_have_the_same_forms_and_links() {
    let parts = |html: &str| {
        html.split('<')
            .filter(|tag| {
                ["form ", "input ", "a ", "button "]
                    .iter()
                    .any(|t| tag.starts_with(t))
            })
            .filter(|tag| !tag.contains("hreflang") && !tag.contains("aria-label"))
            .filter_map(|tag| tag.split('>').next()?.split(" placeholder").next())
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    for ((name, en), (_, id)) in pages(Lang::En).iter().zip(&pages(Lang::Id)) {
        assert_eq!(parts(en), parts(id), "{name}");
        for code in ["en", "id"] {
            assert!(en.contains(&format!(r#"href="?lang={code}""#)), "{name}");
        }
    }
}
