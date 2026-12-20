use ad_lang::Lang;
use ad_model::{Report, Timestamp};

use super::{
    Choices, Confirm, Done, Earlier, Home, Line, Note, Offer, QuickRoot, State, Work, confirm_page,
    done_page, error_page, home_page, results_page, working_page,
};

fn sample() -> Report {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/sample-findings.json"
    );
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}"))
}

fn now() -> Timestamp {
    Timestamp::parse("2026-01-03T00:00:00Z").unwrap_or_default()
}

fn results(lang: Lang, report: &Report, offer: Offer, note: Option<Note>) -> String {
    let choices = Choices::new(report, &|_| State::Here);
    results_page(lang, report, &choices, offer, note, &now(), "t")
}

fn line(path: &str) -> Line {
    Line {
        path: path.into(),
        note: String::new(),
        size: Some(1500),
    }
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

// No space: the check above splits attributes on whitespace.
const EVIL: &str = r#""><script>alert(1)</script><img/src=x/onerror=alert(2)>"#;

#[test]
fn results_offer_every_file_and_show_no_ids() {
    let report = sample();
    let page = results(Lang::En, &report, Offer::Delete, None);
    assert_inert(&page);
    assert!(page.contains(r#"method="post" action="/s/synthetic-scan-001/clean""#));
    // One row for each copy, the kept one marked, and nothing ticked in advance.
    assert!(page.contains(r#"value="D-000001.0""#) && page.contains(r#"value="D-000001.1""#));
    assert_eq!(page.matches(r#"<span class="tag">stays</span>"#).count(), 1);
    assert!(!page.contains("checked"));
    assert!(page.contains("Delete selected") && page.contains("Delete all ("));
    let seen = words(&page).join(" ");
    for technical in ["synthetic-scan", "j-0", "d-0", "needs_review", "sha"] {
        assert!(!seen.contains(technical), "{technical}: {seen}");
    }

    for offer in [Offer::Old, Offer::Off] {
        let page = results(Lang::En, &report, offer, None);
        assert_inert(&page);
        assert!(
            !page.contains("checkbox") && !page.contains("/clean"),
            "{offer:?}"
        );
    }
    assert!(results(Lang::En, &report, Offer::Old, None).contains("Scan again"));
    assert!(results(Lang::En, &report, Offer::Off, None).contains("--enable-actions"));
    let gone = Choices::new(&report, &|_| State::Gone);
    let page = results_page(Lang::En, &report, &gone, Offer::Delete, None, &now(), "t");
    assert!(page.contains("Nothing to clean up") && !page.contains("/clean"));
}

#[test]
fn the_start_page_lists_the_newest_scan_of_each_folder() {
    let scan = |id: &str, root: &str| Earlier {
        id: id.into(),
        roots: vec![root.into()],
        ..Earlier::default()
    };
    let earlier = [
        scan("new", "/a/x"),
        scan("old", "/a/x"),
        scan("other", "/b/x"),
    ];
    let home = Home {
        earlier: &earlier,
        ..Home::default()
    };
    let page = home_page(Lang::En, &home, &now(), "t");
    assert!(page.contains("/s/new") && page.contains("/s/other") && !page.contains("/s/old"));
}

#[test]
fn unfinished_scans_say_so() {
    for (status, text) in [
        ("COMPLETED", ""),
        ("PERMISSION_DENIED", "did not allow"),
        ("CANCELLED", "stopped early"),
        ("PARTIAL", "could not be read"),
    ] {
        let mut report = sample();
        for result in report.results.iter_mut() {
            result.coverage.status = status.into();
        }
        let page = results(Lang::En, &report, Offer::Delete, None);
        assert_eq!(
            page.contains(r#"class="note""#),
            !text.is_empty(),
            "{status}"
        );
        assert!(page.contains(text), "{status}");
    }
}

#[test]
fn untrusted_text_cannot_inject_markup() {
    let mut report = sample();
    report.scan_id = EVIL.into();
    report.scope.roots = vec![EVIL.to_owned()].into();
    for result in report.results.iter_mut() {
        for finding in result.findings.iter_mut() {
            finding.id = EVIL.into();
            if let Some(junk) = &mut finding.junk {
                junk.file.path = format!("/x/{EVIL}\u{202E}gpj.exe");
                junk.category = EVIL.into();
                // Not the file of the synthetic duplicate.
                junk.file.identity = "other".into();
            }
            if let Some(application) = &mut finding.application {
                application.name = EVIL.into();
            }
            if let Some(performance) = &mut finding.performance {
                performance.process_name = Some(EVIL.into());
                performance.startup_source = Some(EVIL.into());
            }
        }
    }
    let quick = [QuickRoot {
        label: EVIL.into(),
        path: EVIL.into(),
    }];
    let earlier = [Earlier {
        id: EVIL.into(),
        roots: vec![EVIL.into()],
        ..Earlier::default()
    }];
    let home = Home {
        quick: &quick,
        earlier: &earlier,
        root: EVIL,
        error: Some(EVIL),
        unsure: &[EVIL],
    };
    let bad = [Line {
        note: EVIL.into(),
        ..line(EVIL)
    }];
    let confirm = Confirm {
        scan_id: EVIL,
        files: &bad,
        skipped: &bad,
        later: 0,
    };
    let done = Done {
        scan_id: EVIL,
        moved: &bad,
        skipped: &bad,
        unclear: bad.first(),
        untried: 1,
        stopped: None,
        later: 0,
    };
    let work = Work::Scanning {
        subject: vec![EVIL.into()],
        secs: 1,
    };
    for html in [
        results(Lang::En, &report, Offer::Delete, None),
        results(Lang::En, &report, Offer::Old, None),
        home_page(Lang::En, &home, &now(), EVIL),
        confirm_page(Lang::En, &confirm, EVIL, EVIL),
        done_page(Lang::En, &done),
        working_page(Lang::En, &work, false, EVIL),
        error_page(Lang::En, EVIL, EVIL),
    ] {
        assert_inert(&html);
        assert!(html.contains("&lt;script&gt;"));
    }
    let page = results(Lang::En, &report, Offer::Delete, None);
    assert!(page.contains("⟨U+202E⟩") && !page.contains('\u{202E}'));
}

#[test]
fn the_confirmation_names_every_file_and_has_one_button() {
    let files = [
        line("/a/one.tmp"),
        Line {
            note: "This copy stays: /a/keep.tmp".into(),
            ..line("/b/two.tmp")
        },
    ];
    let confirm = Confirm {
        scan_id: "scan-a",
        files: &files,
        skipped: &[],
        later: 3,
    };
    let page = confirm_page(Lang::En, &confirm, "t", "once");
    assert!(page.contains("Delete 2 files?") && page.contains("3.0 KB"));
    for path in ["/a/one.tmp", "/b/two.tmp", "/a/keep.tmp"] {
        assert!(page.contains(path), "{path}");
    }
    assert!(page.contains("Still to come: 3 files"));
    assert!(page.contains(r#"action="/clean/go""#) && page.contains(r#"value="once""#));
    assert_eq!(page.matches("<button").count(), 1);
    // Nothing that can be deleted: nothing to confirm.
    let none = Confirm {
        files: &[],
        skipped: &files,
        ..confirm
    };
    let page = confirm_page(Lang::En, &none, "t", "once");
    assert!(!page.contains("<form") && page.contains("Still to come: 3 files"));
    assert!(page.contains("/a/one.tmp"));
}

#[test]
fn the_result_never_hides_an_unclear_move() {
    let files = [line("/a/one.tmp")];
    let done = Done {
        scan_id: "scan-a",
        moved: &files,
        skipped: &[],
        unclear: None,
        untried: 0,
        stopped: None,
        later: 0,
    };
    let page = done_page(Lang::En, &done);
    assert!(page.contains("Done. 1 file deleted") && !page.contains("not certain"));
    let page = done_page(
        Lang::En,
        &Done {
            unclear: files.first(),
            untried: 4,
            stopped: Some("<why>"),
            later: 2,
            ..done
        },
    );
    assert!(page.contains("Please check one file") && page.contains("not certain"));
    assert!(page.contains("Not touched: 4 files") && !page.contains("Done."));
    assert!(page.contains("It stopped because: &lt;why&gt;"));
    assert!(page.contains("Still to come: 2 files"));
    // Files for the next round are not "stopped early".
    let page = done_page(Lang::En, &Done { later: 2, ..done });
    assert!(page.contains("Still to come: 2 files") && !page.contains("Not touched"));
}

/// Every page in one language.
fn pages(lang: Lang) -> Vec<(&'static str, String)> {
    let report = sample();
    let quick = [QuickRoot {
        label: "x".into(),
        path: "/x".into(),
    }];
    let earlier = [
        Earlier {
            id: "scan-a".into(),
            roots: vec!["/x".into()],
            ..Earlier::default()
        },
        Earlier {
            id: "scan-b".into(),
            features: vec!["applications".into(), "performance".into()],
            ..Earlier::default()
        },
        Earlier {
            error: Some("x".into()),
            ..Earlier::default()
        },
    ];
    let home = Home {
        quick: &quick,
        earlier: &earlier,
        root: "",
        error: Some("x"),
        unsure: &["/x"],
    };
    let files = [line("/x/x")];
    let confirm = Confirm {
        scan_id: "scan-a",
        files: &files,
        skipped: &files,
        later: 2,
    };
    let empty = Confirm {
        files: &[],
        ..confirm
    };
    let done = Done {
        scan_id: "scan-a",
        moved: &files,
        skipped: &files,
        unclear: None,
        untried: 0,
        stopped: None,
        later: 0,
    };
    let unclear = Done {
        unclear: files.first(),
        untried: 2,
        ..done
    };
    let nothing = Done { moved: &[], ..done };
    let scanning = Work::Scanning {
        subject: vec!["x".into()],
        secs: 1,
    };
    let mut pages = vec![
        ("home", home_page(lang, &home, &now(), "t")),
        ("scanning", working_page(lang, &scanning, false, "t")),
        (
            "checking",
            working_page(lang, &Work::Checking { done: 1, total: 2 }, true, "t"),
        ),
        (
            "moving",
            working_page(lang, &Work::Moving { done: 1, total: 2 }, false, "t"),
        ),
        ("confirm", confirm_page(lang, &confirm, "t", "a")),
        ("nothing to confirm", confirm_page(lang, &empty, "t", "a")),
        ("done", done_page(lang, &done)),
        ("unclear", done_page(lang, &unclear)),
        ("nothing done", done_page(lang, &nothing)),
        ("error", error_page(lang, "x", "x")),
    ];
    for offer in [Offer::Delete, Offer::Old, Offer::Off] {
        for note in [
            None,
            Some(Note::NothingPicked),
            Some(Note::Outdated),
            Some(Note::Expired),
        ] {
            pages.push(("results", results(lang, &report, offer, note)));
        }
    }
    for status in ["PERMISSION_DENIED", "FAILED", "CANCELLED", "PARTIAL"] {
        let mut report = report.clone();
        for result in report.results.iter_mut() {
            result.coverage.status = status.into();
        }
        pages.push((status, results(lang, &report, Offer::Delete, None)));
    }
    for feature in ["applications", "performance"] {
        let mut one = report.clone();
        one.results = one
            .results
            .iter()
            .filter(|r| r.feature == feature)
            .cloned()
            .collect::<Vec<_>>()
            .into();
        pages.push((feature, results(lang, &one, Offer::Delete, None)));
    }
    let nothing = Choices {
        protected: 1,
        last: 1,
        unsure: vec!["/x"],
        ..Choices::default()
    };
    pages.push((
        "nothing found",
        results_page(lang, &report, &nothing, Offer::Delete, None, &now(), "t"),
    ));
    pages
}

/// The text a reader sees or hears: element text and `aria-label`s, without
/// recorded names and paths in `<code>`.
fn words(html: &str) -> Vec<String> {
    let html = html.replace("Synthetic App", "");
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
            "pindai", "kembali", "hapus", "dihapus", "lalu", "lagi", "kamu", "dobel", "mulai",
            "disimpan", "berhenti",
        ],
    );
    check(
        Lang::Id,
        &[
            "the", "is", "are", "not", "this", "and", "with", "of", "no", "yes", "unknown",
            "files", "delete", "deleted", "ago", "scan", "again", "stays", "stop", "you", "your",
            "left", "back", "where", "changed",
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
