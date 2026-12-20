//! The human review report (Go's `markdown.go`).

use std::collections::BTreeMap;
use std::fmt::Write;

use ad_model::Timestamp;
use serde_json::Value;

use crate::{items, shown, text};

const NOT_COLLECTED: &str = "UNKNOWN (not collected in this scan)";

/// Text with Markdown and HTML syntax escaped.
fn md(s: &str) -> String {
    let safe = text(s);
    let mut out = String::with_capacity(safe.len());
    for c in safe.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\\' | '`' | '*' | '_' | '[' | ']' | '|' | '#' => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out
}

fn missing(v: &Value) -> bool {
    v.is_null() || v == ""
}

fn known(v: &Value) -> String {
    if missing(v) {
        NOT_COLLECTED.into()
    } else {
        shown(v)
    }
}

/// [`known`], escaped.
fn k(v: &Value) -> String {
    md(&known(v))
}

fn brief(v: &Value) -> String {
    if missing(v) {
        "UNKNOWN".into()
    } else {
        shown(v)
    }
}

fn boolean(v: &Value) -> String {
    match v {
        Value::Bool(true) => "Yes".into(),
        Value::Bool(false) => "No".into(),
        Value::String(s) if s == "[REDACTED]" => s.clone(),
        _ => "UNKNOWN".into(),
    }
}

/// The scan time, unless it is unreadable or unset.
fn instant(v: &Value) -> Option<Timestamp> {
    Timestamp::parse(v.as_str()?).ok().filter(|t| !t.is_zero())
}

/// `full` keeps the recorded text; otherwise only the date is shown.
fn date(v: &Value, at: Option<&Timestamp>, full: bool) -> String {
    if missing(v) {
        return if full { NOT_COLLECTED } else { "UNKNOWN" }.into();
    }
    let recorded = shown(v);
    let Ok(d) = Timestamp::parse(&recorded) else {
        return recorded;
    };
    if d.is_zero() {
        return "UNKNOWN".into();
    }
    let (label, suffix) = if full {
        (recorded, " before scan")
    } else {
        (d.to_rfc3339_nano()[..10].to_owned(), "")
    };
    match at.filter(|at| !d.is_after(at)) {
        Some(at) => format!("{label} ({} days{suffix})", at.whole_days_since(&d)),
        None => label,
    }
}

/// Decimal units beside the exact count, as Go shows sizes.
fn bytes(v: &Value) -> String {
    let Value::Number(n) = v else {
        return known(v);
    };
    let Some(i) = n.as_i64().filter(|i| *i >= 0) else {
        return format!("{} bytes", shown(v));
    };
    let (unit, div) = match i {
        0..1_000 => return format!("{i} bytes"),
        1_000..1_000_000 => ("KB", 1e3),
        1_000_000..1_000_000_000 => ("MB", 1e6),
        _ => ("GB", 1e9),
    };
    #[allow(clippy::cast_precision_loss)]
    let amount = i as f64 / div;
    format!("{amount:.2} {unit} ({i} bytes)")
}

fn app_size(a: &Value) -> String {
    let size = &a["install_size_bytes"];
    let amount = if size.is_null() {
        "UNKNOWN".into()
    } else if a["size_status"] == "PARTIAL" {
        format!("at least {}", bytes(size))
    } else {
        bytes(size)
    };
    format!("{amount} / {}", brief(&a["size_status"]))
}

fn table(b: &mut String, headers: &[&str], rows: &[Vec<String>]) {
    for h in headers {
        let _ = write!(b, "| {} ", md(h));
    }
    b.push_str("|\n");
    b.push_str(&"| --- ".repeat(headers.len()));
    b.push_str("|\n");
    for row in rows {
        for cell in row {
            let _ = write!(b, "| {} ", md(cell));
        }
        b.push_str("|\n");
    }
    b.push('\n');
}

/// Every recorded field of `data` as a sorted table, apart from `skip`.
fn fields(b: &mut String, data: &Value, skip: &str) {
    fn visit(out: &mut BTreeMap<String, String>, data: &Value, prefix: &str, skip: &str) {
        for (key, v) in data.as_object().into_iter().flatten() {
            if !skip.is_empty() && key == skip {
                continue;
            }
            let label = format!("{prefix}{}", key.replace('_', " "));
            match v {
                Value::Object(_) => visit(out, v, &format!("{label} / "), ""),
                Value::Array(list) if list.is_empty() => {
                    out.insert(label, "None recorded".into());
                }
                Value::Array(list) => {
                    let parts: Vec<String> = list.iter().map(known).collect();
                    out.insert(label, parts.join("; "));
                }
                _ => {
                    out.insert(label, known(v));
                }
            }
        }
    }
    let mut flat = BTreeMap::new();
    visit(&mut flat, data, "", skip);
    let rows: Vec<Vec<String>> = flat.into_iter().map(|(k, v)| vec![k, v]).collect();
    if !rows.is_empty() {
        table(b, &["Evidence field", "Recorded value"], &rows);
    }
}

fn bullets(b: &mut String, label: &str, v: &Value) {
    let list = items(v);
    if list.is_empty() {
        return;
    }
    let _ = write!(b, "**{label}**\n\n");
    for x in list {
        let _ = writeln!(b, "- {}", k(x));
    }
    b.push('\n');
}

pub(crate) fn render(r: &Value) -> String {
    let mut b = String::new();
    let at = instant(&r["timestamp"]);
    b.push_str("# Agent Doctor For Your Devices — Review report\n\n");
    let _ = write!(b, "Scan: {} · Mode: READ-ONLY\n\n", k(&r["scan_id"]));
    b.push_str("Use these measurements, their sources and the questions below to decide what to inspect or keep. No finding approves uninstall or deletion. All items are retained; unknown values remain unknown.\n\n");
    for result in items(&r["results"]) {
        section(&mut b, result, at.as_ref());
    }
    b.push_str("## Scan provenance and scope\n\n");
    fields(&mut b, r, "results");
    let changes = &r["actual_changes"];
    let _ = writeln!(
        b,
        "Changes: {} files removed / {} apps uninstalled / {} processes stopped.",
        shown(&changes["files_removed"]),
        shown(&changes["apps_uninstalled"]),
        shown(&changes["processes_stopped"])
    );
    b
}

fn section(b: &mut String, result: &Value, at: Option<&Timestamp>) {
    let feature = shown(&result["feature"]);
    let coverage = &result["coverage"];
    let findings = items(&result["findings"]);
    let _ = write!(
        b,
        "## {}\n\nSupport: {} · Coverage: {} · Findings: {}\n\n",
        md(&feature),
        k(&result["support"]),
        k(&coverage["status"]),
        findings.len()
    );
    if findings.is_empty() {
        b.push_str(if coverage["status"] == "COMPLETED" {
            "No candidates found within the measured scope.\n\n"
        } else {
            "Collection was incomplete or unavailable; an empty list is not evidence of no issues.\n\n"
        });
    }
    summary(b, &feature, findings, at);
    let _ = write!(
        b,
        "Collection method: {}\n\n",
        k(&result["collection_method"])
    );
    fields(b, coverage, "");
    bullets(b, "Coverage warnings", &result["warnings"]);
    bullets(b, "Collection errors", &result["errors"]);
    bullets(b, "Observations", &result["observations"]);
    // `None` once an amount is missing, negative or the total overflows.
    let mut logical = Some(0i64);
    for f in findings {
        card(b, &feature, f, at);
        let amount = match feature.as_str() {
            "junk" => &f["junk"]["file"]["size"],
            "duplicates" => &f["duplicate"]["logical_redundant_bytes"],
            _ => continue,
        };
        logical = logical
            .zip(amount.as_i64().filter(|n| *n >= 0))
            .and_then(|(sum, n)| sum.checked_add(n));
    }
    let label = match feature.as_str() {
        "junk" => "Candidate logical bytes",
        "duplicates" => "Logical redundant bytes",
        _ => return,
    };
    let total = logical.map_or_else(
        || "UNKNOWN (total exceeds representable range)".into(),
        |n| n.to_string(),
    );
    let _ = write!(
        b,
        "{label}: {total}. Physical reclaimable space: UNKNOWN.\n\n"
    );
}

fn card(b: &mut String, feature: &str, f: &Value, at: Option<&Timestamp>) {
    let _ = write!(
        b,
        "### {} — {}\n\nRisk: {} · Confidence: {} · Guidance: {}\n\n",
        k(&f["id"]),
        k(&f["title"]),
        k(&f["risk"]),
        k(&f["confidence"]),
        k(&f["recommendation"])
    );
    let _ = write!(
        b,
        "**Why review:** {}\n\n**Possible consequences:** {}\n\n**Manual inspection:** {}\n\n",
        k(&f["why_flagged"]),
        k(&f["possible_consequences"]),
        k(&f["manual_inspection"])
    );
    bullets(b, "Exact locations", &f["paths"]);
    bullets(b, "Evidence", &f["evidence"]);
    bullets(b, "Limitations", &f["limitations"]);
    decision(b, &f["decision"]);
    match feature {
        "duplicates" => {
            let d = &f["duplicate"];
            members(b, d, at);
            fields(b, d, "members");
        }
        "junk" => fields(b, &f["junk"], ""),
        "applications" => fields(b, &f["application"], ""),
        "performance" => fields(b, &f["performance"], ""),
        _ => {}
    }
}

fn absent(decision: &Value) -> bool {
    decision.as_object().is_none_or(serde_json::Map::is_empty)
}

fn summary(b: &mut String, feature: &str, findings: &[Value], at: Option<&Timestamp>) {
    if findings.is_empty() {
        return;
    }
    let (headers, note): (&[&str], &str) = match feature {
        "applications" => (
            &[
                "ID",
                "Application",
                "Version",
                "Logical app size / measurement",
                "Last-used signal",
                "Running",
                "System / role",
                "Risk / review state",
            ],
            "Last-used metadata is a source-specific opening/launch signal, not complete activity history; its provenance and missing-data reasons are recorded in each application card. Missing data never proves that an application is unused. A PARTIAL size is a measured lower bound; package estimates and logical size do not promise physical storage recovery.\n\n",
        ),
        "junk" => (
            &[
                "ID",
                "Exact path",
                "Logical size",
                "Modified / age",
                "Category",
                "Risk / review state",
            ],
            "Modification age is not last use. Confirm offline reuse, active work and backup needs before any future removal review.\n\n",
        ),
        "duplicates" => (
            &[
                "Group ID",
                "Match",
                "Members",
                "Logical redundant size",
                "Physical recovery",
                "Risk / review state",
            ],
            "Review every member and its role. Matching content can be intentional backup or project/application data; none of these files is selected for deletion.\n\n",
        ),
        "performance" => (
            &[
                "ID",
                "Process / observation",
                "CPU % (100% = one logical core)",
                "RSS / working set",
                "Window seconds",
                "Risk / review state",
            ],
            "Rows are limited by collector coverage and are not a complete CPU ranking. RSS can include shared pages. Compare the actual observation window with the workload before diagnosing persistent slowness.\n\n",
        ),
        _ => return,
    };
    let rows: Vec<Vec<String>> = findings
        .iter()
        .map(|f| {
            let state = if absent(&f["decision"]) {
                "Not assessed in this scan".into()
            } else {
                known(&f["decision"]["state"])
            };
            let mut row = vec![known(&f["id"])];
            row.extend(match feature {
                "applications" => {
                    let a = &f["application"];
                    vec![
                        known(&a["name"]),
                        brief(&a["version"]),
                        app_size(a),
                        date(&a["last_usage"], at, false),
                        boolean(&a["running"]),
                        format!("{} / {}", boolean(&a["system_app"]), known(&a["app_role"])),
                    ]
                }
                "junk" => {
                    let file = &f["junk"]["file"];
                    vec![
                        known(&file["path"]),
                        bytes(&file["size"]),
                        date(&file["modified"], at, true),
                        known(&f["junk"]["category"]),
                    ]
                }
                "duplicates" => {
                    let d = &f["duplicate"];
                    vec![
                        known(&d["match_type"]),
                        items(&d["members"]).len().to_string(),
                        bytes(&d["logical_redundant_bytes"]),
                        bytes(&d["physical_reclaimable_bytes"]),
                    ]
                }
                _ => {
                    let p = &f["performance"];
                    let name = if p["process_name"].is_null() {
                        &f["title"]
                    } else {
                        &p["process_name"]
                    };
                    vec![
                        known(name),
                        known(&p["cpu_percent"]),
                        bytes(&p["rss_bytes"]),
                        known(&p["observation_seconds"]),
                    ]
                }
            });
            row.push(format!("{} / {state}", known(&f["risk"])));
            row
        })
        .collect();
    table(b, headers, &rows);
    b.push_str(note);
}

fn decision(b: &mut String, d: &Value) {
    if absent(d) {
        b.push_str("**Decision preparation:** Not assessed in this stored scan. Review the recorded evidence and collect missing facts before a later action.\n\n");
        return;
    }
    let _ = write!(
        b,
        "**Decision preparation:** {} · Suggested choice: {} · Review type: {}\n\n",
        k(&d["state"]),
        k(&d["suggested_choice"]),
        k(&d["action_type"])
    );
    bullets(b, "Reasons for this choice", &d["reasons"]);
    bullets(b, "Missing evidence", &d["missing_evidence"]);
    bullets(b, "Before any later action", &d["action_blockers"]);
    bullets(b, "Questions for your decision", &d["questions"]);
    bullets(b, "Next review steps", &d["next_steps"]);
    let _ = write!(
        b,
        "Potential logical bytes under review: {}. This is not a physical recovery estimate or action approval.\n\n",
        md(&bytes(&d["potential_logical_bytes"]))
    );
}

fn members(b: &mut String, d: &Value, at: Option<&Timestamp>) {
    let rows: Vec<Vec<String>> = items(&d["members"])
        .iter()
        .map(|m| {
            let flags = ["hardlink", "symlink", "sparse", "clone", "cloud"]
                .map(|flag| format!("{flag}={}", boolean(&m[flag])));
            vec![
                known(&m["path"]),
                bytes(&m["size"]),
                date(&m["modified"], at, true),
                flags.join("; "),
                format!("{} / {}", known(&m["device"]), known(&m["identity"])),
            ]
        })
        .collect();
    table(
        b,
        &[
            "Member exact path",
            "Logical size",
            "Modified / age",
            "Link / allocation observations",
            "Device / file identity",
        ],
        &rows,
    );
}
