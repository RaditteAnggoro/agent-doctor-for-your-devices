//! The human review report (Go's `markdown.go`), in English or Indonesian.
//!
//! The report itself is always English. For Indonesian, only fields that hold this
//! tool's own sentences or codes are looked up ([`SENTENCES`], [`CODES`]); names,
//! paths and anything else are shown as recorded.

use std::collections::BTreeMap;
use std::fmt::Write;

use ad_lang::Lang;
use ad_model::Timestamp;
use serde_json::Value;

use crate::{items, shown, text};

/// Fields with sentences written by this tool.
const SENTENCES: &[&str] = &[
    "accuracy_notes",
    "active_use_hints",
    "backup_warning",
    "collection_method",
    "cpu_semantics",
    "dependency_notes",
    "limitations",
    "memory_pressure_reason",
    "observed_impact",
    "permissions",
    "related_apps",
    "retain_reason",
    "running_reason",
    "size_limitations",
    "size_method",
    "source",
    "uninstall_method",
    "usage_provenance",
    "usage_reason",
];

/// Fields with a fixed code such as `PARTIAL`.
const CODES: &[&str] = &[
    "app_role",
    "category",
    "match_type",
    "review_status",
    "selected_features",
    "size_status",
    "status",
    "usage_status",
];

/// Indonesian names of the recorded fields; English uses the field name itself.
const LABELS: &[(&str, &str)] = &[
    ("accuracy_notes", "catatan akurasi"),
    ("active_use_hints", "petunjuk pemakaian aktif"),
    ("actual_changes", "perubahan nyata"),
    ("app_role", "peran aplikasi"),
    ("apps_uninstalled", "aplikasi dicopot"),
    ("architecture", "arsitektur"),
    ("backup", "cadangan"),
    ("backup_warning", "peringatan cadangan"),
    ("basename", "nama file"),
    ("bundle_id", "ID bundel"),
    ("bundle_modified_at", "bundel diubah pada"),
    ("bytes_read", "byte dibaca"),
    ("category", "kategori"),
    ("clone", "klon"),
    ("cpu_percent", "persen CPU"),
    ("cpu_semantics", "arti angka CPU"),
    ("dependency_notes", "catatan dependensi"),
    ("device", "perangkat"),
    ("digest", "hash isi"),
    ("disk_available_bytes", "byte disk tersedia"),
    ("disk_total_bytes", "total byte disk"),
    ("display_timezone", "zona waktu tampilan"),
    ("elapsed_seconds", "lama dalam detik"),
    ("environment", "lingkungan"),
    ("exclusions", "pengecualian"),
    ("executable_path", "lokasi program"),
    ("files_removed", "file dihapus"),
    ("hash_algorithm", "algoritma hash"),
    ("host_os", "OS host"),
    ("identity", "identitas"),
    ("inaccessible", "tidak bisa dibuka"),
    ("install_size_bytes", "byte ukuran pemasangan"),
    ("installed_at", "dipasang pada"),
    ("kind", "jenis"),
    ("last_accessed", "terakhir diakses"),
    ("last_usage", "terakhir dipakai"),
    ("limitations", "batasan"),
    ("location", "lokasi"),
    ("logical_cpus", "CPU logis"),
    ("logical_redundant_bytes", "byte logis berlebih"),
    ("match_type", "jenis kecocokan"),
    ("max_bytes", "batas byte"),
    ("max_depth", "batas kedalaman"),
    ("max_files", "batas file"),
    ("memory_available_bytes", "byte memori tersedia"),
    ("memory_compressed_bytes", "byte memori terkompresi"),
    ("memory_free_bytes", "byte memori kosong"),
    ("memory_pressure_level", "tingkat tekanan memori"),
    ("memory_pressure_reason", "alasan tekanan memori"),
    ("memory_total_bytes", "total byte memori"),
    ("method", "cara"),
    ("modified", "diubah"),
    ("name", "nama"),
    ("observation_seconds", "detik pengamatan"),
    ("observed_impact", "dampak teramati"),
    ("os_version", "versi OS"),
    ("owner", "pemilik"),
    ("owning_app", "aplikasi pemilik"),
    ("path", "lokasi"),
    ("permissions", "izin"),
    ("physical_reclaimable_bytes", "byte fisik yang bisa kembali"),
    ("process_name", "nama proses"),
    ("processes_stopped", "proses dihentikan"),
    ("product", "produk"),
    ("reclaimable_bytes", "byte yang bisa kembali"),
    ("related_apps", "aplikasi terkait"),
    ("related_services", "layanan terkait"),
    ("retain_reason", "alasan dipertahankan"),
    ("review_status", "status tinjauan"),
    ("roots", "folder"),
    ("rss_bytes", "byte RSS"),
    ("running", "berjalan"),
    ("running_reason", "alasan status berjalan"),
    ("scan_id", "ID pindaian"),
    ("schema_version", "versi skema"),
    ("scope", "cakupan"),
    ("selected_features", "fitur dipilih"),
    ("size", "ukuran"),
    ("size_entries", "entri terukur"),
    ("size_limitations", "batasan ukuran"),
    ("size_method", "cara mengukur"),
    ("size_status", "status ukuran"),
    ("skipped", "dilewati"),
    ("source", "sumber"),
    ("startup_source", "sumber startup"),
    ("suggested_retain", "usulan dipertahankan"),
    ("swap_used_bytes", "byte swap terpakai"),
    ("system_app", "aplikasi sistem"),
    ("timestamp", "waktu"),
    ("tools", "alat"),
    ("uninstall_method", "cara mencopot"),
    ("updated_at", "diperbarui pada"),
    ("usage_provenance", "sumber pemakaian"),
    ("usage_reason", "alasan pemakaian"),
    ("usage_status", "status pemakaian"),
    ("version", "versi"),
    ("visited", "dikunjungi"),
];

fn label(lang: Lang, key: &str) -> String {
    let id = LABELS.iter().find(|(name, _)| *name == key);
    match (lang, id) {
        (Lang::Id, Some((_, id))) => (*id).to_owned(),
        _ => key.replace('_', " "),
    }
}

/// The words for a value that was not recorded, long and short.
fn not_collected(lang: Lang) -> &'static str {
    lang.pick(
        "UNKNOWN (not collected in this scan)",
        "TIDAK DIKETAHUI (tidak dikumpulkan di pindaian ini)",
    )
}

fn unknown(lang: Lang) -> &'static str {
    lang.pick("UNKNOWN", "TIDAK DIKETAHUI")
}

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

fn known(lang: Lang, v: &Value) -> String {
    if missing(v) {
        not_collected(lang).into()
    } else {
        shown(v)
    }
}

/// [`known`], escaped.
fn k(lang: Lang, v: &Value) -> String {
    md(&known(lang, v))
}

/// [`known`] for a sentence of this tool.
fn sentence(lang: Lang, v: &Value) -> String {
    lang.sentence(&known(lang, v)).into_owned()
}

/// [`known`] for a fixed code.
fn code(lang: Lang, v: &Value) -> String {
    lang.status(&known(lang, v)).to_owned()
}

fn brief(lang: Lang, v: &Value) -> String {
    if missing(v) {
        unknown(lang).into()
    } else {
        shown(v)
    }
}

fn boolean(lang: Lang, v: &Value) -> String {
    match v {
        Value::Bool(true) => lang.pick("Yes", "Ya").into(),
        Value::Bool(false) => lang.pick("No", "Tidak").into(),
        Value::String(s) if s == "[REDACTED]" => s.clone(),
        _ => unknown(lang).into(),
    }
}

/// The scan time, unless it is unreadable or unset.
fn instant(v: &Value) -> Option<Timestamp> {
    Timestamp::parse(v.as_str()?).ok().filter(|t| !t.is_zero())
}

/// `full` keeps the recorded text; otherwise only the date is shown.
fn date(lang: Lang, v: &Value, at: Option<&Timestamp>, full: bool) -> String {
    if missing(v) {
        return if full {
            not_collected(lang)
        } else {
            unknown(lang)
        }
        .into();
    }
    let recorded = shown(v);
    let Ok(d) = Timestamp::parse(&recorded) else {
        return recorded;
    };
    if d.is_zero() {
        return unknown(lang).into();
    }
    let (label, suffix) = if full {
        (recorded, lang.pick(" before scan", " sebelum pindaian"))
    } else {
        (d.to_rfc3339_nano()[..10].to_owned(), "")
    };
    match at.filter(|at| !d.is_after(at)) {
        Some(at) => format!(
            "{label} ({} {days}{suffix})",
            at.whole_days_since(&d),
            days = lang.pick("days", "hari")
        ),
        None => label,
    }
}

/// Decimal units beside the exact count, as Go shows sizes.
fn bytes(lang: Lang, v: &Value) -> String {
    let Value::Number(n) = v else {
        return known(lang, v);
    };
    let unit = lang.pick("bytes", "byte");
    let Some(i) = n.as_i64().filter(|i| *i >= 0) else {
        return format!("{} {unit}", shown(v));
    };
    let (scale, div) = match i {
        0..1_000 => return format!("{i} {unit}"),
        1_000..1_000_000 => ("KB", 1e3),
        1_000_000..1_000_000_000 => ("MB", 1e6),
        _ => ("GB", 1e9),
    };
    #[allow(clippy::cast_precision_loss)]
    let amount = i as f64 / div;
    format!("{amount:.2} {scale} ({i} {unit})")
}

fn app_size(lang: Lang, a: &Value) -> String {
    let size = &a["install_size_bytes"];
    let amount = if size.is_null() {
        unknown(lang).into()
    } else if a["size_status"] == "PARTIAL" {
        format!(
            "{least} {}",
            bytes(lang, size),
            least = lang.pick("at least", "setidaknya")
        )
    } else {
        bytes(lang, size)
    };
    format!(
        "{amount} / {}",
        lang.status(&brief(lang, &a["size_status"]))
    )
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
fn fields(lang: Lang, b: &mut String, data: &Value, skip: &str) {
    fn visit(
        lang: Lang,
        out: &mut BTreeMap<String, String>,
        data: &Value,
        prefix: &str,
        skip: &str,
    ) {
        for (key, v) in data.as_object().into_iter().flatten() {
            if !skip.is_empty() && key == skip {
                continue;
            }
            let label = format!("{prefix}{}", label(lang, key));
            let value = |v: &Value| {
                if SENTENCES.contains(&key.as_str()) {
                    sentence(lang, v)
                } else if CODES.contains(&key.as_str()) {
                    code(lang, v)
                } else if lang == Lang::Id && v.is_boolean() {
                    boolean(lang, v)
                } else {
                    known(lang, v)
                }
            };
            match v {
                Value::Object(_) => visit(lang, out, v, &format!("{label} / "), ""),
                Value::Array(list) if list.is_empty() => {
                    out.insert(
                        label,
                        lang.pick("None recorded", "Tidak ada catatan").into(),
                    );
                }
                Value::Array(list) => {
                    let parts: Vec<String> = list.iter().map(value).collect();
                    out.insert(label, parts.join("; "));
                }
                _ => {
                    out.insert(label, value(v));
                }
            }
        }
    }
    let mut flat = BTreeMap::new();
    visit(lang, &mut flat, data, "", skip);
    let rows: Vec<Vec<String>> = flat.into_iter().map(|(k, v)| vec![k, v]).collect();
    if !rows.is_empty() {
        table(
            b,
            &[
                lang.pick("Evidence field", "Field bukti"),
                lang.pick("Recorded value", "Nilai tercatat"),
            ],
            &rows,
        );
    }
}

/// Paths and names, as recorded.
fn raw_bullets(lang: Lang, b: &mut String, label: &str, v: &Value) {
    list(b, label, v, &|x| known(lang, x));
}

/// Sentences of this tool.
fn bullets(lang: Lang, b: &mut String, label: &str, v: &Value) {
    list(b, label, v, &|x| sentence(lang, x));
}

fn list(b: &mut String, label: &str, v: &Value, show: &dyn Fn(&Value) -> String) {
    let list = items(v);
    if list.is_empty() {
        return;
    }
    let _ = write!(b, "**{label}**\n\n");
    for x in list {
        let _ = writeln!(b, "- {}", md(&show(x)));
    }
    b.push('\n');
}

pub(crate) fn render(lang: Lang, r: &Value) -> String {
    let mut b = String::new();
    let at = instant(&r["timestamp"]);
    b.push_str(&format!(
        "# Agent Doctor For Your Devices — {title}\n\n",
        title = lang.pick("Review report", "Laporan tinjauan")
    ));
    let _ = write!(
        b,
        "{scan}: {} · Mode: {mode}\n\n",
        k(lang, &r["scan_id"]),
        scan = lang.pick("Scan", "Pindaian"),
        mode = lang.pick("READ-ONLY", "HANYA BACA")
    );
    b.push_str(&format!("{intro}\n\n", intro = lang.pick("Use these measurements, their sources and the questions below to decide what to inspect or keep. No finding approves uninstall or deletion. All items are retained; unknown values remain unknown.", "Pakai ukuran, sumbernya, dan pertanyaan di bawah untuk memutuskan apa yang diperiksa atau disimpan. Tidak ada temuan yang berarti izin mencopot atau menghapus. Semua item tetap ada; nilai yang tidak diketahui tetap ditulis tidak diketahui.")));
    for result in items(&r["results"]) {
        section(lang, &mut b, result, at.as_ref());
    }
    b.push_str(&format!(
        "## {heading}\n\n",
        heading = lang.pick("Scan provenance and scope", "Asal dan cakupan pindaian")
    ));
    fields(lang, &mut b, r, "results");
    let changes = &r["actual_changes"];
    let _ = writeln!(
        b,
        "{changes}: {} {files} / {} {apps} / {} {processes}.",
        shown(&changes["files_removed"]),
        shown(&changes["apps_uninstalled"]),
        shown(&changes["processes_stopped"]),
        changes = lang.pick("Changes", "Perubahan"),
        files = lang.pick("files removed", "file dihapus"),
        apps = lang.pick("apps uninstalled", "aplikasi dicopot"),
        processes = lang.pick("processes stopped", "proses dihentikan")
    );
    b
}

fn section(lang: Lang, b: &mut String, result: &Value, at: Option<&Timestamp>) {
    let feature = shown(&result["feature"]);
    let coverage = &result["coverage"];
    let findings = items(&result["findings"]);
    let _ = write!(
        b,
        "## {}\n\n{support}: {} · {covered}: {} · {found}: {}\n\n",
        md(lang.status(&feature)),
        md(&code(lang, &result["support"])),
        md(&code(lang, &coverage["status"])),
        findings.len(),
        support = lang.pick("Support", "Dukungan"),
        covered = lang.pick("Coverage", "Cakupan"),
        found = lang.pick("Findings", "Temuan")
    );
    if findings.is_empty() {
        b.push_str(if coverage["status"] == "COMPLETED" {
            lang.pick("No candidates found within the measured scope.\n\n", "Tidak ada kandidat di cakupan yang diukur.\n\n")
        } else {
            lang.pick("Collection was incomplete or unavailable; an empty list is not evidence of no issues.\n\n", "Pengumpulan tidak lengkap atau tidak tersedia; daftar kosong bukan bukti tidak ada masalah.\n\n")
        });
    }
    summary(lang, b, &feature, findings, at);
    let _ = write!(
        b,
        "{method}: {}\n\n",
        md(&sentence(lang, &result["collection_method"])),
        method = lang.pick("Collection method", "Cara pengumpulan")
    );
    fields(lang, b, coverage, "");
    bullets(
        lang,
        b,
        lang.pick("Coverage warnings", "Peringatan cakupan"),
        &result["warnings"],
    );
    bullets(
        lang,
        b,
        lang.pick("Collection errors", "Galat pengumpulan"),
        &result["errors"],
    );
    bullets(
        lang,
        b,
        lang.pick("Observations", "Pengamatan"),
        &result["observations"],
    );
    // `None` once an amount is missing, negative or the total overflows.
    let mut logical = Some(0i64);
    for f in findings {
        card(lang, b, &feature, f, at);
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
        "junk" => lang.pick("Candidate logical bytes", "Byte logis kandidat"),
        "duplicates" => lang.pick("Logical redundant bytes", "Byte logis berlebih"),
        _ => return,
    };
    let total = logical.map_or_else(
        || {
            lang.pick(
                "UNKNOWN (total exceeds representable range)",
                "TIDAK DIKETAHUI (jumlahnya di luar rentang)",
            )
            .into()
        },
        |n| n.to_string(),
    );
    let _ = write!(
        b,
        "{label}: {total}. {physical}\n\n",
        physical = lang.pick(
            "Physical reclaimable space: UNKNOWN.",
            "Ruang fisik yang bisa kembali: TIDAK DIKETAHUI."
        )
    );
}

fn card(lang: Lang, b: &mut String, feature: &str, f: &Value, at: Option<&Timestamp>) {
    // An application's title is its name.
    let title = if feature == "applications" {
        known(lang, &f["title"])
    } else {
        sentence(lang, &f["title"])
    };
    let _ = write!(
        b,
        "### {} — {}\n\n{risk}: {} · {confidence}: {} · {guidance}: {}\n\n",
        k(lang, &f["id"]),
        md(&title),
        md(&code(lang, &f["risk"])),
        md(&code(lang, &f["confidence"])),
        md(&code(lang, &f["recommendation"])),
        risk = lang.pick("Risk", "Risiko"),
        confidence = lang.pick("Confidence", "Keyakinan"),
        guidance = lang.pick("Guidance", "Saran")
    );
    let _ = write!(
        b,
        "**{why}:** {}\n\n**{consequences}:** {}\n\n**{manual}:** {}\n\n",
        md(&sentence(lang, &f["why_flagged"])),
        md(&sentence(lang, &f["possible_consequences"])),
        md(&sentence(lang, &f["manual_inspection"])),
        why = lang.pick("Why review", "Alasan ditinjau"),
        consequences = lang.pick("Possible consequences", "Kemungkinan akibat"),
        manual = lang.pick("Manual inspection", "Pemeriksaan manual")
    );
    raw_bullets(
        lang,
        b,
        lang.pick("Exact locations", "Lokasi persis"),
        &f["paths"],
    );
    bullets(lang, b, lang.pick("Evidence", "Bukti"), &f["evidence"]);
    bullets(
        lang,
        b,
        lang.pick("Limitations", "Batasan"),
        &f["limitations"],
    );
    decision(lang, b, &f["decision"]);
    match feature {
        "duplicates" => {
            let d = &f["duplicate"];
            members(lang, b, d, at);
            fields(lang, b, d, "members");
        }
        "junk" => fields(lang, b, &f["junk"], ""),
        "applications" => fields(lang, b, &f["application"], ""),
        "performance" => fields(lang, b, &f["performance"], ""),
        _ => {}
    }
}

fn absent(decision: &Value) -> bool {
    decision.as_object().is_none_or(serde_json::Map::is_empty)
}

fn summary(lang: Lang, b: &mut String, feature: &str, findings: &[Value], at: Option<&Timestamp>) {
    if findings.is_empty() {
        return;
    }
    let (headers, note): (&[&str], &str) = match feature {
        "applications" => (
            &[
                "ID",
                lang.pick("Application", "Aplikasi"),
                lang.pick("Version", "Versi"),
                lang.pick("Logical app size / measurement", "Ukuran logis aplikasi / pengukuran"),
                lang.pick("Last-used signal", "Sinyal terakhir dipakai"),
                lang.pick("Running", "Berjalan"),
                lang.pick("System / role", "Sistem / peran"),
                lang.pick("Risk / review state", "Risiko / status tinjauan"),
            ],
            lang.pick("Last-used metadata is a source-specific opening/launch signal, not complete activity history; its provenance and missing-data reasons are recorded in each application card. Missing data never proves that an application is unused. A PARTIAL size is a measured lower bound; package estimates and logical size do not promise physical storage recovery.\n\n", "Metadata terakhir dipakai adalah sinyal buka dari sumber tertentu, bukan riwayat aktivitas lengkap; sumber dan alasan data kosong dicatat di kartu tiap aplikasi. Data kosong tidak pernah membuktikan aplikasi tidak dipakai. Ukuran SEBAGIAN adalah batas bawah yang terukur; perkiraan paket dan ukuran logis bukan janji ruang fisik yang kembali.\n\n"),
        ),
        "junk" => (
            &[
                "ID",
                lang.pick("Exact path", "Lokasi persis"),
                lang.pick("Logical size", "Ukuran logis"),
                lang.pick("Modified / age", "Diubah / umur"),
                lang.pick("Category", "Kategori"),
                lang.pick("Risk / review state", "Risiko / status tinjauan"),
            ],
            lang.pick("Modification age is not last use. Confirm offline reuse, active work and backup needs before any future removal review.\n\n", "Umur perubahan bukan pemakaian terakhir. Pastikan dulu kebutuhan offline, pekerjaan aktif, dan cadangan sebelum mempertimbangkan penghapusan.\n\n"),
        ),
        "duplicates" => (
            &[
                lang.pick("Group ID", "ID kelompok"),
                lang.pick("Match", "Kecocokan"),
                lang.pick("Members", "Anggota"),
                lang.pick("Logical redundant size", "Ukuran logis berlebih"),
                lang.pick("Physical recovery", "Ruang fisik kembali"),
                lang.pick("Risk / review state", "Risiko / status tinjauan"),
            ],
            lang.pick("Review every member and its role. Matching content can be intentional backup or project/application data; none of these files is selected for deletion.\n\n", "Tinjau setiap anggota dan perannya. Isi yang sama bisa jadi cadangan yang disengaja atau data proyek/aplikasi; tidak ada file di sini yang dipilih untuk dihapus.\n\n"),
        ),
        "performance" => (
            &[
                "ID",
                lang.pick("Process / observation", "Proses / pengamatan"),
                lang.pick("CPU % (100% = one logical core)", "CPU % (100% = satu core logis)"),
                "RSS / working set",
                lang.pick("Window seconds", "Detik pengamatan"),
                lang.pick("Risk / review state", "Risiko / status tinjauan"),
            ],
            lang.pick("Rows are limited by collector coverage and are not a complete CPU ranking. RSS can include shared pages. Compare the actual observation window with the workload before diagnosing persistent slowness.\n\n", "Baris dibatasi oleh cakupan pengumpulan dan bukan peringkat CPU lengkap. RSS bisa memuat memori bersama. Bandingkan lama pengamatan dengan beban kerja sebelum menyimpulkan ada kelambatan yang menetap.\n\n"),
        ),
        _ => return,
    };
    let rows: Vec<Vec<String>> = findings
        .iter()
        .map(|f| {
            let state = if absent(&f["decision"]) {
                lang.pick("Not assessed in this scan", "Tidak dinilai di pindaian ini")
                    .into()
            } else {
                code(lang, &f["decision"]["state"])
            };
            let mut row = vec![known(lang, &f["id"])];
            row.extend(match feature {
                "applications" => {
                    let a = &f["application"];
                    vec![
                        known(lang, &a["name"]),
                        brief(lang, &a["version"]),
                        app_size(lang, a),
                        date(lang, &a["last_usage"], at, false),
                        boolean(lang, &a["running"]),
                        format!(
                            "{} / {}",
                            boolean(lang, &a["system_app"]),
                            code(lang, &a["app_role"])
                        ),
                    ]
                }
                "junk" => {
                    let file = &f["junk"]["file"];
                    vec![
                        known(lang, &file["path"]),
                        bytes(lang, &file["size"]),
                        date(lang, &file["modified"], at, true),
                        code(lang, &f["junk"]["category"]),
                    ]
                }
                "duplicates" => {
                    let d = &f["duplicate"];
                    vec![
                        code(lang, &d["match_type"]),
                        items(&d["members"]).len().to_string(),
                        bytes(lang, &d["logical_redundant_bytes"]),
                        bytes(lang, &d["physical_reclaimable_bytes"]),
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
                        if p["process_name"].is_null() {
                            sentence(lang, name)
                        } else {
                            known(lang, name)
                        },
                        known(lang, &p["cpu_percent"]),
                        bytes(lang, &p["rss_bytes"]),
                        known(lang, &p["observation_seconds"]),
                    ]
                }
            });
            row.push(format!("{} / {state}", code(lang, &f["risk"])));
            row
        })
        .collect();
    table(b, headers, &rows);
    b.push_str(note);
}

fn decision(lang: Lang, b: &mut String, d: &Value) {
    if absent(d) {
        b.push_str(&format!("**{heading}:** {text}\n\n", heading = lang.pick("Decision preparation", "Persiapan keputusan"), text = lang.pick("Not assessed in this stored scan. Review the recorded evidence and collect missing facts before a later action.", "Tidak dinilai di pindaian tersimpan ini. Tinjau bukti yang tercatat dan lengkapi fakta yang belum ada sebelum tindakan apa pun.")));
        return;
    }
    let _ = write!(
        b,
        "**{heading}:** {} · {choice}: {} · {kind}: {}\n\n",
        md(&code(lang, &d["state"])),
        md(&code(lang, &d["suggested_choice"])),
        md(&code(lang, &d["action_type"])),
        heading = lang.pick("Decision preparation", "Persiapan keputusan"),
        choice = lang.pick("Suggested choice", "Pilihan yang disarankan"),
        kind = lang.pick("Review type", "Jenis tinjauan")
    );
    bullets(
        lang,
        b,
        lang.pick("Reasons for this choice", "Alasan pilihan ini"),
        &d["reasons"],
    );
    bullets(
        lang,
        b,
        lang.pick("Missing evidence", "Bukti yang belum ada"),
        &d["missing_evidence"],
    );
    bullets(
        lang,
        b,
        lang.pick("Before any later action", "Sebelum tindakan apa pun"),
        &d["action_blockers"],
    );
    bullets(
        lang,
        b,
        lang.pick(
            "Questions for your decision",
            "Pertanyaan untuk keputusanmu",
        ),
        &d["questions"],
    );
    bullets(
        lang,
        b,
        lang.pick("Next review steps", "Langkah tinjauan berikutnya"),
        &d["next_steps"],
    );
    let _ = write!(
        b,
        "{label}: {}. {note}\n\n",
        md(&bytes(lang, &d["potential_logical_bytes"])),
        label = lang.pick(
            "Potential logical bytes under review",
            "Byte logis yang ditinjau"
        ),
        note = lang.pick(
            "This is not a physical recovery estimate or action approval.",
            "Ini bukan perkiraan ruang fisik yang kembali atau persetujuan tindakan."
        )
    );
}

fn members(lang: Lang, b: &mut String, d: &Value, at: Option<&Timestamp>) {
    let rows: Vec<Vec<String>> = items(&d["members"])
        .iter()
        .map(|m| {
            let flags = ["hardlink", "symlink", "sparse", "clone", "cloud"]
                .map(|flag| format!("{flag}={}", boolean(lang, &m[flag])));
            vec![
                known(lang, &m["path"]),
                bytes(lang, &m["size"]),
                date(lang, &m["modified"], at, true),
                flags.join("; "),
                format!(
                    "{} / {}",
                    known(lang, &m["device"]),
                    known(lang, &m["identity"])
                ),
            ]
        })
        .collect();
    table(
        b,
        &[
            lang.pick("Member exact path", "Lokasi persis anggota"),
            lang.pick("Logical size", "Ukuran logis"),
            lang.pick("Modified / age", "Diubah / umur"),
            lang.pick(
                "Link / allocation observations",
                "Pengamatan link / alokasi",
            ),
            lang.pick("Device / file identity", "Identitas perangkat / file"),
        ],
        &rows,
    );
}
