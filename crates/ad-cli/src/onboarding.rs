//! The optional conversation before an interactive scan, in English or, with
//! `--lang id`, in Go's Indonesian wording (`onboarding.go`). Names and symptoms stay here: only explicit device, feature
//! and folder answers reach the scan, and neither is ever a report field.

use std::io::{self, BufRead, Read, Write};
use std::time::Duration;

use ad_features::run::{Checked, needs_scope};
use ad_lang::Lang;
use ad_model::{Environment, FEATURES};
use ad_report::text;

use crate::flags::{Flags, show_duration};

const MAX_ANSWER: usize = 8192;

/// Why the conversation ended without a scan.
#[derive(Debug, PartialEq, Eq)]
pub enum Stop {
    Cancelled,
    Refused(String),
}

impl From<io::Error> for Stop {
    fn from(e: io::Error) -> Self {
        Self::Refused(e.to_string())
    }
}

/// One trimmed line. The end of input counts as cancelling.
pub fn read_answer(input: &mut dyn BufRead) -> Result<String, Stop> {
    let mut line = Vec::new();
    let limit = MAX_ANSWER as u64 + 1;
    let read = input.take(limit).read_until(b'\n', &mut line);
    if line.len() > MAX_ANSWER {
        return Err(Stop::Refused("response exceeds 8192 bytes".into()));
    }
    if line.is_empty() || read.is_err() {
        return Err(Stop::Cancelled);
    }
    Ok(String::from_utf8_lossy(&line).trim().to_owned())
}

fn one_of(answer: &str, words: &[&str]) -> bool {
    words.contains(&answer.trim().to_lowercase().as_str())
}

fn cancelled(answer: &str) -> bool {
    one_of(
        answer,
        &[
            "cancel",
            "stop",
            "stop everything",
            "later",
            "postpone",
            "batal",
            "batalkan",
            "berhenti",
            "stop dulu",
            "cukup",
            "nanti",
            "tunda",
            "selesai",
        ],
    )
}

pub fn affirmative(answer: &str) -> bool {
    one_of(answer, &["ya", "iya", "y", "yes", "lanjut", "mulai"])
}

fn negative(answer: &str) -> bool {
    one_of(
        answer,
        &["tidak", "nggak", "ngga", "gak", "ga", "no", "n", "jangan"],
    )
}

fn skipped(answer: &str) -> bool {
    negative(answer) || one_of(answer, &["", "skip", "lewati", "lanjut", "tidak usah", "-"])
}

/// The chosen OS (empty: detect it), or `None` if the answer is unclear.
fn system_choice(answer: &str) -> Option<&'static str> {
    Some(match answer.trim().to_lowercase().as_str() {
        "1" | "macos" | "mac os" | "mac" | "darwin" | "os x" | "osx" => "darwin",
        "2" | "windows" | "win" => "windows",
        "3" | "linux" => "linux",
        "4" | "chromeos" | "chrome os" | "chromebook" => "chromeos",
        "" | "5" | "detect" | "detect for me" | "bantu deteksi" | "deteksi" | "otomatis"
        | "deteksi otomatis" | "skip" | "lewati" => "",
        _ => return None,
    })
}

/// The chosen features without repeats, or `None` if any part is unclear.
pub fn feature_choices(answer: &str) -> Option<Vec<&'static str>> {
    let mut chosen = Vec::new();
    let mut all = false;
    for part in answer.trim().to_lowercase().split(',') {
        let feature = match part.trim() {
            "1" | "junk" | "file sisa" | "file sampah" | "cache" => "junk",
            "2" | "performance" | "performa" => "performance",
            "3" | "applications" | "aplikasi" | "apps" => "applications",
            "4" | "duplicates" | "duplikat" => "duplicates",
            "5" | "all" | "semua" => {
                all = true;
                continue;
            }
            _ => return None,
        };
        if !chosen.contains(&feature) {
            chosen.push(feature);
        }
    }
    Some(if all { FEATURES.to_vec() } else { chosen })
}

fn os_label(lang: Lang, os: &str) -> String {
    match os {
        "darwin" => "macOS".into(),
        "windows" => "Windows".into(),
        "linux" => "Linux".into(),
        "chromeos" => "ChromeOS".into(),
        "unknown" | "" => lang.pick("not known", "belum diketahui").into(),
        other => text(other),
    }
}

fn yes_no(lang: Lang, yes: bool) -> &'static str {
    if yes {
        lang.pick("yes", "ya")
    } else {
        lang.pick("no", "tidak")
    }
}

fn feature_label(lang: Lang, feature: &str) -> String {
    match feature {
        "junk" => lang.pick("junk files", "file sisa").into(),
        "performance" => lang.pick("performance", "performa").into(),
        "applications" => lang.pick("applications", "aplikasi").into(),
        "duplicates" => lang.pick("duplicates", "duplikat").into(),
        other => text(other),
    }
}

/// Asks the questions and stores the explicit answers in `flags`.
pub fn onboard(
    lang: Lang,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
    env: &Environment,
    flags: &mut Flags,
) -> Result<(), Stop> {
    writeln!(
        out,
        "{}",
        lang.pick(
            "Hi, welcome to Agent Doctor!",
            "Hai, selamat datang di Agent Doctor!"
        )
    )?;
    writeln!(
        out,
        "{}", lang.pick("I will help you check this device, from storage to performance, and then choose the steps that fit. We will take it slowly.", "Aku bantu kamu cek kondisi perangkat, dari storage sampai performa, lalu pilih langkah yang cocok. Kita mulai pelan-pelan, ya.")
    )?;
    writeln!(
        out,
        "{}", lang.pick("The first check only reads device data. If you later want to delete or uninstall something, you still choose the target and approve its plan first.", "Cek awal cuma baca data perangkat. Kalau nanti mau hapus atau uninstall, kamu tetap pilih target dan setujui rencananya dulu.")
    )?;
    introduce(lang, input, out)?;
    choose_device(lang, input, out, env)?;
    flags.confirm_environment = true;
    let features = loop {
        let answer = ask(
            input,
            out,
            lang.pick("What should we check?\n1. Junk files (junk) — caches, temporary files or old installers\n2. Performance — CPU, RAM, storage and the startup information available\n3. Applications — size, evidence of last opening and review details\n4. Duplicates — files with the same content; they are read to verify this\n5. All\nChoose a number or a feature name. You can pick several, separated by commas; for example 1,3.", "Mau kita cek yang mana?\n1. File sisa (junk) — cache, file sementara, atau installer lama\n2. Performa — CPU, RAM, storage, dan info startup yang tersedia\n3. Aplikasi — ukuran, bukti terakhir dibuka, dan info buat review\n4. Duplikat — file dengan isi sama; isinya dibaca untuk verifikasi\n5. Semua\nPilih nomor atau nama fitur. Boleh beberapa, pisahkan dengan koma; contoh 1,3."),
        )?;
        if let Some(features) = feature_choices(&answer) {
            break features;
        }
        writeln!(
            out,
            "{}",
            lang.pick(
                "Please choose one of the features above. Your choices have not changed.",
                "Pilih dulu salah satu fitur tadi, ya. Pilihanmu belum aku ubah."
            )
        )?;
    };
    flags.all = false;
    flags.feature = features.join(",");
    loop {
        let answer = ask(
            input,
            out,
            lang.pick("How should we go through the results?\n1. Check + review guidance (default)\n2. Check + report only\nPress Enter for option 1.", "Enaknya hasilnya mau dibahas gimana?\n1. Cek + panduan review (default)\n2. Cek + laporan saja\nEnter buat pilihan 1."),
        )?;
        let known = [
            "", "1", "review", "panduan", "lewati", "skip", "2", "report", "laporan",
        ];
        if one_of(&answer, &known) {
            break;
        }
        writeln!(
            out,
            "{}",
            lang.pick(
                "Please choose 1 for review guidance or 2 for the report only.",
                "Pilih 1 buat panduan review atau 2 buat laporan saja, ya."
            )
        )?;
    }
    if features.iter().any(|f| needs_scope(f)) {
        flags.scope = vec![choose_folder(lang, input, out)?];
    }
    Ok(())
}

fn ask(input: &mut dyn BufRead, out: &mut dyn Write, question: &str) -> Result<String, Stop> {
    writeln!(out, "{question}")?;
    out.flush()?;
    let answer = read_answer(input)?;
    if cancelled(&answer) {
        return Err(Stop::Cancelled);
    }
    Ok(answer)
}

/// Optional name and symptom, used only to talk in this session.
fn introduce(lang: Lang, input: &mut dyn BufRead, out: &mut dyn Write) -> Result<(), Stop> {
    loop {
        let name = ask(
            input,
            out,
            lang.pick("What should I call you? (Optional; press Enter or type skip to skip.)", "Biar ngobrolnya enak, aku panggil kamu siapa? (Opsional; Enter atau ketik lewati kalau mau skip.)"),
        )?;
        if skipped(&name) {
            writeln!(
                out,
                "{}",
                lang.pick(
                    "All right, let us go straight on.",
                    "Boleh, kita langsung lanjut aja."
                )
            )?;
            break;
        }
        if name.chars().count() > 40 {
            writeln!(
                out,
                "{}",
                lang.pick(
                    "A name of up to 40 characters is enough. You can also skip this.",
                    "Nama panggilan cukup sampai 40 karakter, ya. Kamu juga boleh lewati."
                )
            )?;
            continue;
        }
        writeln!(
            out,
            "{hello} {}! {only}",
            text(&name),
            hello = lang.pick("Nice to meet you,", "Senang kenal kamu,"),
            only = lang.pick(
                "This name is only used to greet you in this session.",
                "Nama panggilan ini cuma dipakai buat menyapa di sesi ini."
            )
        )?;
        break;
    }
    let issue = ask(
        input,
        out,
        lang.pick("What would you like help with? For example a slow device, full storage or a routine check. (Optional; press Enter or type skip to choose a check right away.)", "Lagi pengin dibantu soal apa? Misalnya perangkat terasa lemot, storage penuh, atau cek rutin. (Opsional; Enter atau lewati buat langsung pilih pemeriksaan.)"),
    )?;
    if !skipped(&issue) {
        writeln!(
            out,
            "{}", lang.pick("OK, we will compare that with the results later. First choose what to check.", "Oke, nanti kita cocokkan keluhan itu dengan hasil cek. Sekarang pilih dulu apa yang mau diperiksa.")
        )?;
    }
    Ok(())
}

fn choose_device(
    lang: Lang,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
    env: &Environment,
) -> Result<(), Stop> {
    let target = loop {
        let answer = ask(
            input,
            out,
            lang.pick("Which OS does the device you want to check use?\n1. macOS\n2. Windows\n3. Linux\n4. ChromeOS\n5. Detect for me (default)\nChoose a number or an OS name; press Enter to detect it.", "Perangkat yang mau kita cek pakai OS apa?\n1. macOS\n2. Windows\n3. Linux\n4. ChromeOS\n5. Bantu deteksi (default)\nPilih nomor atau nama OS; Enter buat deteksi otomatis."),
        )?;
        if let Some(target) = system_choice(&answer) {
            break target;
        }
        writeln!(
            out,
            "{}", lang.pick("I did not understand that OS choice. No check has started; please choose one of the options above.", "Aku belum nangkap pilihan OS-nya. Belum ada pemeriksaan yang dimulai; pilih salah satu opsi tadi, ya.")
        )?;
    };
    let question = format!(
        "{host} {}; {runs} {} ({}), {remote} {}. {confirm}",
        os_label(lang, &env.host_os),
        os_label(lang, &env.os),
        text(&env.kind),
        yes_no(lang, env.remote),
        host = lang.pick("I detected the host", "Aku mendeteksi host"),
        runs = lang.pick("this CLI runs on", "CLI ini jalan di"),
        remote = lang.pick("remote session:", "sesi remote:"),
        confirm = lang.pick(
            "Is this the device you want to check? (yes/no)",
            "Ini perangkat yang mau kamu cek? (ya/tidak)"
        )
    );
    loop {
        let answer = ask(input, out, &question)?;
        if affirmative(&answer) {
            break;
        }
        if negative(&answer) {
            return Err(Stop::Cancelled);
        }
        writeln!(
            out,
            "{}",
            lang.pick(
                "I have not continued. Type yes if this is the right device, or no to stop.",
                "Belum aku lanjutkan. Ketik ya kalau perangkatnya benar, atau tidak buat berhenti."
            )
        )?;
    }
    if !target.is_empty() && target != env.host_os && target != env.os {
        return Err(Stop::Refused(lang.pick("the OS you chose differs from the detected environment. Run Agent Doctor on the device you want to check; no scan has started", "OS pilihanmu berbeda dari lingkungan yang terdeteksi. Jalankan Agent Doctor di perangkat yang ingin kamu cek; belum ada scan dimulai").into()));
    }
    Ok(())
}

fn choose_folder(lang: Lang, input: &mut dyn BufRead, out: &mut dyn Write) -> Result<String, Stop> {
    loop {
        let path = ask(
            input,
            out,
            lang.pick("Which folder may I check? Type its location, for example ~/Downloads. Protected and cloud folders, symlinks and other volumes are still skipped.", "Folder mana yang boleh aku periksa? Tulis lokasinya, misalnya ~/Downloads. Folder terlindungi/cloud, symlink, dan volume lain tetap dilewati."),
        )?;
        if path.is_empty() {
            writeln!(
                out,
                "{}", lang.pick("I need a clear folder first. Type its location, or type cancel.", "Aku perlu pilihan folder yang jelas dulu. Boleh tulis lokasinya atau ketik batal.")
            )?;
            continue;
        }
        // Checked before `~` is expanded, so expansion cannot hide it.
        if path.split(['/', '\\']).any(|part| part == "..") {
            writeln!(
                out,
                "{}",
                lang.pick(
                    "Please type the full folder location without .., so the scope is clear.",
                    "Tulis lokasi folder lengkap tanpa .., ya, supaya cakupannya jelas."
                )
            )?;
            continue;
        }
        let path = match path.strip_prefix('~') {
            Some(rest) if rest.is_empty() || rest.starts_with(['/', '\\']) => {
                let home = ad_platform::home()
                    .ok_or_else(|| Stop::Refused("$HOME is not defined".into()))?;
                home.join(rest.trim_start_matches(['/', '\\']))
                    .to_string_lossy()
                    .into_owned()
            }
            _ => path,
        };
        match ad_safety::root(&path) {
            Ok(approved) => return Ok(approved),
            Err(e) => writeln!(
                out,
                "{refused} {}\n{again}",
                text(&e.to_string()),
                refused = lang.pick(
                    "That folder cannot be used:",
                    "Folder itu belum bisa dipakai:"
                ),
                again = lang.pick(
                    "Try another location, or type cancel.",
                    "Coba lokasi lain, atau ketik batal."
                )
            )?,
        }
    }
}

/// Repeats every choice before the final confirmation.
pub fn summary(
    lang: Lang,
    out: &mut dyn Write,
    env: &Environment,
    checked: &Checked,
    flags: &Flags,
) -> Result<(), Stop> {
    let names: Vec<String> = checked
        .features
        .iter()
        .map(|f| feature_label(lang, f))
        .collect();
    let scope = &checked.scope;
    writeln!(
        out,
        "{}",
        lang.pick(
            "OK, before we start, let us confirm the choices:",
            "Oke, sebelum mulai, kita pastikan pilihannya dulu:"
        )
    )?;
    writeln!(
        out,
        "- Host: {}; CLI: {}; {environment}: {}; remote: {}",
        os_label(lang, &env.host_os),
        os_label(lang, &env.os),
        text(&env.kind),
        yes_no(lang, env.remote),
        environment = lang.pick("environment", "lingkungan")
    )?;
    writeln!(
        out,
        "- {checks}: {}",
        names.join(", "),
        checks = lang.pick("To check", "Yang dicek")
    )?;
    if scope.roots.is_empty() {
        writeln!(
            out,
            "{}",
            lang.pick(
                "- Scope: metadata of the chosen features; no general folder walk.",
                "- Cakupan: metadata fitur yang kamu pilih; tidak ada penelusuran folder umum."
            )
        )?;
    }
    for root in scope.roots.iter() {
        writeln!(out, "- Folder: {}", text(root))?;
    }
    writeln!(
        out,
        "{}", lang.pick("- Protected folders, recognized cloud folders, symlinks and other volumes are still skipped.", "- Folder terlindungi, cloud yang dikenali, symlink, dan perpindahan volume tetap dilewati.")
    )?;
    for path in scope.exclusions.iter() {
        writeln!(
            out,
            "- {also}: {}",
            text(path),
            also = lang.pick("Also excluded", "Pengecualian tambahan")
        )?;
    }
    let show = |d: Duration| show_duration(d);
    writeln!(
        out,
        "- {limits}: {} {entries}, {depth} {}, {reading} {} {unit}, {time} {}; {sample} {}.",
        scope.max_files,
        scope.max_depth,
        scope.max_bytes,
        show(checked.timeout),
        show(checked.sample),
        limits = lang.pick("Limits", "Batas"),
        entries = lang.pick("entries", "entri"),
        depth = lang.pick("depth", "kedalaman"),
        reading = lang.pick("reading at most", "pembacaan isi maksimal"),
        unit = lang.pick("bytes", "byte"),
        time = lang.pick("time", "waktu"),
        sample = lang.pick("CPU sample", "sampel CPU")
    )?;
    if flags.store {
        let dir = if flags.data_dir.is_empty() {
            ad_session::default_dir()
                .map_err(|e| {
                    Stop::Refused(format!(
                        "{dir}: {e}",
                        dir = lang.pick(
                            "the report location could not be determined",
                            "lokasi laporan belum bisa ditentukan"
                        )
                    ))
                })?
                .to_string_lossy()
                .into_owned()
        } else {
            flags.data_dir.clone()
        };
        writeln!(
            out,
            "- {saved}: {}",
            text(&dir),
            saved = lang.pick(
                "The report is saved locally in",
                "Laporan disimpan lokal di"
            )
        )?;
    } else {
        writeln!(
            out,
            "{}",
            lang.pick(
                "- The result is shown in the terminal; no report file is saved.",
                "- Hasil tampil di terminal; laporan tidak disimpan ke file."
            )
        )?;
    }
    writeln!(
        out,
        "{}",
        lang.pick(
            "This check only reads device data. Start now? (yes/no)",
            "Pemeriksaan ini cuma baca data perangkat. Lanjut cek sekarang? (ya/tidak)"
        )
    )?;
    out.flush()?;
    Ok(())
}
