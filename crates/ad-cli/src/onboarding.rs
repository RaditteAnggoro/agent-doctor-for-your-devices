//! The optional Indonesian conversation before an interactive scan (Go's
//! `onboarding.go`). Names and symptoms stay here: only explicit device, feature
//! and folder answers reach the scan, and neither is ever a report field.

use std::io::{self, BufRead, Read, Write};
use std::time::Duration;

use ad_features::run::{Checked, needs_scope};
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
fn feature_choices(answer: &str) -> Option<Vec<&'static str>> {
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

fn os_label(os: &str) -> String {
    match os {
        "darwin" => "macOS".into(),
        "windows" => "Windows".into(),
        "linux" => "Linux".into(),
        "chromeos" => "ChromeOS".into(),
        "unknown" | "" => "belum diketahui".into(),
        other => text(other),
    }
}

fn yes_no(yes: bool) -> &'static str {
    if yes { "ya" } else { "tidak" }
}

fn feature_label(feature: &str) -> String {
    match feature {
        "junk" => "file sisa".into(),
        "performance" => "performa".into(),
        "applications" => "aplikasi".into(),
        "duplicates" => "duplikat".into(),
        other => text(other),
    }
}

/// Asks the questions and stores the explicit answers in `flags`.
pub fn onboard(
    input: &mut dyn BufRead,
    out: &mut dyn Write,
    env: &Environment,
    flags: &mut Flags,
) -> Result<(), Stop> {
    writeln!(out, "Hai, selamat datang di Agent Doctor!")?;
    writeln!(
        out,
        "Aku bantu kamu cek kondisi perangkat, dari storage sampai performa, lalu pilih langkah yang cocok. Kita mulai pelan-pelan, ya."
    )?;
    writeln!(
        out,
        "Cek awal cuma baca data perangkat. Kalau nanti mau hapus atau uninstall, kamu tetap pilih target dan setujui rencananya dulu."
    )?;
    introduce(input, out)?;
    choose_device(input, out, env)?;
    flags.confirm_environment = true;
    let features = loop {
        let answer = ask(
            input,
            out,
            "Mau kita cek yang mana?\n1. File sisa (junk) — cache, file sementara, atau installer lama\n2. Performa — CPU, RAM, storage, dan info startup yang tersedia\n3. Aplikasi — ukuran, bukti terakhir dibuka, dan info buat review\n4. Duplikat — file dengan isi sama; isinya dibaca untuk verifikasi\n5. Semua\nPilih nomor atau nama fitur. Boleh beberapa, pisahkan dengan koma; contoh 1,3.",
        )?;
        if let Some(features) = feature_choices(&answer) {
            break features;
        }
        writeln!(
            out,
            "Pilih dulu salah satu fitur tadi, ya. Pilihanmu belum aku ubah."
        )?;
    };
    flags.all = false;
    flags.feature = features.join(",");
    loop {
        let answer = ask(
            input,
            out,
            "Enaknya hasilnya mau dibahas gimana?\n1. Cek + panduan review (default)\n2. Cek + laporan saja\nEnter buat pilihan 1.",
        )?;
        let known = [
            "", "1", "review", "panduan", "lewati", "skip", "2", "report", "laporan",
        ];
        if one_of(&answer, &known) {
            break;
        }
        writeln!(
            out,
            "Pilih 1 buat panduan review atau 2 buat laporan saja, ya."
        )?;
    }
    if features.iter().any(|f| needs_scope(f)) {
        flags.scope = vec![choose_folder(input, out)?];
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
fn introduce(input: &mut dyn BufRead, out: &mut dyn Write) -> Result<(), Stop> {
    loop {
        let name = ask(
            input,
            out,
            "Biar ngobrolnya enak, aku panggil kamu siapa? (Opsional; Enter atau ketik lewati kalau mau skip.)",
        )?;
        if skipped(&name) {
            writeln!(out, "Boleh, kita langsung lanjut aja.")?;
            break;
        }
        if name.chars().count() > 40 {
            writeln!(
                out,
                "Nama panggilan cukup sampai 40 karakter, ya. Kamu juga boleh lewati."
            )?;
            continue;
        }
        writeln!(
            out,
            "Senang kenal kamu, {}! Nama panggilan ini cuma dipakai buat menyapa di sesi ini.",
            text(&name)
        )?;
        break;
    }
    let issue = ask(
        input,
        out,
        "Lagi pengin dibantu soal apa? Misalnya perangkat terasa lemot, storage penuh, atau cek rutin. (Opsional; Enter atau lewati buat langsung pilih pemeriksaan.)",
    )?;
    if !skipped(&issue) {
        writeln!(
            out,
            "Oke, nanti kita cocokkan keluhan itu dengan hasil cek. Sekarang pilih dulu apa yang mau diperiksa."
        )?;
    }
    Ok(())
}

fn choose_device(
    input: &mut dyn BufRead,
    out: &mut dyn Write,
    env: &Environment,
) -> Result<(), Stop> {
    let target = loop {
        let answer = ask(
            input,
            out,
            "Perangkat yang mau kita cek pakai OS apa?\n1. macOS\n2. Windows\n3. Linux\n4. ChromeOS\n5. Bantu deteksi (default)\nPilih nomor atau nama OS; Enter buat deteksi otomatis.",
        )?;
        if let Some(target) = system_choice(&answer) {
            break target;
        }
        writeln!(
            out,
            "Aku belum nangkap pilihan OS-nya. Belum ada pemeriksaan yang dimulai; pilih salah satu opsi tadi, ya."
        )?;
    };
    let question = format!(
        "Aku mendeteksi host {}; CLI ini jalan di {} ({}), sesi remote: {}. Ini perangkat yang mau kamu cek? (ya/tidak)",
        os_label(&env.host_os),
        os_label(&env.os),
        text(&env.kind),
        yes_no(env.remote)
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
            "Belum aku lanjutkan. Ketik ya kalau perangkatnya benar, atau tidak buat berhenti."
        )?;
    }
    if !target.is_empty() && target != env.host_os && target != env.os {
        return Err(Stop::Refused("OS pilihanmu berbeda dari lingkungan yang terdeteksi. Jalankan Agent Doctor di perangkat yang ingin kamu cek; belum ada scan dimulai".into()));
    }
    Ok(())
}

fn choose_folder(input: &mut dyn BufRead, out: &mut dyn Write) -> Result<String, Stop> {
    loop {
        let path = ask(
            input,
            out,
            "Folder mana yang boleh aku periksa? Tulis lokasinya, misalnya ~/Downloads. Folder terlindungi/cloud, symlink, dan volume lain tetap dilewati.",
        )?;
        if path.is_empty() {
            writeln!(
                out,
                "Aku perlu pilihan folder yang jelas dulu. Boleh tulis lokasinya atau ketik batal."
            )?;
            continue;
        }
        // Checked before `~` is expanded, so expansion cannot hide it.
        if path.split(['/', '\\']).any(|part| part == "..") {
            writeln!(
                out,
                "Tulis lokasi folder lengkap tanpa .., ya, supaya cakupannya jelas."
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
                "Folder itu belum bisa dipakai: {}\nCoba lokasi lain, atau ketik batal.",
                text(&e.to_string())
            )?,
        }
    }
}

/// Repeats every choice before the final confirmation.
pub fn summary(
    out: &mut dyn Write,
    env: &Environment,
    checked: &Checked,
    flags: &Flags,
) -> Result<(), Stop> {
    let names: Vec<String> = checked.features.iter().map(|f| feature_label(f)).collect();
    let scope = &checked.scope;
    writeln!(out, "Oke, sebelum mulai, kita pastikan pilihannya dulu:")?;
    writeln!(
        out,
        "- Host: {}; CLI: {}; lingkungan: {}; remote: {}",
        os_label(&env.host_os),
        os_label(&env.os),
        text(&env.kind),
        yes_no(env.remote)
    )?;
    writeln!(out, "- Yang dicek: {}", names.join(", "))?;
    if scope.roots.is_empty() {
        writeln!(
            out,
            "- Cakupan: metadata fitur yang kamu pilih; tidak ada penelusuran folder umum."
        )?;
    }
    for root in scope.roots.iter() {
        writeln!(out, "- Folder: {}", text(root))?;
    }
    writeln!(
        out,
        "- Folder terlindungi, cloud yang dikenali, symlink, dan perpindahan volume tetap dilewati."
    )?;
    for path in scope.exclusions.iter() {
        writeln!(out, "- Pengecualian tambahan: {}", text(path))?;
    }
    let show = |d: Duration| show_duration(d);
    writeln!(
        out,
        "- Batas: {} entri, kedalaman {}, pembacaan isi maksimal {} byte, waktu {}; sampel CPU {}.",
        scope.max_files,
        scope.max_depth,
        scope.max_bytes,
        show(checked.timeout),
        show(checked.sample)
    )?;
    if flags.store {
        let dir = if flags.data_dir.is_empty() {
            ad_session::default_dir()
                .map_err(|e| Stop::Refused(format!("lokasi laporan belum bisa ditentukan: {e}")))?
                .to_string_lossy()
                .into_owned()
        } else {
            flags.data_dir.clone()
        };
        writeln!(out, "- Laporan disimpan lokal di: {}", text(&dir))?;
    } else {
        writeln!(
            out,
            "- Hasil tampil di terminal; laporan tidak disimpan ke file."
        )?;
    }
    writeln!(
        out,
        "Pemeriksaan ini cuma baca data perangkat. Lanjut cek sekarang? (ya/tidak)"
    )?;
    out.flush()?;
    Ok(())
}
