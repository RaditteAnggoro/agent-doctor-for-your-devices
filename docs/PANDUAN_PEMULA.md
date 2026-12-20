# Panduan untuk pengguna baru

Panduan singkat ini memakai **CLI Go**, produk yang dipakai sekarang. Versi Rust
(`agent-doctor-rs`) sudah punya perintah yang sama,
tapi masih dalam pengembangan. Rincian lengkap ada
di [README](../README.md) dan [REPORTING](REPORTING.md).

## 1. Pasang

Kamu butuh Go 1.26 atau lebih baru dan Git. Tidak perlu modul pihak ketiga,
Python, Node, atau API berbayar.

```sh
git clone https://github.com/RaditteAnggoro/agent-doctor-for-your-devices.git
cd agent-doctor-for-your-devices
go build -trimpath -buildvcs=false -o bin/agent-doctor ./cmd/agent-doctor
./bin/agent-doctor doctor
```

Di Windows PowerShell, pakai `-o bin/agent-doctor.exe`, lalu jalankan
`.\bin\agent-doctor.exe doctor`.

`doctor` menunjukkan lingkungan yang terdeteksi: macOS, Linux, Windows, WSL,
Crostini, kontainer, atau remote. Baca hasilnya dulu sebelum memindai. Pindaian di
WSL, Crostini, remote, dan kontainer butuh `--confirm-environment`, karena yang
terukur hanya lingkungan itu, bukan komputer induknya.

## 2. Cara paling gampang: mode ngobrol

```sh
./bin/agent-doctor scan --interactive
```

Kamu akan ditanya nama panggilan dan keluhanmu. Dua pertanyaan ini boleh dilewati
dengan Enter atau `lewati`. Setelah itu pilih perangkat dan apa yang mau dicek.
Ketik `batal` atau `stop` kapan saja untuk berhenti. Jawaban santai seperti "ya"
tidak pernah dianggap persetujuan untuk menghapus apa pun.

## 3. Pindai folder tertentu

Kamu wajib menyebut folder dengan `--scope`, karena aplikasi ini tidak pernah
memindai seluruh disk:

```sh
./bin/agent-doctor scan --feature junk,duplicates --scope ~/Downloads --store
```

| Opsi | Gunanya |
| --- | --- |
| `--store` | Menyimpan hasil untuk ditinjau nanti. Tanpa opsi ini, hasil hanya tampil di layar. |
| `--exclude DIR` | Melewati folder tertentu. Boleh dipakai berkali-kali. |
| `--feature performance` | Melihat pemakaian CPU dan memori. |
| `--feature applications` | Melihat aplikasi yang terpasang. |
| `--data-dir DIR` | Memilih folder privat untuk menyimpan sesi. |

## 4. Tinjau hasilnya

Setiap pindaian yang disimpan punya ID, yang dicetak di akhir pindaian:

```sh
./bin/agent-doctor report --scan <scan-id> --summary
./bin/agent-doctor explain D-000001 --scan <scan-id>
./bin/agent-doctor reveal D-000001 --scan <scan-id>
./bin/agent-doctor review D-000001 --scan <scan-id> --decision keep
./bin/agent-doctor session list
```

Pilihan untuk `--decision`: `keep`, `review-later`, `skip`, `mark-reviewed`.
Pilihan ini hanya dicatat di sesi dan tidak mengubah berkas. `reveal` mencetak
folder tempat berkas itu berada supaya kamu bisa membukanya sendiri; perintah ini
tidak pernah membuka berkasnya.

Untuk menyimpan laporan ke berkas:

```sh
./bin/agent-doctor export --scan <scan-id> --format markdown --output tinjauan.md
./bin/agent-doctor export --scan <scan-id> --format json --share-safe --output untuk-dibagikan.json
```

## 5. Opsional: lihat di browser (tampilan retro)

Tampilan web berbasis Rust bisa memindai folder dan menampilkan sesi tersimpan.
Kamu butuh Rust (lihat [DEVELOPMENT](DEVELOPMENT.md)). Jalankan:

```sh
cargo run -p ad-server --bin agent-doctor-ui
```

Tanpa `--data-dir`, UI membaca folder sesi bawaan CLI Go. Di macOS folder itu
adalah `~/Library/Application Support/agent-doctor/sessions`. Tambahkan
`--data-dir <folder>` hanya kalau saat memindai kamu memakai `--data-dir`
dengan folder yang sama.

Tampilannya berbahasa Inggris. Untuk bahasa Indonesia, klik **ID** di kanan atas; pilihan
ini diingat di browser itu. Nama tombol di bawah ini memakai versi Indonesia. Di CLI versi
Rust (`agent-doctor-rs`), tambahkan `--lang id` untuk laporan Markdown dan mode ngobrol.

Browser akan terbuka sendiri dan langsung masuk. Alamat UI selalu
**http://127.0.0.1:7878/**; kalau port 7878 sedang dipakai (misalnya UI lama
masih jalan), terminal memberi tahu port pengganti. Kalau browser tidak
terbuka, salin link `…/auth?t=…` yang dicetak di terminal (hanya bisa dipakai
sekali). Setelah masuk, cukup buka `http://127.0.0.1:7878/` lagi di browser
yang sama selama server masih jalan. Pakai `--no-open` kalau tidak mau browser
dibuka otomatis, misalnya di komputer yang dipakai bersama.

**Memindai dari browser:** klik **Pindai folder** (atau F9), centang yang mau
dicek, lalu **Mulai pindai**. Sampah dan Duplikat butuh folder: tulis path-nya atau
pilih Downloads/Desktop/Dokumen. Aplikasi dan Performa tidak butuh folder. Halaman progres memperbarui diri tiap 2 detik dan punya tombol
**Hentikan pindaian**. Setelah selesai, kamu langsung dibawa ke ringkasan hasil.
Hasilnya tersimpan sebagai sesi pribadi, sama seperti `scan --store`, jadi CLI
juga bisa membacanya.

**Mencatat keputusan dari browser:**

- Buka sebuah temuan. Di bagian **Pilihan tercatat**, pilih salah satu:
  - **Simpan** (`keep`)
  - **Tinjau nanti** (`review-later`)
  - **Lewati** (`skip`)
  - **Sudah ditinjau** (`mark-reviewed`)

  Tambahkan catatan kalau perlu, lalu klik **Simpan keputusan**. Keputusan
  tersimpan di sesi yang sama dengan `agent-doctor review`, jadi CLI melihat
  hal yang sama.
- Di halaman Sampah/Duplikat, saring temuan menurut keputusanmu, misalnya
  **Belum** untuk melihat temuan yang belum diputuskan.
- Kalau sudah selesai meninjau, buka ringkasan lalu pilih **Tutup sesi
  tinjauan**. Setelah ditutup, keputusan tidak bisa diubah lagi, tapi laporannya
  tetap bisa dibaca.

Mencatat keputusan tidak menghapus atau memindahkan file apa pun.

**Membuat rencana pindah ke Trash (eksperimental, khusus macOS):** jalankan UI dengan
`--enable-actions`, lalu salin link yang dicetak di terminal ke browser. Di halaman
temuan Sampah atau Duplikat akan muncul bagian **Rencana pindah ke Trash**. Untuk
duplikat, pilih salinan yang dipindah dan salinan yang tetap disimpan. Rencananya
menampilkan file persisnya, akibatnya, dan cara memulihkannya, lalu kedaluwarsa dalam
15 menit. Sampai di sini belum ada file yang dipindahkan.

Kalau isinya sudah benar, centang bahwa kamu sudah membacanya, ketik 8 karakter pertama
hash yang tampil, lalu pilih **Pindahkan ke Trash**. Halaman yang sama lalu menampilkan
hasilnya dan lokasi file di Trash. Untuk memulihkan, pindahkan lagi file itu dari Trash
ke lokasi asalnya. Kalau hasilnya **tidak pasti**, periksa kedua lokasi dulu dan jangan
diulang.

Terminal akan tampak diam selama server berjalan. Itu normal. Tekan Ctrl+C
kalau sudah selesai. Server hanya mendengarkan di `127.0.0.1`. Pindaian hanya
membaca folder yang kamu pilih. Tanpa `--enable-actions`, UI tidak memindahkan atau
mengubah apa pun.

## Yang perlu kamu tahu

- **Pindaian hanya membaca.** Tidak ada berkas, aplikasi, atau proses yang
  diubah. Sistem operasi mungkin memperbarui waktu akses saat berkas dibaca.
- **Folder sensitif selalu dilewati**, misalnya `.ssh`, kunci, database,
  iCloud/OneDrive/Dropbox, dan bundle aplikasi. Symlink dan batas mount juga
  tidak diikuti.
- **`PARTIAL` artinya ada batas yang tercapai, bukan "bersih".** Batas bawaannya
  30 detik, 10.000 entri, kedalaman 12, dan baca 1 GiB. Naikkan dengan
  `--timeout`, `--max-files`, `--max-depth`, atau `--max-bytes` kalau memang perlu.
- **Temuan adalah bahan tinjauan, bukan perintah.** Junk ditandai karena kategori
  dan umurnya. Duplikat sudah dicek byte demi byte, tapi bisa saja itu cadangan yang
  disengaja.
- **Laporan tersimpan berisi path asli.** Pakai `--share-safe` sebelum
  membagikannya.
- **Hapus dan uninstall masih eksperimental** dan sebaiknya dilewati dulu oleh
  pengguna baru. Fitur ini harus diaktifkan sendiri (`--enable-actions`), butuh
  rencana dengan target pasti, lalu persetujuanmu. Berkas masuk ke Trash dan tidak
  pernah dihapus permanen. Lihat [ACTIONS](ACTIONS.md).

## Kode keluar

| Kode | Arti |
| --- | --- |
| 0 | Berhasil |
| 1 | Galat internal atau penyimpanan |
| 2 | Sebagian (ada batas yang tercapai) |
| 3 | Tidak didukung |
| 4 | Izin ditolak |
| 64 | Argumen tidak valid |
| 130 | Dihentikan |
