# Panduan untuk pengguna baru

Ada dua cara pakai: di browser (`agent-doctor-ui`) atau di terminal (`agent-doctor`).
Kalau kamu baru mulai, yang di browser paling gampang; langsung ke [bagian 5](#5-lihat-di-browser-tampilan-retro)
setelah memasang. Rincian lengkap ada di [README](../README.md) dan [REPORTING](REPORTING.md).

## 1. Pasang

**Cara cepat: unduh.** Ambil file yang cocok dari [rilis terbaru](https://github.com/RaditteAnggoro/agent-doctor-for-your-devices/releases/latest). Tabel untuk memilih
file ada di [README](../README.md#download). Buka arsipnya, lalu buka terminal di folder
barunya:

```sh
./agent-doctor doctor
./agent-doctor-ui
```

Di Windows PowerShell, jalankan `.\agent-doctor.exe doctor` dan `.\agent-doctor-ui.exe`.
Contoh perintah di panduan ini memakai `./target/release/agent-doctor`. Kalau kamu mengunduh,
ganti dengan `./agent-doctor`.

Programnya belum ditandatangani, jadi macOS atau Windows bisa memperingatkan atau
memblokirnya. Cocokkan dulu file-mu dengan `SHA256SUMS` di halaman rilis yang sama, atau
rakit sendiri seperti di bawah.

**Cara lain: rakit sendiri.** Kamu butuh Git dan Rust dari [rustup.rs](https://rustup.rs/). Saat pertama kali dirakit,
versi Rust yang pas dan paket open source yang dipakai akan diunduh otomatis. Rust juga
butuh linker bawaan sistem: Xcode command line tools di macOS, Visual Studio C++ build
tools di Windows, atau paket seperti `build-essential` di Linux. Tidak perlu Python, Node,
atau API berbayar.

```sh
git clone https://github.com/RaditteAnggoro/agent-doctor-for-your-devices.git
cd agent-doctor-for-your-devices
cargo build --release --locked -p ad-cli -p ad-server
./target/release/agent-doctor doctor
```

Di Windows PowerShell, jalankan `.\target\release\agent-doctor.exe doctor`.

`doctor` menunjukkan lingkungan yang terdeteksi: macOS, Linux, Windows, WSL,
Crostini, kontainer, atau remote. Baca hasilnya dulu sebelum memindai. Pindaian di
WSL, Crostini, remote, dan kontainer butuh `--confirm-environment`, karena yang
terukur hanya lingkungan itu, bukan komputer induknya.

## 2. Cara paling gampang: mode ngobrol

```sh
./target/release/agent-doctor scan --interactive --lang id
```

Tanpa `--lang id`, percakapannya berbahasa Inggris. Pilihan yang sama berlaku untuk laporan
Markdown.

Kamu akan ditanya nama panggilan dan keluhanmu. Dua pertanyaan ini boleh dilewati
dengan Enter atau `lewati`. Setelah itu pilih perangkat dan apa yang mau dicek.
Ketik `batal` atau `stop` kapan saja untuk berhenti. Jawaban santai seperti "ya"
tidak pernah dianggap persetujuan untuk menghapus apa pun.

## 3. Pindai folder tertentu

Kamu wajib menyebut folder dengan `--scope`, karena aplikasi ini tidak pernah
memindai seluruh disk:

```sh
./target/release/agent-doctor scan --feature junk,duplicates --scope ~/Downloads --store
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
./target/release/agent-doctor report --scan <scan-id> --summary
./target/release/agent-doctor explain D-000001 --scan <scan-id>
./target/release/agent-doctor reveal D-000001 --scan <scan-id>
./target/release/agent-doctor review D-000001 --scan <scan-id> --decision keep
./target/release/agent-doctor session list
```

Pilihan untuk `--decision`: `keep`, `review-later`, `skip`, `mark-reviewed`.
Pilihan ini hanya dicatat di sesi dan tidak mengubah berkas. `reveal` mencetak
folder tempat berkas itu berada supaya kamu bisa membukanya sendiri; perintah ini
tidak pernah membuka berkasnya.

Untuk menyimpan laporan ke berkas:

```sh
./target/release/agent-doctor export --scan <scan-id> --format markdown --output tinjauan.md
./target/release/agent-doctor export --scan <scan-id> --format json --share-safe --output untuk-dibagikan.json
```

## 5. Lihat di browser (tampilan retro)

Tampilan web bisa memindai folder dan menampilkan hasil yang tersimpan. Jalankan:

```sh
./target/release/agent-doctor-ui
```

Tanpa `--data-dir`, UI membaca folder sesi yang sama dengan terminal. Di macOS folder itu
adalah `~/Library/Application Support/agent-doctor/sessions`. Tambahkan
`--data-dir <folder>` hanya kalau saat memindai kamu memakai `--data-dir`
dengan folder yang sama.

Tampilannya berbahasa Inggris. Untuk bahasa Indonesia, klik **Indonesia** di kanan atas; pilihan
ini diingat di browser itu. Nama tombol di bawah ini memakai versi Indonesia.

Browser akan terbuka sendiri dan langsung masuk. Alamat UI selalu
**http://127.0.0.1:7878/**; kalau port 7878 sedang dipakai (misalnya UI lama
masih jalan), terminal memberi tahu port pengganti. Kalau browser tidak
terbuka, salin link `…/auth?t=…` yang dicetak di terminal (hanya bisa dipakai
sekali). Setelah masuk, cukup buka `http://127.0.0.1:7878/` lagi di browser
yang sama selama server masih jalan. Pakai `--no-open` kalau tidak mau browser
dibuka otomatis, misalnya di komputer yang dipakai bersama.

![Halaman hasil dengan file contoh: daftar sisa file lama dan file dobel yang bisa dicentang, dan di sampingnya ruang yang bisa dilegakan dengan tombol hapus.](assets/ui-results-id.png)

*Halaman asli versi 1.0.0 dengan file contoh, dijalankan dengan `--enable-actions`.*

**Cara pakainya:**

1. **Pilih folder.** Klik **Downloads**, **Desktop** atau **Dokumen**. Untuk folder lain,
   tulis lokasinya lalu klik **Pindai**. Pindaian mencari sisa file lama dan file dobel.
2. **Lihat hasilnya.** File yang paling besar ada di atas, lengkap dengan tempat, umur dan
   ukurannya. Tidak ada yang dicentang otomatis.
3. **Pilih yang mau dihapus.** Centang beberapa file lalu klik **Hapus yang dipilih**, atau
   langsung klik **Hapus semua**.
4. **Konfirmasi.** Kamu melihat daftar file persisnya. Klik **Ya, hapus** kalau sudah benar,
   atau **Batal**.

Dari file yang isinya sama, satu salinan selalu disimpan, walaupun semuanya kamu centang.

**Tombol hapus hanya muncul kalau kamu mengaktifkannya** (eksperimental, khusus macOS):

```sh
./target/release/agent-doctor-ui --enable-actions
```

Dengan pilihan ini browser tidak terbuka sendiri. Salin link yang dicetak di terminal.

File yang dihapus masuk ke **Trash**, tidak langsung hilang. Untuk mengembalikannya,
keluarkan lagi dari Trash. Ruang penyimpanan baru lega setelah Trash kamu kosongkan. File
yang berubah sejak dipindai, dilindungi, atau bagian dari sebuah proyek tidak disentuh, dan
alasannya ditampilkan. Kalau ada hasil yang **belum pasti**, cek dulu folder asalnya dan
Trash sebelum mencoba lagi.

Kalau muncul pesan bahwa ada file `.lock-…`, biasanya aplikasinya pernah mati mendadak saat
menghapus, misalnya karena komputer mati atau dihentikan paksa. Pastikan tidak ada Agent Doctor lain yang berjalan, hapus file yang disebut di
pesan itu, lalu coba lagi.

**Aplikasi dan performa:** klik **Aplikasi besar dan jarang dipakai** atau **Kenapa
lambat?** di halaman awal. Bagian ini hanya menampilkan informasi.

Rincian teknis ada di **Laporan lengkap** di bawah halaman hasil. Mencatat keputusan seperti
`keep` atau `review-later` sekarang lewat CLI: `agent-doctor review`.

Terminal akan tampak diam selama server berjalan. Itu normal. Tekan Ctrl+C
kalau sudah selesai. Kalau saat itu ada file yang sedang dipindah ke Trash, file itu
diselesaikan dulu, jadi tunggu sebentar. Server hanya mendengarkan di `127.0.0.1`. Pindaian hanya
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
