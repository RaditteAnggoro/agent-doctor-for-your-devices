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

Tampilannya berbahasa Inggris. Untuk bahasa Indonesia, klik **Indonesia** di kanan atas; pilihan
ini diingat di browser itu. Nama tombol di bawah ini memakai versi Indonesia. Di CLI versi
Rust (`agent-doctor-rs`), tambahkan `--lang id` untuk laporan Markdown dan mode ngobrol.

Browser akan terbuka sendiri dan langsung masuk. Alamat UI selalu
**http://127.0.0.1:7878/**; kalau port 7878 sedang dipakai (misalnya UI lama
masih jalan), terminal memberi tahu port pengganti. Kalau browser tidak
terbuka, salin link `…/auth?t=…` yang dicetak di terminal (hanya bisa dipakai
sekali). Setelah masuk, cukup buka `http://127.0.0.1:7878/` lagi di browser
yang sama selama server masih jalan. Pakai `--no-open` kalau tidak mau browser
dibuka otomatis, misalnya di komputer yang dipakai bersama.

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
cargo run -p ad-server --bin agent-doctor-ui -- --enable-actions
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
