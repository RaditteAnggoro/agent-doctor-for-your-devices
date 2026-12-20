//! English text written by this tool, with its Indonesian version.
//!
//! `{}` stands for a value. In the Indonesian text, `{}` keeps the value as it is
//! and `{t}` translates it as well, for a sentence inside a sentence; the order is
//! the same in both. `tests/sources.rs` checks that no sentence is missing.

/// Codes shown in reports. JSON, CSV and commands always use the English ones.
pub const CODES: &[(&str, &str)] = &[
    ("NEEDS_REVIEW", "PERLU DITINJAU"),
    ("BLOCKED", "DIBLOKIR"),
    ("OBSERVE", "AMATI"),
    ("INSPECT", "PERIKSA"),
    ("KEEP", "SIMPAN"),
    ("DO_NOT_TOUCH", "JANGAN DIUBAH"),
    ("COMPARE_COPIES", "BANDINGKAN SALINAN"),
    ("OBSERVE_LONGER", "AMATI LEBIH LAMA"),
    ("MANUAL_UNINSTALL_REVIEW", "TINJAU PENCOPOTAN MANUAL"),
    ("MANUAL_FILE_REVIEW", "TINJAU FILE MANUAL"),
    ("COMPARE_DUPLICATES", "BANDINGKAN DUPLIKAT"),
    ("INVESTIGATE_PROCESS", "SELIDIKI PROSES"),
    ("REVIEW_WITH_CAUTION", "TINJAU DENGAN HATI-HATI"),
    ("LOW", "RENDAH"),
    ("MEDIUM", "SEDANG"),
    ("MODERATE", "SEDANG"),
    ("HIGH", "TINGGI"),
    ("PROTECTED", "DILINDUNGI"),
    ("UNKNOWN", "TIDAK DIKETAHUI"),
    ("COMPLETED", "SELESAI"),
    ("PARTIAL", "SEBAGIAN"),
    ("ESTIMATED", "PERKIRAAN"),
    ("CANCELLED", "DIBATALKAN"),
    ("SKIPPED", "DILEWATI"),
    ("FAILED", "GAGAL"),
    ("PERMISSION_DENIED", "IZIN DITOLAK"),
    ("SUPPORTED", "DIDUKUNG"),
    ("UNSUPPORTED", "TIDAK DIDUKUNG"),
    ("ACTIVE", "AKTIF"),
    ("EXACT_CONTENT", "ISI SAMA PERSIS"),
    ("HELPER", "PEMBANTU"),
    ("UNINSTALLER", "PENCOPOT"),
    ("APPLICATION", "APLIKASI"),
    ("junk", "Sampah"),
    ("duplicates", "Duplikat"),
    ("applications", "Aplikasi"),
    ("performance", "Performa"),
    ("temporary_file", "file sementara"),
    ("user_cache", "cache pengguna"),
    ("installer", "installer"),
    ("log", "log"),
];

/// Sentences of reports, plans and refusals.
pub const SENTENCES: &[(&str, &str)] = &[
    // Report envelope (ad-features/run.rs).
    (
        "current user only; no escalation",
        "hanya pengguna saat ini; tanpa hak tambahan",
    ),
    (
        "No changes to file contents, applications or processes. Filesystem access time may be updated by the OS when reading.",
        "Tidak ada perubahan pada isi file, aplikasi, atau proses. Sistem operasi bisa memperbarui waktu akses file saat dibaca.",
    ),
    (
        "Unknown measurements remain null; snapshot evidence can become stale.",
        "Ukuran yang tidak diketahui tetap kosong; bukti ini bisa usang seiring waktu.",
    ),
    (
        "Scan interrupted or time budget reached",
        "Pindaian dihentikan atau batas waktunya habis",
    ),
    (
        "execution environment {} (host {}): run doctor, then explicitly pass --confirm-environment to scan this environment",
        "lingkungan eksekusi {} (host {}): jalankan doctor, lalu beri --confirm-environment kalau memang lingkungan ini yang mau dipindai",
    ),
    (
        "sample-duration must be between 1s and 30s",
        "sample-duration harus antara 1s dan 30s",
    ),
    (
        "invalid resource limits: files 1..100000, depth 0..64, bytes 0..64GiB, timeout 0..10m",
        "batas pindaian tidak valid: file 1..100000, kedalaman 0..64, byte 0..64GiB, waktu 0..10m",
    ),
    (
        "filesystem scans require explicit --scope; --all grants no whole-disk permission",
        "pindaian file perlu --scope yang jelas; --all tidak berarti izin untuk seluruh disk",
    ),
    (
        "select --feature {} or --all",
        "pilih --feature {} atau --all",
    ),
    // Folder walk (ad-scan, ad-safety).
    ("protected path", "lokasi dilindungi"),
    (
        "file changed since discovery",
        "file berubah sejak ditemukan",
    ),
    ("entry budget reached", "batas jumlah entri tercapai"),
    (
        "directory changed or became a link",
        "folder berubah atau menjadi link",
    ),
    ("directory inaccessible: {}", "folder tidak bisa dibuka: {}"),
    ("directory identity changed", "identitas folder berubah"),
    ("directory read failed", "folder gagal dibaca"),
    (
        "metadata inaccessible: {}",
        "metadata tidak bisa dibaca: {}",
    ),
    ("mount boundary skipped", "volume lain dilewati"),
    ("depth limit reached", "batas kedalaman tercapai"),
    ("root inaccessible: {}", "folder awal tidak bisa dibuka: {}"),
    (
        "root metadata unavailable",
        "metadata folder awal tidak tersedia",
    ),
    ("getwd: {}", "folder kerja tidak bisa dibaca: {}"),
    (
        "link or irregular path rejected: {}",
        "link atau lokasi tidak biasa ditolak: {}",
    ),
    (
        "linked or non-directory metadata path",
        "lokasi metadata berupa link atau bukan folder",
    ),
    (
        "metadata directory must be absolute",
        "folder metadata harus berupa path lengkap",
    ),
    ("parent traversal rejected", "path dengan .. ditolak"),
    (
        "protected or whole-volume scope rejected: {}",
        "folder yang dilindungi atau seluruh volume ditolak: {}",
    ),
    ("scope must be a directory", "cakupan harus berupa folder"),
    // Environment (ad-platform).
    (
        "Linux subsystem only; native Windows is not inspected and /mnt drives are excluded by default.",
        "Hanya subsistem Linux; Windows aslinya tidak diperiksa dan drive /mnt dilewati secara bawaan.",
    ),
    (
        "Linux container and explicitly shared folders only; no ChromeOS host, Android apps or host startup/performance visibility.",
        "Hanya container Linux dan folder yang dibagikan; host ChromeOS, aplikasi Android, serta startup/performa host tidak terlihat.",
    ),
    (
        "Container namespace only; underlying host OS and host metrics are unknown.",
        "Hanya di dalam container; OS dan ukuran host di bawahnya tidak diketahui.",
    ),
    (
        "SSH/remote execution detected; this environment may not be the device in front of the user.",
        "Terdeteksi berjalan lewat SSH/remote; lingkungan ini mungkin bukan perangkat di depanmu.",
    ),
    // Junk (ad-features/junk.rs).
    (
        "bounded metadata walk; category and modification age; no file content reads",
        "penelusuran metadata dengan batas; kategori dan umur perubahan; isi file tidak dibaca",
    ),
    ("Manual review: {}", "Tinjauan manual: {}"),
    (
        "Recognized file category with modification time older than 30 days; not evidence that removal is safe.",
        "Kategori file dikenali dan terakhir diubah lebih dari 30 hari lalu; ini bukan bukti bahwa aman dihapus.",
    ),
    ("Category: {}", "Kategori: {}"),
    (
        "Modification age exceeds 30 days",
        "Terakhir diubah lebih dari 30 hari lalu",
    ),
    ("Logical bytes: {}", "Byte logis: {}"),
    (
        "Active use, ownership by an app, backup status and reliable access time are unknown.",
        "Pemakaian aktif, aplikasi pemilik, status cadangan, dan waktu akses yang andal tidak diketahui.",
    ),
    (
        "Content was not opened. Cloud detection uses conservative known path names and is not exhaustive.",
        "Isinya tidak dibuka. Deteksi cloud memakai nama lokasi yang dikenal dan tidak mencakup semuanya.",
    ),
    (
        "Removal could lose diagnostic history, offline installers or cached work and require downloads or rebuilding.",
        "Kalau dihapus, riwayat diagnosis, installer offline, atau hasil kerja di cache bisa hilang dan perlu diunduh atau dibuat ulang.",
    ),
    (
        "Reveal the containing folder, check the owning application and backup needs, then decide manually. Keep the file if uncertain.",
        "Buka folder tempatnya, cek aplikasi pemilik dan kebutuhan cadangan, lalu putuskan sendiri. Simpan filenya kalau ragu.",
    ),
    (
        "UNKNOWN: ask whether the file or owning app is in active use",
        "TIDAK DIKETAHUI: tanyakan apakah file atau aplikasi pemiliknya sedang dipakai",
    ),
    // Duplicates (ad-features/duplicates.rs).
    (
        "Lexicographically first path is a neutral review starting point; no preference based on unknown file purpose.",
        "Lokasi pertama menurut abjad hanya titik awal peninjauan yang netral; fungsi filenya tidak diketahui.",
    ),
    (
        "Lexicographically first path outside the Trash is a neutral review starting point; no preference based on unknown file purpose.",
        "Lokasi pertama menurut abjad di luar Trash hanya titik awal peninjauan yang netral; fungsi filenya tidak diketahui.",
    ),
    ("Exact content group", "Kelompok isi sama persis"),
    (
        "Full streaming SHA-256 and byte comparison matched distinct files at collection time.",
        "SHA-256 penuh dan perbandingan byte cocok untuk file yang berbeda saat pindaian.",
    ),
    ("{} distinct files", "{} file berbeda"),
    (
        "Physical savings unknown: sparse allocation, clones and snapshots may share storage.",
        "Ruang fisik yang bisa kembali tidak diketahui: alokasi sparse, klon, dan snapshot bisa berbagi penyimpanan.",
    ),
    (
        "Known cloud/library paths are excluded; other sync or backup locations may be unrecognized.",
        "Lokasi cloud/library yang dikenal dilewati; lokasi sinkronisasi atau cadangan lain mungkin tidak dikenali.",
    ),
    (
        "Concurrent writers can change files after this observation.",
        "Program lain bisa mengubah file setelah pengamatan ini.",
    ),
    (
        "Copies may be intentional backups or needed by different applications. Manual removal can propagate through sync.",
        "Salinan bisa jadi cadangan yang disengaja atau dibutuhkan aplikasi lain. Penghapusan manual bisa menyebar lewat sinkronisasi.",
    ),
    (
        "Compare every path and its role in backups or applications. Keep all files in this tool; use the OS UI only after your own decision.",
        "Bandingkan setiap lokasi dan perannya dalam cadangan atau aplikasi. Biarkan semua file di alat ini; pakai tampilan OS hanya setelah kamu memutuskan sendiri.",
    ),
    (
        "Backup and unrecognized sync ownership are unknown. Retain all files until reviewed.",
        "Cadangan dan pemilik sinkronisasi yang tidak dikenali tidak diketahui. Simpan semua file sampai ditinjau.",
    ),
    (
        "size grouping, sequential streaming SHA-256, full byte comparison; bounded 128KiB buffers",
        "pengelompokan ukuran, SHA-256 berurutan, perbandingan byte penuh; buffer dibatasi 128KiB",
    ),
    (
        "identity-unavailable size bucket capped at 1024 members",
        "kelompok ukuran tanpa identitas file dibatasi 1024 anggota",
    ),
    (
        "byte budget reached; unhashed files excluded from exact groups",
        "batas baca tercapai; file yang belum di-hash tidak masuk kelompok sama persis",
    ),
    (
        "file unavailable or changed: {}",
        "file tidak tersedia atau berubah: {}",
    ),
    (
        "incomplete or changed file excluded",
        "file yang tidak lengkap atau berubah dilewati",
    ),
    (
        "byte-comparison budget reached; group member omitted",
        "batas perbandingan byte tercapai; satu anggota kelompok dilewati",
    ),
    ("reference file changed", "file acuan berubah"),
    ("member file changed", "file anggota berubah"),
    (
        "changed or unequal file excluded after verification",
        "file yang berubah atau tidak sama dikeluarkan setelah verifikasi",
    ),
    // Applications (ad-features/applications).
    (
        "bounded read-only native package / app metadata inventory",
        "inventaris metadata paket / aplikasi dengan batas, hanya membaca",
    ),
    (
        "No application metadata collector for this OS.",
        "Belum ada pengumpul metadata aplikasi untuk OS ini.",
    ),
    (
        "Inventory capped at 10000 entries.",
        "Inventaris dibatasi 10000 entri.",
    ),
    (
        "Cancelled; inventory is incomplete.",
        "Dibatalkan; inventaris tidak lengkap.",
    ),
    (
        "Last usage, installed time, running state, related services and dependencies are UNKNOWN unless explicitly populated; installed does not mean unused.",
        "Pemakaian terakhir, waktu pemasangan, status berjalan, layanan terkait, dan dependensi TIDAK DIKETAHUI kecuali terisi; terpasang bukan berarti tidak dipakai.",
    ),
    (
        "Application metadata is a partial inventory, not a list of recommended uninstall targets. No usage tracking is collected.",
        "Metadata aplikasi adalah inventaris sebagian, bukan daftar saran pencopotan. Pelacakan pemakaian tidak dikumpulkan.",
    ),
    ("UNKNOWN: not measured", "TIDAK DIKETAHUI: tidak diukur"),
    (
        "Use the app vendor's official uninstall instructions or macOS application management; do not recursively remove bundles or related files.",
        "Pakai petunjuk pencopotan resmi dari pembuat aplikasi atau pengelolaan aplikasi macOS; jangan hapus bundel atau file terkait secara massal.",
    ),
    (
        "Use Windows Settings > Apps > Installed apps; inspect the app's official uninstall flow and dependencies.",
        "Pakai Windows Settings > Apps > Installed apps; periksa alur pencopotan resmi aplikasi dan dependensinya.",
    ),
    (
        "Use the package manager's official application details and uninstall documentation after checking dependencies; no uninstall command is generated.",
        "Pakai detail aplikasi dan dokumentasi pencopotan resmi dari package manager setelah memeriksa dependensi; alat ini tidak membuat perintah pencopotan.",
    ),
    (
        "UNKNOWN: no reliable last-launch telemetry collected",
        "TIDAK DIKETAHUI: tidak ada data terakhir dibuka yang andal",
    ),
    (
        "No supported usage-history collector for this inventory source; unknown does not mean unused.",
        "Riwayat pemakaian tidak didukung untuk sumber ini; tidak diketahui bukan berarti tidak dipakai.",
    ),
    (
        "Running state was not collected for this inventory source.",
        "Status berjalan tidak dikumpulkan untuk sumber ini.",
    ),
    (
        "UNKNOWN; bundle namespace/name similarities are review hints, not dependency proof. Consult the source package manager/vendor before manual uninstall.",
        "TIDAK DIKETAHUI; kemiripan nama atau namespace bundel hanya petunjuk peninjauan, bukan bukti dependensi. Cek package manager atau pembuatnya sebelum mencopot manual.",
    ),
    ("Metadata source: {}", "Sumber metadata: {}"),
    ("Size method: {}", "Cara mengukur: {t}"),
    ("Usage source: {}", "Sumber pemakaian: {t}"),
    ("Usage interpretation: {}", "Arti data pemakaian: {t}"),
    ("Running evidence: {}", "Bukti status berjalan: {t}"),
    (
        "Name-based component role hint: {}; review with its parent product rather than independently removing it.",
        "Petunjuk peran dari nama: {}; tinjau bersama produk induknya, jangan dihapus sendiri.",
    ),
    (
        "Installed application metadata for user review; activity and workflow needs require separate evidence.",
        "Metadata aplikasi terpasang untuk ditinjau; pemakaian dan kebutuhan kerja perlu bukti terpisah.",
    ),
    (
        "Logical bundle size excludes external app data, caches and shared runtimes; it is not promised physical storage recovery.",
        "Ukuran logis bundel tidak termasuk data aplikasi di luar bundel, cache, dan runtime bersama; ini bukan janji ruang fisik yang kembali.",
    ),
    (
        "Inventory may include system libraries, dependencies and multiple package records.",
        "Inventaris bisa berisi library sistem, dependensi, dan catatan paket ganda.",
    ),
    (
        "Unknown or old launch metadata does not establish disuse; filesystem modification time is not installation/update time.",
        "Metadata buka yang kosong atau lama tidak membuktikan aplikasi tidak dipakai; waktu perubahan file bukan waktu pemasangan/pembaruan.",
    ),
    (
        "Related-app namespace hints are capped at 20 records and do not prove dependency. Measurements are not atomic snapshots.",
        "Petunjuk aplikasi terkait dibatasi 20 catatan dan bukan bukti dependensi. Pengukuran tidak diambil serentak.",
    ),
    (
        "Uninstalling manually may remove tools needed by other applications, disrupt active work, require reinstallation or affect access to locally stored app data.",
        "Pencopotan manual bisa menghapus alat yang dibutuhkan aplikasi lain, mengganggu pekerjaan, perlu pasang ulang, atau memengaruhi akses ke data aplikasi di perangkat ini.",
    ),
    (
        "Review size completeness, launch-source limitations, running state and system/component role. Confirm data backup, workflow needs and the vendor's official uninstall process. {}",
        "Tinjau kelengkapan ukuran, batasan sumber data buka, status berjalan, dan peran sistem/komponen. Pastikan cadangan data, kebutuhan kerja, dan proses pencopotan resmi dari pembuatnya. {t}",
    ),
    (
        "Sum of regular-file logical stat sizes in bundle; symlinks excluded, hardlinks counted once when file ID available; bounded to 10000 entries/bundle, 50000 entries/shared, depth 48 and 8s shared time. PARTIAL is a lower bound; no physical recovery estimate.",
        "Jumlah ukuran logis file biasa di dalam bundel; symlink tidak dihitung, hardlink dihitung sekali kalau ID file tersedia; dibatasi 10000 entri per bundel, 50000 entri bersama, kedalaman 48, dan waktu bersama 8 detik. SEBAGIAN berarti batas bawah; bukan perkiraan ruang fisik.",
    ),
    (
        "Shared bundle measurement time budget or cancellation reached; measured bytes are a lower bound.",
        "Batas waktu pengukuran bundel habis atau dibatalkan; byte terukur adalah batas bawah.",
    ),
    (
        "Bundle or shared entry budget reached; measured bytes are a lower bound.",
        "Batas jumlah entri tercapai; byte terukur adalah batas bawah.",
    ),
    (
        "Directory inaccessible; measured bytes are a lower bound.",
        "Folder tidak bisa dibuka; byte terukur adalah batas bawah.",
    ),
    (
        "Directory identity changed during measurement.",
        "Identitas folder berubah saat pengukuran.",
    ),
    (
        "Directory enumeration failed; measured bytes are a lower bound.",
        "Isi folder gagal didaftar; byte terukur adalah batas bawah.",
    ),
    (
        "Some entries became inaccessible; measured bytes are a lower bound.",
        "Beberapa entri tidak bisa dibuka; byte terukur adalah batas bawah.",
    ),
    (
        "Nested filesystem skipped; measured bytes are a lower bound.",
        "Filesystem lain di dalamnya dilewati; byte terukur adalah batas bawah.",
    ),
    (
        "Bundle depth limit reached; measured bytes are a lower bound.",
        "Batas kedalaman bundel tercapai; byte terukur adalah batas bawah.",
    ),
    (
        "Invalid or overflowing logical size excluded.",
        "Ukuran logis yang tidak valid atau terlalu besar tidak dihitung.",
    ),
    (
        "Bundle metadata inaccessible.",
        "Metadata bundel tidak bisa dibaca.",
    ),
    (
        "File identity is unavailable on this platform; a unique logical bundle footprint cannot be measured.",
        "Identitas file tidak tersedia di platform ini; ukuran logis bundel yang unik tidak bisa diukur.",
    ),
    (
        "{} symlink/irregular entries excluded from this defined regular-file footprint.",
        "{} entri symlink/tidak biasa tidak dihitung dalam ukuran file biasa ini.",
    ),
    (
        "Logical regular-file bytes only: symlinks and directory metadata excluded, hardlinks counted once when identity is available; external app data/caches and physical APFS allocation are not measured.",
        "Hanya byte logis file biasa: symlink dan metadata folder tidak dihitung, hardlink dihitung sekali kalau identitasnya tersedia; data/cache di luar aplikasi dan alokasi fisik APFS tidak diukur.",
    ),
    (
        "App metadata directory inaccessible or linked: {}",
        "Folder metadata aplikasi tidak bisa dibuka atau berupa link: {}",
    ),
    (
        "macOS inventory covers immediate .app children only. Sizes are bounded logical bundle footprints, excluding external app data and caches. Spotlight timestamps are LaunchServices open signals, not comprehensive usage history; missing values do not establish disuse.",
        "Inventaris macOS hanya mencakup .app yang langsung ada di folder aplikasi. Ukurannya adalah ukuran logis bundel dengan batas, tanpa data dan cache di luar aplikasi. Waktu dari Spotlight adalah sinyal buka LaunchServices, bukan riwayat pemakaian lengkap; nilai kosong bukan bukti tidak dipakai.",
    ),
    (
        "App directory enumeration was incomplete.",
        "Daftar isi folder aplikasi tidak lengkap.",
    ),
    ("macOS app bundle", "bundel aplikasi macOS"),
    (
        "Bundle identity or modification time changed during collection; rescan before review.",
        "Identitas atau waktu perubahan bundel berubah saat pindaian; pindai ulang sebelum meninjau.",
    ),
    (
        "Bundle changed during collection; Spotlight evidence was discarded.",
        "Bundel berubah saat pindaian; bukti Spotlight dibuang.",
    ),
    (
        "Bundle changed during collection; running association is unknown.",
        "Bundel berubah saat pindaian; kaitan dengan proses berjalan tidak diketahui.",
    ),
    (
        "Spotlight kMDItemLastUsedDate (not collected)",
        "Spotlight kMDItemLastUsedDate (tidak dikumpulkan)",
    ),
    (
        "Shared Spotlight metadata time budget reached; no usage conclusion.",
        "Batas waktu metadata Spotlight habis; tidak ada kesimpulan pemakaian.",
    ),
    (
        "Process comm metadata unavailable; running state unknown.",
        "Metadata proses tidak tersedia; status berjalan tidak diketahui.",
    ),
    (
        "A visible process executable path was inside this bundle in the comm-only snapshot.",
        "Ada proses terlihat yang programnya berada di dalam bundel ini saat pengamatan.",
    ),
    (
        "No visible process executable path matched this bundle in one comm-only snapshot; detached helpers or permission-hidden processes may be missed.",
        "Tidak ada proses terlihat yang cocok dengan bundel ini dalam satu pengamatan; proses pembantu yang terpisah atau tersembunyi karena izin bisa terlewat.",
    ),
    (
        "Spotlight kMDItemLastUsedDate: LaunchServices open signal, not complete activity history",
        "Spotlight kMDItemLastUsedDate: sinyal buka LaunchServices, bukan riwayat aktivitas lengkap",
    ),
    (
        "Spotlight metadata unavailable, inaccessible or timed out; no usage conclusion.",
        "Metadata Spotlight tidak tersedia, tidak bisa dibaca, atau kehabisan waktu; tidak ada kesimpulan pemakaian.",
    ),
    (
        "No last-used value in Spotlight (not indexed, excluded or never recorded); this is not proof the app was never used.",
        "Tidak ada nilai terakhir dipakai di Spotlight (tidak diindeks, dikecualikan, atau tidak pernah tercatat); ini bukan bukti aplikasi tidak pernah dipakai.",
    ),
    (
        "Spotlight last-used value is invalid or in the future; timestamp omitted.",
        "Nilai terakhir dipakai dari Spotlight tidak valid atau di masa depan; waktunya tidak dicantumkan.",
    ),
    (
        "Last observed LaunchServices open metadata only. Activity after launch or launches outside LaunchServices may not update it; ask the user whether the app is still needed.",
        "Hanya metadata buka terakhir dari LaunchServices. Aktivitas setelah dibuka, atau pembukaan di luar LaunchServices, mungkin tidak tercatat; tanyakan ke pengguna apakah aplikasinya masih perlu.",
    ),
    (
        "{} (shared bundle-ID namespace hint; dependency not proven)",
        "{} (petunjuk dari kesamaan namespace bundle ID; dependensi belum terbukti)",
    ),
    (
        "Windows registry metadata probe failed or exceeded its budget.",
        "Pembacaan metadata registry Windows gagal atau melewati batas.",
    ),
    (
        "{} metadata probe failed or exceeded its budget.",
        "Pembacaan metadata {} gagal atau melewati batas.",
    ),
    (
        "No supported installed-package metadata tool found.",
        "Tidak ada alat metadata paket yang didukung.",
    ),
    (
        "Linux inventory supports available dpkg/rpm/pacman/Flatpak metadata; Snap, AppImage and manual installs are not inventoried. Package records are not all standalone apps.",
        "Inventaris Linux mendukung metadata dpkg/rpm/pacman/Flatpak yang tersedia; Snap, AppImage, dan pemasangan manual tidak didata. Tidak semua catatan paket adalah aplikasi mandiri.",
    ),
    (
        "package metadata Installed-Size, KiB (logical estimate)",
        "metadata paket Installed-Size, KiB (perkiraan logis)",
    ),
    (
        "RPM SIZE metadata, bytes (logical estimate)",
        "metadata RPM SIZE, byte (perkiraan logis)",
    ),
    (
        "Windows registry metadata could not be parsed.",
        "Metadata registry Windows tidak bisa diurai.",
    ),
    (
        "Windows inventory contains standard HKCU/HKLM uninstall metadata only; Store apps, portable apps, missing entries and registry duplicates may be absent or ambiguous.",
        "Inventaris Windows hanya berisi metadata pencopotan HKCU/HKLM standar; aplikasi Store, aplikasi portabel, entri yang hilang, dan duplikat registry bisa tidak ada atau rancu.",
    ),
    (
        "Windows registry uninstall metadata",
        "metadata pencopotan registry Windows",
    ),
    (
        "registry EstimatedSize KiB (vendor estimate)",
        "registry EstimatedSize KiB (perkiraan pembuat)",
    ),
    // Performance (ad-features/performance).
    (
        "bounded native metadata; two cumulative CPU samples; no process arguments",
        "metadata bawaan dengan batas; dua sampel CPU kumulatif; tanpa argumen proses",
    ),
    (
        "sample duration must be between 1s and 30s",
        "lama sampel harus antara 1 dan 30 detik",
    ),
    (
        "Cancelled before collection.",
        "Dibatalkan sebelum pengumpulan.",
    ),
    (
        "No performance adapter for this OS.",
        "Belum ada pengukur performa untuk OS ini.",
    ),
    (
        "Process samples unavailable: {}",
        "Sampel proses tidak tersedia: {t}",
    ),
    ("context canceled", "dibatalkan"),
    ("context deadline exceeded", "batas waktu habis"),
    (
        "observation interval was not measurable",
        "lama pengamatan tidak bisa diukur",
    ),
    (
        "executable file not found in $PATH",
        "program tidak ditemukan di $PATH",
    ),
    (
        "native metadata output exceeded limit",
        "keluaran metadata melewati batas",
    ),
    (
        "Cancelled during sampling.",
        "Dibatalkan saat pengambilan sampel.",
    ),
    (
        "CPU samples separated by {} seconds; CPU is delta cumulative process time / actual elapsed time, 100% = one logical core. Short/coarse native counters may show zero.",
        "Jarak antar sampel CPU {} detik; CPU adalah selisih waktu proses kumulatif dibagi waktu nyata, 100% = satu core logis. Penghitung yang singkat atau kasar bisa menunjukkan nol.",
    ),
    (
        "Unknown app dependencies and a busy sample do not justify stopping a process.",
        "Dependensi yang tidak diketahui dan satu sampel yang sibuk bukan alasan untuk menghentikan proses.",
    ),
    (
        "Logical CPU count describes the CPUs this program may use, not guaranteed physical host capacity. Disk capacity covers the current working-directory filesystem only.",
        "Jumlah CPU logis adalah CPU yang boleh dipakai program ini, bukan jaminan kapasitas fisik host. Kapasitas disk hanya untuk filesystem folder kerja saat ini.",
    ),
    (
        "Logical CPU count describes the Go-visible execution environment, not guaranteed physical host capacity. Disk capacity covers the current working-directory filesystem only.",
        "Jumlah CPU logis adalah yang terlihat oleh program Go, bukan jaminan kapasitas fisik host. Kapasitas disk hanya untuk filesystem folder kerja saat ini.",
    ),
    (
        "Cancelled during system or startup metadata collection; retained findings are incomplete.",
        "Dibatalkan saat mengumpulkan metadata sistem atau startup; temuan yang ada tidak lengkap.",
    ),
    (
        "Process report contains the 25 largest visible RSS/working-set samples only; it is not a complete ranking by CPU.",
        "Laporan proses hanya berisi 25 sampel RSS/working set terbesar yang terlihat; ini bukan peringkat CPU lengkap.",
    ),
    (
        "Visible process resource sample; inclusion is not evidence of a persistent problem.",
        "Sampel sumber daya dari proses yang terlihat; masuk daftar bukan bukti ada masalah yang menetap.",
    ),
    (
        "Measured resident memory / Windows working set; cumulative CPU sampled twice; no command-line arguments collected.",
        "Memori resident / working set Windows diukur; CPU kumulatif diambil dua kali; argumen perintah tidak dikumpulkan.",
    ),
    (
        "Short observation window; shared memory can be counted in multiple RSS values.",
        "Pengamatan singkat; memori bersama bisa terhitung di beberapa nilai RSS.",
    ),
    (
        "PID reuse, process exits and native counter resolution can limit CPU measurements.",
        "PID yang dipakai ulang, proses yang berakhir, dan ketelitian penghitung bisa membatasi pengukuran CPU.",
    ),
    (
        "Stopping a process manually may interrupt work or dependent services.",
        "Menghentikan proses secara manual bisa mengganggu pekerjaan atau layanan yang bergantung padanya.",
    ),
    (
        "Identify the owning app and whether it is in active use; observe it for longer before drawing conclusions. {}",
        "Cari aplikasi pemiliknya dan cek apakah sedang dipakai; amati lebih lama sebelum menyimpulkan. {t}",
    ),
    (
        "100% = one logical core; delta cumulative CPU seconds / actual elapsed seconds. Counter precision is OS dependent.",
        "100% = satu core logis; selisih detik CPU kumulatif dibagi detik nyata. Ketelitian penghitung tergantung OS.",
    ),
    (
        "Unknown; ask the user before any manual process action.",
        "Tidak diketahui; tanyakan ke pengguna sebelum tindakan manual pada proses.",
    ),
    (
        "One short sample; no sustained problem established.",
        "Satu sampel singkat; belum terbukti ada masalah yang menetap.",
    ),
    ("Observed process: {}", "Proses teramati: {}"),
    (
        "Pressure classification is not collected by this adapter; free memory and swap amount alone do not establish pressure.",
        "Tekanan memori tidak dikumpulkan di sini; memori kosong dan jumlah swap saja tidak membuktikan adanya tekanan.",
    ),
    (
        "Not applicable to system metadata.",
        "Tidak berlaku untuk metadata sistem.",
    ),
    (
        "Capacity observations are not a diagnosis of workload health.",
        "Pengamatan kapasitas bukan diagnosis kesehatan beban kerja.",
    ),
    (
        "System services and container limits may affect these observations.",
        "Layanan sistem dan batas container bisa memengaruhi pengamatan ini.",
    ),
    (
        "macOS free bytes and compressor occupancy are page counts from vm_stat multiplied by its reported page size; free bytes are not available/reclaimable memory. Swap amount comes from sysctl vm.swapusage display units and may be rounded; it is not a swap rate.",
        "Byte kosong dan isi kompresor macOS adalah jumlah halaman dari vm_stat dikali ukuran halamannya; byte kosong bukan memori yang tersedia. Jumlah swap berasal dari sysctl vm.swapusage dan bisa dibulatkan; ini bukan laju swap.",
    ),
    (
        "Baseline capacity metadata for interpreting process samples.",
        "Metadata kapasitas dasar untuk membaca sampel proses.",
    ),
    (
        "Nullable metrics are unmeasured, unsupported or inaccessible; disk capacity is the current working-directory filesystem only.",
        "Ukuran yang kosong berarti tidak diukur, tidak didukung, atau tidak bisa dibaca; kapasitas disk hanya untuk filesystem folder kerja saat ini.",
    ),
    (
        "Memory pressure is not inferred from free memory or a swap amount; available memory, startup enablement and host-level metrics may be unavailable.",
        "Tekanan memori tidak disimpulkan dari memori kosong atau jumlah swap; memori tersedia, status aktif startup, dan ukuran host bisa tidak tersedia.",
    ),
    (
        "Container /proc and filesystem values may reflect host-wide rather than cgroup limits; they are not ChromeOS or Windows host measurements.",
        "Nilai /proc dan filesystem di container bisa menunjukkan seluruh host, bukan batas cgroup; ini bukan ukuran host ChromeOS atau Windows.",
    ),
    (
        "No settings or processes were changed.",
        "Tidak ada pengaturan atau proses yang diubah.",
    ),
    (
        "System capacity in this execution environment",
        "Kapasitas sistem di lingkungan ini",
    ),
    (
        "Not measured: vm_stat free pages, compressor occupancy and a single swap amount do not establish macOS memory pressure. Compare Activity Monitor's Memory Pressure graph over time.",
        "Tidak diukur: halaman kosong vm_stat, isi kompresor, dan satu angka swap tidak membuktikan tekanan memori macOS. Bandingkan grafik Memory Pressure di Activity Monitor selama beberapa waktu.",
    ),
    (
        "macOS total memory metadata had an unsupported format.",
        "Format metadata memori total macOS tidak didukung.",
    ),
    (
        "macOS total memory metadata unavailable.",
        "Metadata memori total macOS tidak tersedia.",
    ),
    (
        "macOS free/compressed page counters were missing or could not be parsed; missing values remain unknown.",
        "Penghitung halaman kosong/terkompresi macOS tidak ada atau tidak bisa diurai; nilainya tetap tidak diketahui.",
    ),
    (
        "macOS vm_stat metadata unavailable; free/compressed memory remains unknown.",
        "Metadata vm_stat macOS tidak tersedia; memori kosong/terkompresi tetap tidak diketahui.",
    ),
    (
        "macOS swap usage had an unsupported format; swap remains unknown.",
        "Format pemakaian swap macOS tidak didukung; swap tetap tidak diketahui.",
    ),
    (
        "macOS swap usage metadata unavailable.",
        "Metadata pemakaian swap macOS tidak tersedia.",
    ),
    (
        "Use Activity Monitor to compare CPU and Memory over time; inspect Login Items in System Settings.",
        "Pakai Activity Monitor untuk membandingkan CPU dan Memory selama beberapa waktu; periksa Login Items di System Settings.",
    ),
    (
        "Use Task Manager Processes/Startup apps and Settings; review dependencies before changing anything.",
        "Pakai Task Manager bagian Processes/Startup apps dan Settings; tinjau dependensi sebelum mengubah apa pun.",
    ),
    (
        "Compare with your system monitor over time; inspect your desktop Startup Applications and systemd user service settings.",
        "Bandingkan dengan pemantau sistem selama beberapa waktu; periksa Startup Applications di desktop dan pengaturan layanan pengguna systemd.",
    ),
    (
        "Use your OS system monitor to compare CPU and memory over time; keep all processes running while reviewing.",
        "Pakai pemantau sistem OS untuk membandingkan CPU dan memori selama beberapa waktu; biarkan semua proses berjalan saat meninjau.",
    ),
    (
        "Windows startup inventory is not implemented; use Task Manager Startup apps.",
        "Inventaris startup Windows belum dibuat; pakai Startup apps di Task Manager.",
    ),
    (
        "Startup metadata directory inaccessible or linked.",
        "Folder metadata startup tidak bisa dibuka atau berupa link.",
    ),
    (
        "Startup review is limited to at most 100 user-level metadata filenames, with no enablement or dependency analysis.",
        "Tinjauan startup dibatasi 100 nama file metadata tingkat pengguna, tanpa analisis status aktif atau dependensi.",
    ),
    (
        "Startup metadata exists; enabled/running state is not established.",
        "Metadata startup ada; status aktif/berjalan belum dipastikan.",
    ),
    (
        "Filename and source directory only; configuration contents and command arguments were not read.",
        "Hanya nama file dan folder asalnya; isi konfigurasi dan argumen perintah tidak dibaca.",
    ),
    (
        "Not a complete startup inventory; symlinks, system entries and nested units are omitted.",
        "Bukan inventaris startup lengkap; symlink, entri sistem, dan unit bertingkat tidak dicantumkan.",
    ),
    (
        "Changing startup entries could affect dependent applications or services.",
        "Mengubah entri startup bisa memengaruhi aplikasi atau layanan yang bergantung padanya.",
    ),
    (
        "Confirm in OS settings whether this startup entry is enabled and still needed; filename presence does not measure startup cost. {}",
        "Cek di pengaturan OS apakah entri startup ini aktif dan masih perlu; adanya nama file tidak mengukur beban startup. {t}",
    ),
    (
        "Not measured for startup references.",
        "Tidak diukur untuk entri startup.",
    ),
    (
        "Unknown; no unit or plist contents are parsed.",
        "Tidak diketahui; isi unit atau plist tidak diurai.",
    ),
    (
        "Presence only; no startup performance impact measured.",
        "Hanya keberadaannya; dampak pada performa startup tidak diukur.",
    ),
    (
        "Startup metadata reference: {}",
        "Entri metadata startup: {}",
    ),
    // Decision preparation (ad-decision).
    (
        "Feature-specific evidence is absent.",
        "Bukti khusus untuk fitur ini tidak ada.",
    ),
    (
        "Collection coverage is {}; this is a scoped observation, not a complete device assessment.",
        "Cakupan pengumpulan {}; ini pengamatan terbatas, bukan penilaian perangkat secara lengkap.",
    ),
    (
        "This read-only review is not execution approval. A later action requires exact targets, current identity checks, consequences and explicit user confirmation.",
        "Tinjauan ini hanya membaca dan bukan persetujuan tindakan. Tindakan nanti perlu target pasti, pemeriksaan identitas terkini, penjelasan akibat, dan konfirmasi langsung dari pengguna.",
    ),
    (
        "An installed application record is available; installation is not evidence of disuse.",
        "Ada catatan aplikasi terpasang; terpasang bukan bukti tidak dipakai.",
    ),
    (
        "Application footprint unknown: {}",
        "Ukuran aplikasi tidak diketahui: {t}",
    ),
    ("not measured in this scan", "tidak diukur di pindaian ini"),
    (
        "Bundle/package logical size: {} bytes; method: {}; status: {}.",
        "Ukuran logis bundel/paket: {} byte; cara: {t}; status: {t}.",
    ),
    (
        "not recorded in this scan",
        "tidak tercatat di pindaian ini",
    ),
    (
        "A complete measured bundle footprint is unavailable; a partial total is a lower bound and package metadata may be an estimate.",
        "Ukuran bundel yang lengkap tidak tersedia; jumlah sebagian adalah batas bawah dan metadata paket bisa berupa perkiraan.",
    ),
    (
        "Last-use evidence unknown: {}",
        "Bukti pemakaian terakhir tidak diketahui: {t}",
    ),
    ("not available", "tidak tersedia"),
    (
        "Last-use timestamp cannot be compared reliably to this observation.",
        "Waktu pemakaian terakhir tidak bisa dibandingkan dengan pasti terhadap pengamatan ini.",
    ),
    (
        "Last-used source signal: {} ({} days before scan), source: {}. Opening metadata is not a complete activity history.",
        "Sinyal terakhir dipakai: {} ({} hari sebelum pindaian), sumber: {t}. Metadata buka bukan riwayat aktivitas lengkap.",
    ),
    ("source not recorded", "sumber tidak tercatat"),
    (
        "Running state unknown: {}",
        "Status berjalan tidak diketahui: {t}",
    ),
    ("not collected", "tidak dikumpulkan"),
    (
        "The application was observed running in the process snapshot.",
        "Aplikasi terlihat berjalan saat pengamatan proses.",
    ),
    (
        "Save work and decide how to close the application before any future uninstall; no process will be stopped by this review.",
        "Simpan pekerjaan dan tentukan cara menutup aplikasi sebelum mencopotnya nanti; tinjauan ini tidak menghentikan proses apa pun.",
    ),
    (
        "No matching process was observed in the snapshot; this does not prove the application is unused.",
        "Tidak ada proses yang cocok saat pengamatan; ini tidak membuktikan aplikasi tidak dipakai.",
    ),
    (
        "Private app data, licenses, reliable installation time and actual dependency graph are not measured by the bundle inventory.",
        "Data pribadi aplikasi, lisensi, waktu pemasangan yang andal, dan dependensi sebenarnya tidak diukur oleh inventaris bundel.",
    ),
    (
        "Do you still use this app, including occasional or offline work?",
        "Apakah aplikasi ini masih dipakai, termasuk sesekali atau saat offline?",
    ),
    (
        "Does another tool, browser extension, VPN or security workflow depend on it?",
        "Apakah ada alat lain, ekstensi browser, VPN, atau alur keamanan yang bergantung padanya?",
    ),
    (
        "Which documents, settings and licenses need backup or retention?",
        "Dokumen, pengaturan, dan lisensi mana yang perlu dicadangkan atau disimpan?",
    ),
    (
        "Review the exact installation location, measured size and usage source.",
        "Tinjau lokasi pemasangan persisnya, ukuran terukur, dan sumber data pemakaian.",
    ),
    (
        "Check the vendor's official uninstall instructions; identify a dedicated uninstaller if required.",
        "Cek petunjuk pencopotan resmi dari pembuatnya; cari pencopot khusus kalau perlu.",
    ),
    (
        "Record keep, review-later, skip or mark-reviewed; choose exact app/data scope separately for a future phase.",
        "Catat keep, review-later, skip, atau mark-reviewed; pilih cakupan aplikasi/data yang pasti secara terpisah nanti.",
    ),
    (
        "System application: independent removal is outside this workflow; use OS-supported application management.",
        "Aplikasi sistem: penghapusan sendiri di luar alur ini; pakai pengelolaan aplikasi dari OS.",
    ),
    (
        "This record appears to be a helper or uninstaller. Review it with its parent product rather than removing the component independently.",
        "Catatan ini tampaknya program pembantu atau pencopot. Tinjau bersama produk induknya, jangan hapus komponennya sendiri.",
    ),
    (
        "Related-app metadata hints exist; these are not proof of runtime dependencies.",
        "Ada petunjuk aplikasi terkait; ini bukan bukti dependensi saat berjalan.",
    ),
    (
        "Category {}; logical size {} bytes; modification time {}.",
        "Kategori {}; ukuran logis {} byte; waktu perubahan {}.",
    ),
    (
        "{} days since modification; modification age is not last use.",
        "{} hari sejak diubah; umur perubahan bukan pemakaian terakhir.",
    ),
    (
        "Reliable last use and owning app activity are unknown.",
        "Pemakaian terakhir yang andal dan aktivitas aplikasi pemilik tidak diketahui.",
    ),
    (
        "Backup/sync role and physical storage recovery are not established.",
        "Peran cadangan/sinkronisasi dan ruang fisik yang kembali belum dipastikan.",
    ),
    (
        "Is the file still needed for work, troubleshooting, restoration or offline use?",
        "Apakah file ini masih perlu untuk kerja, mencari masalah, pemulihan, atau pemakaian offline?",
    ),
    (
        "Is this the only copy you need, and is a usable backup available?",
        "Apakah ini satu-satunya salinan yang kamu perlukan, dan apakah ada cadangan yang bisa dipakai?",
    ),
    (
        "Do you still need this specific installer/version for reinstalling or offline recovery?",
        "Apakah installer/versi ini masih perlu untuk pasang ulang atau pemulihan offline?",
    ),
    (
        "An installer file is separate from an installed app; removing this file would not uninstall the application.",
        "File installer terpisah dari aplikasi terpasang; menghapus file ini tidak mencopot aplikasinya.",
    ),
    (
        "Is the owning application or build active, and can you afford regeneration/download time?",
        "Apakah aplikasi atau build pemiliknya sedang aktif, dan apakah kamu punya waktu untuk membuat/mengunduh ulang?",
    ),
    (
        "Is this log needed for an active support, audit or troubleshooting case?",
        "Apakah log ini perlu untuk kasus dukungan, audit, atau pencarian masalah yang masih berjalan?",
    ),
    (
        "Inspect the exact path and its purpose, then record keep or review-later if uncertain.",
        "Periksa lokasi persis dan fungsinya, lalu catat keep atau review-later kalau ragu.",
    ),
    (
        "If later selected for file cleanup, review backup/sync propagation and an OS Trash recovery route before approving exact targets.",
        "Kalau nanti dipilih untuk dibersihkan, tinjau dampak cadangan/sinkronisasi dan cara pemulihan dari Trash sebelum menyetujui target pasti.",
    ),
    (
        "{} members; {} / {} verification; logical redundant bytes {}.",
        "{} anggota; verifikasi {} / {}; byte logis berlebih {}.",
    ),
    (
        "Exact full-content verification is absent; filename, size or visual similarity alone is insufficient.",
        "Verifikasi isi lengkap tidak ada; kemiripan nama, ukuran, atau tampilan saja tidak cukup.",
    ),
    (
        "The purpose, external references and backup role of each copy are unknown.",
        "Fungsi, rujukan dari luar, dan peran cadangan tiap salinan tidak diketahui.",
    ),
    (
        "Physical storage recovery, clones and snapshot sharing are unknown.",
        "Ruang fisik yang kembali, klon, dan pembagian snapshot tidak diketahui.",
    ),
    (
        "Which exact path should remain available, and which applications or projects reference each copy?",
        "Lokasi persis mana yang harus tetap ada, dan aplikasi atau proyek mana yang merujuk tiap salinan?",
    ),
    (
        "Are these intentional backups, exports or app-managed uploads?",
        "Apakah ini cadangan, ekspor, atau unggahan aplikasi yang disengaja?",
    ),
    (
        "Has each proposed removal target been revalidated since this scan?",
        "Apakah tiap target yang diusulkan sudah diperiksa ulang sejak pindaian ini?",
    ),
    (
        "Compare every member path, modification date, size and link flags.",
        "Bandingkan lokasi, tanggal perubahan, ukuran, dan tanda link setiap anggota.",
    ),
    (
        "Choose a retained path explicitly; the displayed suggestion is only a neutral review starting point.",
        "Pilih sendiri lokasi yang dipertahankan; usulan yang tampil hanya titik awal yang netral.",
    ),
    (
        "Keep all app-managed or referenced copies until their owners and recovery requirements are established.",
        "Simpan semua salinan yang dikelola atau dirujuk aplikasi sampai pemilik dan kebutuhan pemulihannya jelas.",
    ),
    (
        "A path looks like project, backup or managed upload data. Establish references and retention requirements before considering any removal.",
        "Salah satu lokasi tampak seperti data proyek, cadangan, atau unggahan terkelola. Pastikan rujukan dan kebutuhan penyimpanannya sebelum mempertimbangkan penghapusan.",
    ),
    (
        "Resource measurements are observations, not proof of a persistent fault or a reason to uninstall an app.",
        "Ukuran sumber daya adalah pengamatan, bukan bukti masalah yang menetap atau alasan mencopot aplikasi.",
    ),
    (
        "Process sampled for {} seconds; {}",
        "Proses diamati selama {} detik; {t}",
    ),
    (
        "The observation window is under one second; collect a longer sample before attributing sustained load.",
        "Pengamatan kurang dari satu detik; ambil sampel lebih lama sebelum menyimpulkan beban yang menetap.",
    ),
    (
        "Is this process supporting work you are actively doing?",
        "Apakah proses ini mendukung pekerjaan yang sedang kamu lakukan?",
    ),
    (
        "Does the resource load persist after the current task finishes?",
        "Apakah bebannya tetap ada setelah tugas saat ini selesai?",
    ),
    (
        "Process ownership, dependencies and unsaved work must be understood before any later manual process action.",
        "Pemilik proses, dependensi, dan pekerjaan yang belum disimpan harus dipahami sebelum tindakan manual pada proses.",
    ),
    (
        "This is a system component; keep it running while investigating application workload.",
        "Ini komponen sistem; biarkan berjalan saat menyelidiki beban aplikasi.",
    ),
    (
        "Startup metadata presence is observed; enablement and startup impact were not measured.",
        "Metadata startup terlihat ada; status aktif dan dampak startup tidak diukur.",
    ),
    (
        "Enabled/running state, parent-app ownership and dependencies are unknown.",
        "Status aktif/berjalan, aplikasi induk, dan dependensi tidak diketahui.",
    ),
    (
        "Do you still need the parent application and its background features?",
        "Apakah aplikasi induk dan fitur latar belakangnya masih perlu?",
    ),
    (
        "Memory pressure unknown: {}",
        "Tekanan memori tidak diketahui: {t}",
    ),
    (
        "not collected in this scan",
        "tidak dikumpulkan di pindaian ini",
    ),
    (
        "Available memory is unknown; free pages and total RAM alone do not establish memory pressure.",
        "Memori tersedia tidak diketahui; halaman kosong dan total RAM saja tidak membuktikan tekanan memori.",
    ),
    (
        "Swap usage was not measured.",
        "Pemakaian swap tidak diukur.",
    ),
    (
        "What slowdown or resource symptom are you observing, and during which workload?",
        "Kelambatan atau gejala apa yang kamu rasakan, dan saat mengerjakan apa?",
    ),
    (
        "Compare resource observations over a longer representative workload in the OS system monitor.",
        "Bandingkan pemakaian sumber daya pada beban kerja yang mewakili dan lebih lama di pemantau sistem OS.",
    ),
    (
        "Review dependencies and active work before choosing any manual action; this report stops no processes and changes no startup entries.",
        "Tinjau dependensi dan pekerjaan aktif sebelum memilih tindakan manual; laporan ini tidak menghentikan proses dan tidak mengubah entri startup.",
    ),
    (
        "Protected, linked or cloud-managed content requires a separate owner-aware review.",
        "Isi yang dilindungi, berupa link, atau dikelola cloud perlu tinjauan terpisah bersama pemiliknya.",
    ),
    (
        "Hardlink count is unknown; logical copies do not establish physical recovery.",
        "Jumlah hardlink tidak diketahui; salinan logis tidak membuktikan ruang fisik yang kembali.",
    ),
    (
        "Hardlinked storage may be shared; a directory entry is not an extra physical copy.",
        "Penyimpanan hardlink bisa dipakai bersama; satu entri folder bukan salinan fisik tambahan.",
    ),
    // Plans (ad-actions/plan.rs, policy.rs, fingerprint.rs).
    (
        "Restore the item manually from OS Trash to the original target path. Do not empty Trash; subscriptions and external app data are retained. No permanent deletion fallback exists.",
        "Pulihkan item secara manual dari Trash ke lokasi asalnya. Jangan kosongkan Trash; langganan dan data aplikasi di luar bundel tetap ada. Tidak ada jalur hapus permanen.",
    ),
    (
        "action plan holds a number outside the exact range",
        "rencana berisi angka di luar rentang yang bisa dicatat persis",
    ),
    (
        "invalid action plan identity",
        "identitas rencana tidak valid",
    ),
    (
        "plan action or operating system mismatch",
        "tindakan atau sistem operasi pada rencana tidak cocok",
    ),
    (
        "plan expired or clock is inconsistent; create and review a fresh plan",
        "rencana kedaluwarsa atau jam tidak konsisten; buat dan baca rencana baru",
    ),
    (
        "backup review or read budget missing",
        "konfirmasi cadangan atau batas baca tidak ada",
    ),
    (
        "target type or file identity is missing",
        "jenis target atau identitas file tidak ada",
    ),
    (
        "bundle-only uninstall acknowledgement is missing",
        "konfirmasi copot bundel saja tidak ada",
    ),
    (
        "action plan content changed; approval hash does not match",
        "isi rencana berubah; hash persetujuan tidak cocok",
    ),
    (
        "target outside approved action root",
        "target di luar folder yang disetujui",
    ),
    (
        "review backup/retention needs, then explicitly pass --backup-reviewed",
        "cek dulu kebutuhan cadangan, lalu nyatakan sudah dicek (--backup-reviewed)",
    ),
    (
        "action read budget must be 1 byte..64GiB",
        "batas baca tindakan harus 1 byte..64GiB",
    ),
    (
        "scan is older than 24 hours or clock differs; rescan before planning actions",
        "pindaian lebih dari 24 jam atau jam berbeda; pindai ulang sebelum membuat rencana",
    ),
    (
        "execution requires a confirmed native local environment; subsystem/remote actions are unavailable",
        "tindakan perlu perangkat lokal yang sudah dipastikan; tindakan lewat subsistem/remote tidak tersedia",
    ),
    (
        "UNSUPPORTED: safe native Trash execution is not available on this platform",
        "TIDAK DIDUKUNG: pemindahan aman ke Trash belum tersedia di platform ini",
    ),
    (
        "finding is not in this scan",
        "temuan tidak ada di pindaian ini",
    ),
    (
        "an exact --target path is required",
        "path --target yang persis wajib diisi",
    ),
    (
        "action must be trash or uninstall",
        "tindakan harus trash atau uninstall",
    ),
    (
        "the operating system random source failed",
        "sumber acak sistem operasi gagal",
    ),
    (
        "Trash plans require a junk file or an exact duplicate member",
        "rencana Trash perlu file sampah atau anggota duplikat yang sama persis",
    ),
    (
        "duplicate member lacks exact content verification",
        "anggota duplikat belum diverifikasi isinya sama persis",
    ),
    (
        "target is not a file recorded in this finding",
        "target bukan file yang tercatat di temuan ini",
    ),
    (
        "target is outside scope or excluded",
        "target di luar cakupan atau dikecualikan",
    ),
    (
        "target changed since scan; rescan",
        "target berubah sejak pindaian; pindai ulang",
    ),
    (
        "duplicate action requires a different exact --keep member path",
        "tindakan duplikat perlu path --keep dari anggota lain",
    ),
    (
        "retained member is not approved in this group",
        "salinan yang disimpan bukan anggota kelompok ini",
    ),
    (
        "retained member outside approved roots",
        "salinan yang disimpan berada di luar folder yang disetujui",
    ),
    (
        "retained/selected content or identity changed; rescan",
        "isi atau identitas salinan yang disimpan/dipilih berubah; pindai ulang",
    ),
    (
        "Only this exact regular file is moved to OS Trash; other files remain. Physical space is not promised while Trash retains it.",
        "Hanya file ini yang dipindahkan ke Trash; file lain tetap ada. Ruang fisik belum tentu kembali selama file masih di Trash.",
    ),
    (
        "Backup retention was acknowledged by the user; the tool did not create a backup.",
        "Pengguna menyatakan sudah mengecek cadangan; alat ini tidak membuat cadangan.",
    ),
    (
        "This file is also in an exact duplicate group of this scan. This plan does not check that another copy still exists.",
        "File ini juga ada di kelompok duplikat pada pindaian ini. Rencana ini tidak memeriksa apakah salinan lain masih ada.",
    ),
    (
        "UNSUPPORTED: application uninstall execution currently supports eligible macOS bundles only; use the package manager/vendor UI elsewhere",
        "TIDAK DIDUKUNG: pencopotan aplikasi saat ini hanya untuk bundel macOS yang memenuhi syarat; di OS lain pakai package manager atau tampilan pembuatnya",
    ),
    (
        "target must equal the application's recorded installation location",
        "target harus sama dengan lokasi pemasangan aplikasi yang tercatat",
    ),
    (
        "system/helper/running/related or unknown app requires vendor/manual review; no bundle action",
        "aplikasi sistem/pembantu/berjalan/terkait atau tidak dikenal perlu tinjauan manual; tidak ada tindakan bundel",
    ),
    (
        "review vendor instructions, confirm no dedicated uninstaller is needed, and explicitly pass --bundle-only",
        "baca petunjuk pembuatnya, pastikan tidak perlu pencopot khusus, lalu beri --bundle-only",
    ),
    (
        "only immediate user Application bundles are eligible",
        "hanya bundel yang langsung ada di folder Applications yang memenuhi syarat",
    ),
    (
        "bundle metadata changed or lacks recorded modification time; rescan",
        "metadata bundel berubah atau waktu perubahannya tidak tercatat; pindai ulang",
    ),
    (
        "This is a bundle-only uninstall: the selected .app moves to Trash. External documents, preferences, caches, login items and subscriptions are retained.",
        "Ini hanya mencopot bundel: .app yang dipilih pindah ke Trash. Dokumen, preferensi, cache, login item, dan langganan di luar bundel tetap ada.",
    ),
    (
        "A dedicated vendor uninstaller may be required for integrations; use it manually instead of this action if applicable.",
        "Integrasi mungkin perlu pencopot khusus dari pembuatnya; kalau ada, pakai itu secara manual, bukan tindakan ini.",
    ),
    (
        "Restore the app from Trash if needed; no process is stopped and no administrator access is requested.",
        "Pulihkan aplikasi dari Trash kalau perlu; tidak ada proses yang dihentikan dan tidak ada akses administrator yang diminta.",
    ),
    (
        "protected or cloud path cannot be trashed",
        "lokasi yang dilindungi atau cloud tidak bisa dipindahkan ke Trash",
    ),
    (
        "file is already in a Trash folder; choose a copy outside it",
        "file sudah ada di folder Trash; pilih salinan di luarnya",
    ),
    (
        "project, managed upload or backup path requires manual owner-aware cleanup",
        "lokasi proyek, unggahan terkelola, atau cadangan perlu dibersihkan manual bersama pemiliknya",
    ),
    (
        "working repository requires manual project-aware cleanup",
        "repositori kerja perlu dibersihkan manual dengan memahami proyeknya",
    ),
    (
        "working repository check was inaccessible",
        "pemeriksaan repositori kerja tidak bisa dilakukan",
    ),
    (
        "protected or non-application target",
        "target dilindungi atau bukan aplikasi",
    ),
    (
        "application has integration components; use vendor uninstall flow",
        "aplikasi punya komponen integrasi; pakai alur pencopotan dari pembuatnya",
    ),
    (
        "application integration checks were inaccessible",
        "pemeriksaan integrasi aplikasi tidak bisa dilakukan",
    ),
    (
        "integration/security/helper app requires official vendor uninstall flow",
        "aplikasi integrasi/keamanan/pembantu perlu alur pencopotan resmi dari pembuatnya",
    ),
    ("invalid action root", "folder tindakan tidak valid"),
    (
        "action parent must be user-owned and not group/world writable, or the trusted system Applications directory",
        "folder induk harus milik pengguna dan tidak bisa ditulis pengguna lain, atau folder Applications sistem yang tepercaya",
    ),
    (
        "unexpected target type or ownership",
        "jenis atau pemilik target tidak sesuai",
    ),
    (
        "unknown identity, mount boundary or shared hardlink rejected",
        "identitas tidak diketahui, volume lain, atau hardlink bersama ditolak",
    ),
    (
        "target exceeds action hash budget; increase --max-bytes deliberately or use manual review",
        "target melebihi batas hash; naikkan --max-bytes dengan sengaja atau tinjau manual",
    ),
    ("target changed while opening", "target berubah saat dibuka"),
    (
        "action hash budget exceeded",
        "batas hash tindakan terlampaui",
    ),
    (
        "target changed during fingerprinting",
        "target berubah saat diperiksa",
    ),
    ("no file identity", "identitas file tidak ada"),
    (
        "bundle action depth limit reached",
        "batas kedalaman bundel tercapai",
    ),
    (
        "bundle identity or mount boundary unsupported",
        "identitas bundel atau batas volume tidak didukung",
    ),
    (
        "bundle action entry limit reached; use vendor/manual uninstall",
        "batas jumlah entri bundel tercapai; pakai pencopotan manual atau dari pembuatnya",
    ),
    (
        "bundle changed during directory open",
        "bundel berubah saat foldernya dibuka",
    ),
    (
        "bundle action entry limit reached",
        "batas jumlah entri bundel tercapai",
    ),
    (
        "bundle logical size overflow",
        "ukuran logis bundel terlalu besar",
    ),
    (
        "bundle exceeds action read budget; increase --max-bytes deliberately or use vendor/manual uninstall",
        "bundel melebihi batas baca; naikkan --max-bytes dengan sengaja atau pakai pencopotan manual atau dari pembuatnya",
    ),
    (
        "bundle file changed while opening",
        "file bundel berubah saat dibuka",
    ),
    (
        "bundle action read budget exceeded",
        "batas baca bundel terlampaui",
    ),
    (
        "bundle file changed during fingerprinting",
        "file bundel berubah saat diperiksa",
    ),
    // Carrying a plan out (ad-actions/execute.rs, lib.rs, native.rs).
    (
        "UNSUPPORTED: no verified native Trash backend available; use OS/vendor UI manually",
        "TIDAK DIDUKUNG: tidak ada jalur Trash yang terverifikasi; pakai tampilan OS atau pembuatnya secara manual",
    ),
    (
        "actions require current native local execution; SSH/subsystem/container execution is unavailable",
        "tindakan harus dijalankan langsung di perangkat ini; lewat SSH/subsistem/container tidak tersedia",
    ),
    (
        "actions refuse administrator (root) rights; run them as the user who owns the files",
        "tindakan menolak hak administrator (root); jalankan sebagai pengguna pemilik file",
    ),
    (
        "action journal does not match this plan",
        "jurnal tindakan tidak cocok dengan rencana ini",
    ),
    (
        "plan requires --scan and --finding",
        "plan perlu --scan dan --finding",
    ),
    (
        "cancelled review session cannot create action plans",
        "sesi tinjauan yang sudah ditutup tidak bisa membuat rencana",
    ),
    (
        "apply requires the reviewed --plan ID and its exact --approve SHA-256 hash",
        "apply perlu ID --plan yang sudah dibaca dan hash SHA-256 --approve yang persis",
    ),
    (
        "approval or saved plan hash mismatch",
        "hash persetujuan atau rencana tersimpan tidak cocok",
    ),
    (
        "review session cancelled; action rejected",
        "sesi tinjauan sudah ditutup; tindakan ditolak",
    ),
    (
        "native operation may have occurred but final journal could not be saved; inspect original and Trash, no retry: {} (status {}, original {}, Trash {})",
        "pemindahan mungkin sudah terjadi tapi jurnal akhirnya gagal disimpan; periksa lokasi asal dan Trash, jangan diulang: {t} (status {}, asal {}, Trash {})",
    ),
    (
        "explicit approval hash does not match the displayed plan",
        "hash persetujuan tidak cocok dengan rencana yang ditampilkan",
    ),
    (
        "selection or target fingerprint changed; create a fresh plan",
        "pilihan atau sidik target berubah; buat rencana baru",
    ),
    (
        "application is running; save work and close it manually before creating a fresh plan",
        "aplikasi sedang berjalan; simpan pekerjaan dan tutup sendiri sebelum membuat rencana baru",
    ),
    (
        "cannot establish current running state; uninstall blocked",
        "status berjalan saat ini tidak bisa dipastikan; pencopotan diblokir",
    ),
    (
        "Native Trash operation started; an interrupted result must be inspected before any retry.",
        "Pemindahan ke Trash dimulai; kalau terputus, hasilnya harus diperiksa sebelum mencoba lagi.",
    ),
    (
        "cannot persist start journal; no native action dispatched: {}",
        "jurnal awal tidak bisa disimpan; tidak ada tindakan yang dijalankan: {t}",
    ),
    (
        "Cancelled before native dispatch",
        "Dibatalkan sebelum dijalankan",
    ),
    (
        "Selected or retained item changed before native dispatch; create a fresh plan",
        "Item yang dipilih atau disimpan berubah sebelum dijalankan; buat rencana baru",
    ),
    (
        "Native operation returned an error; no permanent-deletion fallback or automatic retry. Inspect original path and Trash. {}",
        "Pemindahan mengembalikan galat; tidak ada hapus permanen atau percobaan ulang otomatis. Periksa lokasi asal dan Trash. {t}",
    ),
    (
        "Native call returned but original path is still present or inaccessible; inspect both locations. No retry was attempted.",
        "Pemindahan selesai dipanggil tapi lokasi asal masih ada atau tidak bisa dibaca; periksa kedua lokasi. Tidak ada percobaan ulang.",
    ),
    (
        "Selected item moved to native OS Trash. Restore manually from Trash to the recorded original path if needed; do not empty Trash.",
        "Item yang dipilih sudah dipindahkan ke Trash. Kalau perlu, pulihkan manual dari Trash ke lokasi asal yang tercatat; jangan kosongkan Trash.",
    ),
    (
        "The item in Trash could not be read back to confirm it.",
        "Item di Trash tidak bisa dibaca lagi untuk memastikannya.",
    ),
    (
        "Native call returned but the item at the reported Trash location could not be confirmed as the planned one; inspect both locations. No retry was attempted.",
        "Pemindahan selesai dipanggil tapi item di lokasi Trash yang dilaporkan tidak bisa dipastikan sama dengan rencana; periksa kedua lokasi. Tidak ada percobaan ulang.",
    ),
    (
        "Bundle-only uninstall; external app data, integrations and subscriptions were not removed.",
        "Hanya bundel yang dicopot; data aplikasi di luar bundel, integrasi, dan langganan tidak dihapus.",
    ),
    (
        "invalid native Trash destination",
        "lokasi tujuan di Trash tidak valid",
    ),
    // Saved sessions (ad-session).
    (
        "invalid scan or finding ID",
        "ID pindaian atau temuan tidak valid",
    ),
    (
        "session directory cannot be a volume root",
        "folder sesi tidak boleh akar volume",
    ),
    (
        "session directory contains a link or non-directory",
        "folder sesi berisi link atau bukan folder",
    ),
    (
        "session directory changed while opening",
        "folder sesi berubah saat dibuka",
    ),
    (
        "session directory must be private (mode 0700)",
        "folder sesi harus pribadi (mode 0700)",
    ),
    (
        "session must be a bounded regular file",
        "sesi harus berupa file biasa dengan ukuran wajar",
    ),
    (
        "session file changed while opening",
        "file sesi berubah saat dibuka",
    ),
    (
        "session file must be private (mode 0600)",
        "file sesi harus pribadi (mode 0600)",
    ),
    (
        "session has trailing data",
        "ada data tambahan di akhir file sesi",
    ),
    (
        "stored scan ID or schema version is invalid",
        "ID pindaian atau versi skema tersimpan tidak valid",
    ),
    ("invalid review state", "status tinjauan tidak valid"),
    (
        "invalid stored review decision",
        "keputusan tinjauan tersimpan tidak valid",
    ),
    ("scan ID already exists", "ID pindaian sudah ada"),
    (
        "action plan already exists or cannot be inspected",
        "rencana sudah ada atau tidak bisa diperiksa",
    ),
    (
        "plan already attempted; inspect the action journal and original/Trash locations before creating a new plan",
        "rencana sudah pernah dijalankan; periksa jurnal tindakan serta lokasi asal dan Trash sebelum membuat rencana baru",
    ),
    (
        "session is busy or has a stale lock (check other running instances): {} exists. If no agent-doctor, agent-doctor-ui or osascript is running, a stopped run left it behind and you can delete that file",
        "sesi sedang dipakai atau ada kunci lama (cek program lain yang berjalan): {} ada. Kalau tidak ada agent-doctor, agent-doctor-ui, atau osascript yang berjalan, file itu sisa proses yang terhenti dan boleh kamu hapus",
    ),
    (
        "cannot create the lock file {}: {}",
        "file kunci {} tidak bisa dibuat: {}",
    ),
    (
        "refusing to replace linked or special session file",
        "menolak mengganti file sesi yang berupa link atau file khusus",
    ),
    ("save session: {}", "menyimpan sesi: {t}"),
    (
        "decision must be keep, review-later, skip, or mark-reviewed",
        "keputusan harus keep, review-later, skip, atau mark-reviewed",
    ),
    (
        "review note exceeds 8192 bytes",
        "catatan tinjauan lebih dari 8192 byte",
    ),
    (
        "session is cancelled; findings remain available for inspection and export",
        "sesi sudah ditutup; temuan tetap bisa dibaca dan diekspor",
    ),
    ("%AppData% is not defined", "%AppData% tidak ada"),
    ("$HOME is not defined", "$HOME tidak ada"),
    (
        "path in $XDG_CONFIG_HOME is relative",
        "path di $XDG_CONFIG_HOME bukan path lengkap",
    ),
    // Report writer and terminal preview (ad-report, ad-cli).
    (
        "Terminal preview: first 20 of {} findings. Use report/export for the stored complete inventory, or redirect scan output to a file.",
        "Pratinjau terminal: 20 pertama dari {} temuan. Pakai report/export untuk inventaris lengkap yang tersimpan, atau arahkan keluaran scan ke file.",
    ),
    // The UI server.
    ("it stopped unexpectedly", "berhenti tiba-tiba"),
    ("session not found", "sesi tidak ditemukan"),
    (
        "the scan finished but could not be saved: {}",
        "pindaian selesai, tapi hasilnya tidak bisa disimpan: {}",
    ),
    (
        "the scan stopped unexpectedly; nothing was saved",
        "pindaian berhenti tiba-tiba; tidak ada yang disimpan",
    ),
];
