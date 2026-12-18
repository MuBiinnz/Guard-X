# Changelog

Semua perubahan penting pada Guard Go dicatat di file ini.

Format mengikuti [Keep a Changelog](https://keepachangelog.com/id-ID/1.1.0/), dan penomoran versi mengikuti [Semantic Versioning](https://semver.org/lang/id/):

- **MAJOR** (`2.0.0`) – perubahan yang tidak kompatibel dengan versi sebelumnya.
- **MINOR** (`1.1.0`) – fitur baru yang tetap kompatibel; dirilis terjadwal setiap 3 bulan.
- **PATCH** (`1.0.1`) – perbaikan bug dan hotfix keamanan; dirilis kapan saja bila diperlukan.

Setiap rilis diberi salah satu label:

- `[Terjadwal]` – rilis fitur dan perbaikan 3 bulanan.
- `[Hotfix Keamanan]` – perbaikan celah keamanan di luar jadwal. Segera perbarui.

Pembaruan aturan firewall, virtual patch, dan blocklist dikirim dari server Guard Go dan tidak dicatat di file ini.

Kelompok perubahan yang dipakai: **Ditambahkan**, **Diubah**, **Usang**, **Dihapus**, **Diperbaiki**, **Keamanan**.

## [Unreleased]

### Ditambahkan

- Fase 1 – Shield: firewall di dalam situs yang dimuat sebelum WordPress lewat `auto_prepend_file`, dengan mode cadangan must-use plugin. Bersifat fail-open: error internal tidak pernah menghentikan situs.
- 37 aturan dasar: SQL injection, XSS, path traversal/LFI, stream wrapper, RCE, PHP object injection, Log4Shell, upload berbahaya, dan pengintaian.
- Normalisasi input: decode URL berlapis, entitas HTML, komentar SQL (termasuk komentar berversi MySQL), dan huruf besar-kecil.
- Pemeriksaan isi file unggahan untuk kode PHP tersembunyi (webshell di dalam gambar).
- Mode belajar 7 hari (catat tanpa memblokir) yang otomatis berubah menjadi blokir penuh.
- Anti brute force: 5 gagal per IP dalam 5 menit memblokir IP 1 jam; 20 gagal ke satu akun dalam 5 menit mengunci akun 30 menit.
- Deteksi pengintaian: file sensitif (`.env`, `.git`, backup `wp-config`), pemindai otomatis, enumerasi author dan REST users.
- IP asli dari Cloudflare hanya dipercaya bila koneksi datang dari rentang IP Cloudflare.
- Installer aman: `.user.ini` hanya diubah di dalam blok bertanda, tidak menimpa `auto_prepend_file` milik plugin lain, dan pencopotan mengembalikan file asli byte demi byte.
- Halaman admin: status Shield, ganti mode, kejadian terbaru, blokir dan buka blokir IP.
- Quality gate CI: matriks PHP 7.4–8.4, PHPCS (PSR-12 + keamanan WordPress + kompatibilitas), PHPStan level 8, cakupan tes ≥ 85%, benchmark p95 ≤ 5 ms, audit dependensi, pemindaian rahasia, dan Semgrep.
- `README.md`: kegunaan, fungsi, tujuan dibangun, persyaratan, harga, langkah pemasangan, dan FAQ.
- `SECURITY.md`: kebijakan pelaporan celah keamanan dan pengungkapan terkoordinasi.
- `LICENSE`: GNU General Public License v2.0.
- `CHANGELOG.md`: file ini.

<!--
Template untuk rilis berikutnya (salin ke atas [Unreleased] saat merilis):

## [x.y.z] - YYYY-MM-DD [Terjadwal | Hotfix Keamanan]

### Ditambahkan
- ...

### Diubah
- ...

### Diperbaiki
- ...

### Keamanan
- Ringkasan celah tanpa detail eksploit, tingkat keparahan, dan tautan advisory. Terima kasih kepada <nama pelapor>.

Tautan perbandingan versi di bagian bawah:
[x.y.z]: https://github.com/MuBiinnz/Guard-X/compare/vA.B.C...vx.y.z
-->

[Unreleased]: https://github.com/MuBiinnz/Guard-X/commits/main
