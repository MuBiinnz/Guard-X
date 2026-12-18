# Kebijakan Keamanan Guard Go

Guard Go adalah produk keamanan. Celah di Guard Go sendiri bisa membahayakan semua situs yang dilindunginya. Karena itu setiap laporan kami tangani dengan serius dan secepat mungkin.

## Versi yang didukung

| Versi | Dukungan perbaikan keamanan |
| --- | --- |
| Belum ada rilis stabil | Laporan untuk kode di branch `main` tetap kami terima |

Setelah rilis stabil pertama, perbaikan keamanan hanya diberikan untuk **versi minor terbaru**. Versi lama tidak menerima backport, jadi pastikan Guard Go selalu diperbarui.

## Cara melaporkan celah

**Jangan laporkan celah keamanan lewat Issues, Discussions, atau pull request publik.**

Pilih salah satu jalur privat berikut:

1. **GitHub Private Vulnerability Reporting** – buka tab [Security](https://github.com/MuBiinnz/Guard-X/security) di repo ini, lalu klik **Report a vulnerability**.
2. **Email** – kirim ke {{EMAIL_SECURITY}} dengan subjek `[Guard Go Security] <ringkasan singkat>`.

Laporan yang baik berisi:

- Versi Guard Go, versi WordPress, versi PHP, dan jenis hosting (shared, VPS, LiteSpeed, Apache, nginx).
- Komponen yang terdampak: plugin agent, Shield, penjaga inti, dashboard, API, atau proses update.
- Dampaknya: apa yang bisa dilakukan penyerang (melewati firewall, membaca data, menjalankan kode, membajak perintah, mengakali lisensi, mengakses akun lain, dan sebagainya).
- Langkah reproduksi yang jelas: request, payload, konfigurasi, dan hasil yang terlihat.
- Bukti pendukung bila ada (log, tangkapan layar, video singkat). Sensor data pribadi dan kunci lisensi Anda.

## Yang bisa Anda harapkan dari kami

| Tahap | Target waktu |
| --- | --- |
| Konfirmasi laporan diterima | ≤ 2 hari kerja |
| Hasil triase awal (valid atau tidak, tingkat keparahan) | ≤ 5 hari kerja |
| Perbaikan celah kritis setelah terkonfirmasi | ≤ 72 jam |
| Perbaikan celah tinggi | ≤ 14 hari |
| Perbaikan celah sedang dan rendah | Rilis terjadwal berikutnya |

Selama proses berlangsung kami akan memberi kabar perkembangan. Setelah perbaikan dirilis dan pelanggan diberi waktu memperbarui, kami menerbitkan advisory di tab Security repo ini.

## Pengungkapan terkoordinasi

- Mohon jangan mempublikasikan detail celah sebelum perbaikan dirilis, atau paling lambat **90 hari** sejak laporan diterima, mana yang lebih dulu.
- Bila perbaikan butuh waktu lebih lama, kami akan menghubungi Anda untuk menyepakati jadwal baru.
- Bila celah sudah dieksploitasi secara aktif, kami bisa mempercepat pengumuman demi melindungi pelanggan.

## Batasan pengujian

Agar pengujian Anda tetap aman dan sah secara hukum:

- **Uji hanya di instalasi WordPress milik Anda sendiri**, dengan Guard Go yang Anda pasang sendiri.
- **Jangan menguji situs pelanggan Guard Go atau situs pihak lain.** Mengakses sistem elektronik orang lain tanpa izin dapat melanggar UU ITE.
- Jangan menguji server pusat atau dashboard produksi Guard Go tanpa izin tertulis dari kami. Bila perlu menguji komponen server, hubungi kami lebih dulu untuk mendapat lingkungan uji.
- Jangan melakukan serangan DoS/DDoS, spam, rekayasa sosial terhadap staf atau pelanggan, atau serangan fisik.
- Jangan mengakses, mengubah, atau menyimpan data milik orang lain. Bila tidak sengaja menemukan data pihak lain, hentikan pengujian dan segera laporkan.

Kami tidak akan menempuh jalur hukum terhadap peneliti yang melaporkan celah dengan itikad baik, mengikuti batasan di atas, dan memberi kami waktu wajar untuk memperbaiki.

## Di luar cakupan

Laporan berikut umumnya tidak kami anggap celah keamanan Guard Go:

- Celah di WordPress core, plugin, atau tema lain yang tidak berhubungan dengan Guard Go. Silakan laporkan ke pengembangnya masing-masing.
- Masalah yang hanya terjadi karena konfigurasi server pelanggan yang tidak aman di luar kendali Guard Go.
- Laporan hasil pemindai otomatis tanpa bukti dampak nyata.
- Header keamanan yang kurang di halaman yang tidak memuat data sensitif.
- Serangan yang membutuhkan akses administrator penuh ke situs yang sudah diambil alih.
- Membuat salinan plugin tanpa pengecekan lisensi. Kode plugin berlisensi GPL; layanan cloud tetap membutuhkan langganan aktif.

## Penghargaan

Pelapor celah yang valid dicantumkan di bagian ucapan terima kasih pada advisory dan `CHANGELOG.md`, kecuali Anda meminta tetap anonim. Program imbalan uang (bug bounty) belum tersedia saat ini.

## Kontak

- Email keamanan: {{EMAIL_SECURITY}}
- Pertanyaan umum dan dukungan teknis (bukan celah keamanan): {{EMAIL_SUPPORT}}

© 2026 PT Webekspres Teknologi Indonesia
