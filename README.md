# Guard Go

**Perlindungan berlapis untuk website WordPress: memblokir serangan, menjaga inti aplikasi, mencatat aktivitas tersembunyi, dan memulihkan situs yang tertembus.**

Dibangun dan dikelola oleh [PT Webekspres Teknologi Indonesia](https://webekspres.id).

> **Status: dalam pengembangan (MVP).** Repo ini belum siap dipakai di situs produksi. Ikuti rilis di tab [Releases](https://github.com/MuBiinnz/Guard-X/releases) untuk versi beta dan versi stabil pertama.

---

## Daftar isi

- [Kenapa Guard Go dibangun](#kenapa-guard-go-dibangun)
- [Apa yang dilakukan Guard Go](#apa-yang-dilakukan-guard-go)
- [Cara kerja](#cara-kerja)
- [Persyaratan](#persyaratan)
- [Harga dan langganan](#harga-dan-langganan)
- [Langkah pemasangan](#langkah-pemasangan)
- [Setelah terpasang](#setelah-terpasang)
- [Saat langganan habis](#saat-langganan-habis)
- [Data yang dikirim ke server Guard Go](#data-yang-dikirim-ke-server-guard-go)
- [Pembatalan dan refund](#pembatalan-dan-refund)
- [Update dan rilis](#update-dan-rilis)
- [FAQ](#faq)
- [Melaporkan celah keamanan](#melaporkan-celah-keamanan)
- [Lisensi](#lisensi)
- [Kontak](#kontak)

---

## Kenapa Guard Go dibangun

Banyak website WordPress diretas tanpa pemiliknya sadar. Pola yang paling sering kami temui di Indonesia:

- Konten judi online disisipkan diam-diam dan hanya tampil ke Google, sehingga pemilik situs tidak melihatnya.
- Webshell ditanam di folder `uploads`, lalu dipakai untuk masuk kembali kapan saja.
- Cron dan akun admin tersembunyi dibuat sebagai pintu belakang.
- Situs baru ketahuan diretas setelah Google memberi tanda bahaya atau pengunjung mengeluh.

Guard Go dibangun dari pengalaman menangani insiden seperti ini. Tujuannya sederhana: **serangan dihentikan sebelum masuk, yang lolos ketahuan dalam hitungan menit, dan situs yang tertembus kembali bersih dalam waktu kurang dari satu jam.**

## Apa yang dilakukan Guard Go

| Lapis | Fungsi |
| --- | --- |
| **Cegah** | Hardening otomatis, virtual patch untuk plugin/tema yang diketahui rentan, dan pemblokiran pemindai sebelum mereka mencoba eksploit. |
| **Tahan** | Firewall di dalam aplikasi (Shield) memeriksa setiap request sebelum WordPress berjalan. Ia memblokir SQL injection, XSS, path traversal, upload file berbahaya, dan brute force login. Saat serangan besar, perlindungan dinaikkan ke edge Cloudflare. |
| **Lindungi inti** | File inti WordPress, `wp-config.php`, `.htaccess`, database, akun admin, dan sesi dijaga. Perubahan file inti yang tidak sah dikembalikan otomatis dari sumber resmi. |
| **Catat yang tak terlihat** | Log aktivitas anti-ubah (hash berantai) untuk login, perubahan user, plugin, opsi, dan file. Juga mendeteksi koneksi keluar ke server mencurigakan, cron dan must-use plugin siluman, serta konten tersembunyi yang hanya tampil ke Google. |
| **Pulihkan** | Lockdown, karantina file berbahaya, pembersihan database, dan restore dari backup bersih. Setelah itu proteksi yang rusak dipasang ulang otomatis. |
| **Laporkan** | Alert real-time lewat email dan WhatsApp, dashboard admin sendiri, dan laporan bulanan PDF. |

Guard Go **tidak** menyerang balik penyerang. Menyerang sistem orang lain melanggar hukum, dan alamat IP penyerang hampir selalu milik korban lain. Sebagai gantinya, Guard Go memblokir, mengumpulkan bukti, dan menyiapkan laporan untuk pihak berwenang.

## Cara kerja

```
Pengunjung / penyerang
        │
        ▼
Cloudflare (edge)  ◄────── aturan blokir saat serangan besar
        │
        ▼
Shield (firewall di dalam situs)  ──► request berbahaya diblokir < 5 ms
        │
        ▼
WordPress  ◄── Penjaga inti (file, config, database, admin)
        │
        ▼
Agent Guard Go  ⇄  Server pusat Guard Go
                   (aturan, blocklist bersama, backup, dashboard, alert, laporan)
```

- Plugin di repo ini adalah **agent** yang berjalan di situs Anda.
- Layanan cloud (aturan terbaru, blocklist bersama, backup, pemulihan, dashboard, alert, dan laporan) berjalan di server pusat Guard Go dan membutuhkan langganan aktif.
- Agent hanya menjalankan aksi dari daftar tetap yang ditandatangani server. Ia tidak pernah menjalankan perintah atau kode bebas.

## Persyaratan

| Komponen | Minimal |
| --- | --- |
| WordPress | 6.0 atau lebih baru |
| PHP | 7.4 – 8.3 |
| Ekstensi PHP | cURL, OpenSSL, sodium (libsodium) |
| Cloudflare | **Wajib.** Domain harus memakai Cloudflare dengan proxy aktif (awan oranye). Paket Free sudah cukup. |
| Hosting | Shared hosting, VPS, atau cloud. Lebih optimal bila hosting mengizinkan `auto_prepend_file` lewat `.user.ini`. |
| Cron | WP-Cron aktif. Cron hosting yang memanggil `wp-cron.php` tiap 5 menit sangat disarankan. |

Dukungan Laravel (package Composer) direncanakan di versi 1.

## Harga dan langganan

Harga per **akun**, sudah termasuk PPN 11%. Satu akun bisa melindungi **maksimal 8 situs**.

| Durasi | Masa aktif | Diskon | Harga |
| --- | --- | --- | --- |
| 1 bulan | 30 hari | – | Rp250.000 |
| 2 bulan | 60 hari | – | Rp500.000 |
| 3 bulan | 90 hari | – | Rp750.000 |
| 6 bulan | 180 hari | 5% | Rp1.425.000 |
| 12 bulan | 360 hari | 8% | Rp2.760.000 |

**Termasuk:** backup off-site 250 GB per akun (untuk semua situs dan semua versi backup), dashboard admin, alert real-time, dan laporan bulanan.

**Add-on kapasitas backup (per bulan, per akun):**

| Tambahan | Harga |
| --- | --- |
| +250 GB | Rp130.000 |
| +500 GB | Rp240.000 |
| +1 TB | Rp450.000 |

**Aturan langganan:**

- Tidak ada uji coba gratis. Guard Go aktif setelah berlangganan.
- Hitung mundur masa aktif **baru dimulai saat agent pertama kali aktif di situs pertama Anda**, bukan saat membayar.
- Kunci lisensi harus diaktifkan dalam **10 hari** (paket 1 bulan) atau **25 hari** (paket 2–12 bulan) setelah pembayaran. Bila lewat, hitung mundur dimulai otomatis.
- Perpanjangan sebelum habis ditambahkan ke sisa masa aktif.
- Pemakaian backup diberi peringatan di 80%, 95%, dan 100% kuota. Di atas 250 GB, backup tetap berjalan 7 hari sambil Anda memilih add-on. Setelah itu backup baru berhenti, tetapi backup lama tetap tersimpan.
- Butuh lebih dari 8 situs? Hubungi kami untuk paket lanjutan.

## Langkah pemasangan

### 1. Berlangganan

1. Buka halaman langganan di {{URL_LANGGANAN}}.
2. Isi nama, email, nomor WhatsApp, dan pilih durasi.
3. Verifikasi email dan WhatsApp dengan kode OTP.
4. Bayar lewat Midtrans (virtual account, QRIS, atau e-wallet).
5. Kunci lisensi dikirim ke email dan WhatsApp Anda dalam beberapa menit.

### 2. Pastikan situs sudah di belakang Cloudflare

1. Tambahkan domain ke Cloudflare dan ganti nameserver di registrar.
2. Pastikan record DNS situs berstatus **Proxied** (awan oranye).
3. Atur SSL/TLS ke mode **Full (strict)** bila hosting sudah memakai sertifikat SSL.

### 3. Pasang plugin

**Cara A – dari dashboard WordPress (disarankan):**

1. Unduh file `guard-go-x.y.z.zip` terbaru dari [Releases](https://github.com/MuBiinnz/Guard-X/releases).
2. Di WordPress, buka **Plugins → Add New → Upload Plugin**.
3. Pilih file zip, klik **Install Now**, lalu **Activate**.

**Cara B – lewat SSH atau Git:**

```bash
cd wp-content/plugins
git clone https://github.com/MuBiinnz/Guard-X.git guard-go
```

Lalu aktifkan **Guard Go** dari menu **Plugins**.

> Hanya unduh Guard Go dari repo resmi ini atau dari dashboard Guard Go. Salinan dari sumber lain bisa saja sudah dimodifikasi.

### 4. Aktifkan lisensi

1. Buka menu **Guard Go** di sidebar WordPress.
2. Tempel kunci lisensi, lalu klik **Aktifkan**.
3. Guard Go akan memeriksa kompatibilitas hosting dan menampilkan hasilnya:
   - **Shield: mode utama** – Shield dimuat lewat `auto_prepend_file`, paling optimal.
   - **Shield: mode cadangan** – hosting tidak mengizinkan `auto_prepend_file`, jadi Shield dimuat lewat must-use plugin. Perlindungan tetap jalan.
4. Status situs di dashboard Guard Go berubah menjadi **Online**, dan hitung mundur langganan dimulai.

### 5. Hubungkan Cloudflare

1. Di Cloudflare, buka **My Profile → API Tokens → Create Token**.
2. Buat token khusus untuk zona situs Anda saja, dengan izin berikut:
   - Zone → Firewall Services → Edit
   - Zone → Zone WAF → Edit
   - Zone → Zone Settings → Edit
3. Tempel token di **Guard Go → Pengaturan → Cloudflare**, lalu klik **Uji koneksi**.

Token ini dipakai untuk mendorong blokir IP ke edge dan mengaktifkan mode *Under Attack* saat serangan besar. Token disimpan terenkripsi dan bisa dicabut kapan saja dari Cloudflare.

### 6. Amankan akun admin

1. Aktifkan **2FA** untuk semua administrator di **Guard Go → Akun Admin**.
2. Tentukan siapa yang boleh menyetujui pemulihan berisiko tinggi (restore backup, reset password admin): Anda sendiri, tim on-call Guard Go, atau keduanya.

### 7. Tambah situs lain (opsional)

Ulangi langkah 2–5 di situs lain dengan **kunci lisensi yang sama**, sampai maksimal 8 situs per akun.

## Setelah terpasang

- **7 hari pertama: mode belajar.** Shield mencatat request tanpa memblokir agar pengunjung sah (checkout, form, page builder) tidak ikut terblokir. Setelah itu blokir penuh aktif otomatis. Anda bisa mengaktifkannya lebih cepat dari dashboard.
- **Baseline file pertama** dibuat otomatis. Bila Anda memperbarui plugin atau tema lewat WordPress, baseline ikut diperbarui. Untuk perubahan manual lewat FTP, terima perubahannya di **Guard Go → Integritas File**.
- **Backup pertama** berjalan malam hari (01:00–05:00 WIB) agar tidak membebani situs.
- **Laporan bulanan** dikirim setiap tanggal 1 ke email admin akun.

## Saat langganan habis

- Pengingat dikirim lewat email dan WhatsApp **10 hari kerja** dan **5 hari kerja** sebelum habis, sehari sebelumnya, dan pada hari habis.
- Saat masa aktif habis, **perlindungan dicopot** dari semua situs di akun itu: Shield, penjaga inti, scan, backup, pemulihan, alert, dan laporan berhenti.
- Pencopotan dilakukan dengan aman. Pengaturan `auto_prepend_file` dan `.htaccess` milik Guard Go dikembalikan seperti semula, sehingga situs tetap bisa diakses normal.
- Backup dan log disimpan **30 hari** setelah habis, lalu dihapus permanen. Anda diberi pengingat sebelum penghapusan.
- Perpanjang kapan saja dari dashboard. Perlindungan langsung terpasang kembali.

## Data yang dikirim ke server Guard Go

Guard Go hanya mengirim data yang dibutuhkan untuk melindungi situs Anda:

| Dikirim | Tidak dikirim |
| --- | --- |
| Log request yang diblokir (IP, negara, jenis serangan, potongan payload maks. 200 karakter) | Isi file utuh dari situs Anda (kecuali di dalam backup terenkripsi) |
| Metadata file (path, hash, ukuran, waktu ubah) | Password pengguna |
| Log aktivitas admin dan perubahan sistem | Data pelanggan toko atau isi form, kecuali di dalam backup terenkripsi |
| Versi WordPress, plugin, dan tema | Data analitik pengunjung untuk keperluan iklan |
| Backup situs, **dienkripsi di situs Anda** dengan kunci per situs sebelum diunggah | |

Server pusat berada di Singapura. Backup disimpan di Cloudflare R2. Rincian lengkap ada di [Kebijakan Privasi]({{URL_PRIVASI}}).

## Pembatalan dan refund

- Langganan bisa dibatalkan kapan saja untuk periode berikutnya. Masa aktif yang sudah dibayar tetap berjalan sampai habis.
- **Refund penuh** hanya untuk kesalahan penagihan atau kegagalan layanan akibat sistem Guard Go.
- **Refund 70%** untuk kasus terverifikasi ketika layanan dan resource sudah sempat terpakai di periode berjalan. Sebanyak 30% ditahan untuk biaya pemakaian dan biaya transaksi.
- Tidak ada refund untuk kendala akibat server atau konfigurasi pelanggan, pelanggaran [Syarat dan Ketentuan]({{URL_SK}}), atau pemakaian di luar ketentuan.

## Update dan rilis

- **Rilis fitur dan perbaikan** dijadwalkan setiap 3 bulan. Pelanggan aktif diberi tahu lewat email dan WhatsApp beserta ringkasan perubahan.
- **Perbaikan celah keamanan** pada Guard Go sendiri dirilis secepatnya di luar jadwal (target ≤ 72 jam).
- **Aturan firewall, virtual patch, dan blocklist** diperbarui terus-menerus dari server tanpa perlu update plugin.
- Update plugin muncul di halaman **Plugins** WordPress. Setiap paket update ditandatangani dan diverifikasi sebelum dipasang.
- Riwayat perubahan ada di [CHANGELOG.md](CHANGELOG.md).

## FAQ

**Apakah Guard Go menjamin situs saya tidak bisa diretas?**
Tidak ada sistem keamanan yang bisa menjamin 100%. Guard Go menurunkan risiko secara drastis, mendeteksi yang lolos dalam hitungan menit, dan memulihkan situs dengan target kurang dari 60 menit.

**Apakah Guard Go membuat situs lambat?**
Shield dirancang menambah waktu kurang dari 5 ms per request. Scan dan backup yang berat dijalankan di luar jam sibuk.

**Kode plugin ini terbuka. Bisakah dipakai tanpa langganan?**
Kode plugin berlisensi GPL, jadi Anda bebas membaca dan memodifikasinya. Namun aturan terbaru, blocklist bersama, backup, pemulihan, dashboard, alert, dan laporan berjalan di server Guard Go dan hanya tersedia dengan langganan aktif.

**Situs saya belum memakai Cloudflare. Bisa?**
Belum. Cloudflare wajib agar Guard Go bisa menahan serangan besar di edge sebelum menghabiskan resource hosting Anda.

**Bagaimana jika hosting saya shared hosting?**
Bisa. Guard Go dirancang untuk shared hosting tanpa akses root. Scan dijalankan bertahap agar tidak melewati batas waktu eksekusi hosting.

**Apa yang terjadi jika situs saya tetap tertembus?**
Guard Go menjalankan langkah-langkah ini:

1. Situs dikunci sementara (mode maintenance).
2. Semua sesi dicabut dan kunci keamanan dirotasi.
3. File berbahaya dikarantina dan injeksi database dibersihkan.
4. Bila perlu, situs dipulihkan dari backup bersih terakhir setelah persetujuan Anda atau tim on-call.
5. Proteksi dipasang ulang, lalu situs dibuka kembali setelah scan bersih.

Anda menerima notifikasi di setiap langkah.

**Apakah Guard Go menghapus file di situs saya?**
Tidak. File mencurigakan selalu **dikarantina**, bukan dihapus, sehingga bisa dikembalikan bila ternyata aman.

**Apakah ada dukungan untuk Laravel?**
Direncanakan di versi 1, dalam bentuk package Composer dan middleware.

**Apakah ada uji coba gratis?**
Tidak untuk umum. Program beta terbatas diumumkan terpisah.

## Melaporkan celah keamanan

Jangan laporkan celah keamanan lewat Issues publik. Ikuti panduan di [SECURITY.md](SECURITY.md) atau kirim email ke {{EMAIL_SECURITY}}.

## Lisensi

Plugin Guard Go dirilis di bawah [GNU General Public License v2.0 atau lebih baru](LICENSE), mengikuti lisensi WordPress. Layanan cloud Guard Go tunduk pada [Syarat dan Ketentuan]({{URL_SK}}).

## Kontak

- Dashboard dan langganan: {{URL_DASHBOARD}}
- Dukungan: {{EMAIL_SUPPORT}}
- WhatsApp: {{WA_SUPPORT}}

© 2026 PT Webekspres Teknologi Indonesia
