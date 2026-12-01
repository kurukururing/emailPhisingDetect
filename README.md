# Simulasi Deteksi Email Phishing

Prototipe Final Project mata kuliah **Keamanan Sistem Informasi (CPMK-9)**, topik **No. 10: Simulasi Deteksi Email Phishing**.

Pengguna menempelkan teks email contoh ke halaman web. Program lalu memeriksa ciri-ciri phishing (kata mendesak, permintaan data pribadi, tautan mencurigakan, dan lain-lain) dan menampilkan **indikasi Rendah, Sedang, atau Tinggi** beserta **alasan penilaiannya**.

> ⚠️ **Hanya untuk pembelajaran.** Semua email, nama, alamat, dan tautan di proyek ini **fiktif**. Domain memakai akhiran `.example` dan alamat IP memakai blok dokumentasi `192.0.2.0/24` (RFC 5737), sehingga tidak mengarah ke situs sungguhan. Jangan memasukkan email, tautan, atau data pribadi asli.

---

## Anggota Kelompok

| Nama | NIM | Kontribusi |
|------|-----|------------|
| _(isi)_ | _(isi)_ | _(isi)_ |
| _(isi)_ | _(isi)_ | _(isi)_ |
| _(isi)_ | _(isi)_ | _(isi)_ |

---

## Cara Menjalankan

Tidak perlu instalasi, server, atau koneksi internet.

1. Unduh atau clone repository ini:
   ```bash
   git clone https://github.com/kurukururing/emailPhisingDetect.git
   ```
2. Buka file **`index.html`** dengan browser (Chrome, Edge, atau Firefox) dengan klik dua kali.
3. Klik salah satu tombol **contoh email**, atau tempel teks email buatan sendiri, lalu tekan **Analisis Email** (atau `Ctrl+Enter`).

### Menjalankan pengujian otomatis (opsional)

Membutuhkan [Node.js](https://nodejs.org/) versi 18 ke atas, tanpa library tambahan.

```bash
node tests/run-tests.js
```

Hasil yang diharapkan: `Ringkasan: 22 lulus, 0 gagal`.

---

## Struktur Folder

```
emailPhisingDetect/
├── index.html              # Halaman utama (UI)
├── css/style.css           # Tampilan
├── js/
│   ├── rules.js            # Daftar aturan, kata kunci, bobot, dan ambang batas
│   ├── detector.js         # Logika analisis (bisa dipakai di browser & Node.js)
│   ├── samples.js          # Salinan email contoh untuk tombol di halaman
│   └── app.js              # Penghubung UI dengan detector
├── samples/                # Dataset latihan: 5 email sintetis (.txt)
├── tests/run-tests.js      # Pengujian otomatis
└── docs/skenario-pengujian.md  # Skenario & hasil pengujian
```

---

## Cara Kerja

Metode yang dipakai adalah **rule-based berbobot**. Setiap ciri phishing yang ditemukan menambah poin. Total poin dibatasi 0 sampai 100.

```
Teks email
   │
   ├─► Pemeriksaan pengirim (baris "Dari:")      ──┐
   ├─► Pemeriksaan kata kunci per kategori        ──┤
   │     (dengan kontrol kalimat larangan)          ├─► Jumlah poin ─► Batasi 0–100 ─► Rendah / Sedang / Tinggi
   ├─► Pemeriksaan pola lampiran berisiko          ──┤                                     + daftar alasan
   └─► Pemeriksaan tautan (URL)                   ──┘                                     + teks dengan penanda
```

| Kategori ciri | Poin |
|---|---|
| Bahasa mendesak atau ancaman (segera, diblokir, dalam 24 jam, …) | 15, +5 per temuan tambahan, maks. 25 |
| Permintaan data pribadi (PIN, OTP, kata sandi, nomor rekening, …) | 25, +5 per temuan tambahan, maks. 35 |
| Iming-iming hadiah (pemenang, undian, voucher, …) | 15, +5 per temuan tambahan, maks. 20 |
| Sapaan umum (Yth. Nasabah, Dear Customer, …) | 10 |
| Lampiran berisiko (`.exe`, `.apk`, `.zip`, …) | 15, +5 per temuan tambahan, maks. 20 |
| Tautan mencurigakan: http (+10), alamat IP (+20), penyingkat URL (+15), TLD mencurigakan (+15), simbol `@` (+20), kata pancingan di domain (+10), subdomain berlebih (+10) | maks. 35 |
| Pengirim mencurigakan: mengaku resmi tetapi memakai email gratis (+15), kata pancingan di domain (+10), TLD mencurigakan (+10) | maks. 15 |

**Ambang batas:** skor < 30 berarti **Rendah**, 30–59 berarti **Sedang**, ≥ 60 berarti **Tinggi**.

**Kontrol kalimat larangan.** Email resmi sering berisi kalimat seperti *"Kami tidak pernah meminta PIN atau OTP"*. Tanpa kontrol ini, kata "PIN" dan "OTP" ikut dihitung sehingga email resmi salah terdeteksi (*false positive*). Kontrol ini mengabaikan kata data pribadi yang muncul dalam kalimat larangan. Kontrol bisa dinyalakan atau dimatikan lewat kotak centang di halaman untuk membandingkan hasil sebelum dan sesudah kontrol.

Semua aturan ada di `js/rules.js`, sehingga kata kunci dan bobot bisa diubah tanpa menyentuh logika program.

### Keamanan prototipe

- Analisis berjalan **sepenuhnya di browser**. Teks email tidak dikirim ke server mana pun.
- *Content Security Policy* di `index.html` melarang koneksi keluar dan skrip dari luar.
- Input pengguna ditampilkan dengan `textContent`, bukan `innerHTML`, sehingga input berisi `<script>` tidak dijalankan (mencegah XSS).
- Tautan di dalam email **tidak pernah dibuat bisa diklik**.

---

## Dataset Latihan

| File | Isi | Indikasi diharapkan |
|---|---|---|
| `01-pengumuman-kuliah.txt` | Pengumuman perubahan jadwal kuliah | Rendah |
| `02-promo-hadiah.txt` | Promo undian voucher dengan tautan http | Sedang |
| `03-verifikasi-bank.txt` | Bank palsu meminta PIN dan OTP, tautan ke alamat IP | Tinggi |
| `04-lowongan-lampiran.txt` | Undangan wawancara dengan lampiran `.exe` | Sedang |
| `05-tips-keamanan-resmi.txt` | Email resmi berisi peringatan "tidak pernah meminta PIN" | Rendah (dengan kontrol) |

Skenario dan hasil pengujian lengkap ada di [`docs/skenario-pengujian.md`](docs/skenario-pengujian.md).

---

## Keterbatasan

- Hanya mengenali **kata kunci dan pola yang sudah didaftarkan**. Phishing dengan bahasa baru, salah ketik yang disengaja (mis. `P1N`), atau bahasa lain dapat lolos.
- Tidak memeriksa *header* email asli (SPF, DKIM, DMARC), reputasi domain, atau isi halaman tujuan tautan.
- Hanya menganalisis teks polos. Tautan yang tersembunyi di balik teks HTML (`<a href>`) atau di dalam gambar tidak terlihat.
- Bobot dan ambang batas ditentukan secara manual, sehingga bisa terjadi *false positive* (email sah dinilai mencurigakan) dan *false negative* (phishing lolos).
- Kontrol kalimat larangan bisa disalahgunakan pelaku jika pola larangannya diketahui.

---

## Penggunaan AI

_(Lengkapi sesuai ketentuan tugas: nama alat, bagian yang dibantu, cara kelompok memeriksa atau mengubah hasilnya, dan link prompt.)_
