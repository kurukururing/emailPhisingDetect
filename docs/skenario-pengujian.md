# Skenario dan Hasil Pengujian

Semua pengujian memakai **email sintetis** dari folder `samples/` atau teks buatan. Pengujian otomatis dijalankan dengan `node tests/run-tests.js`. Pengujian tampilan dilakukan dengan membuka `index.html` di browser.

Sesuai ketentuan tugas, ada tiga kondisi utama: **(1) kondisi normal**, **(2) kondisi bermasalah**, dan **(3) kondisi setelah kontrol diterapkan**. Selain itu ada pengujian tambahan untuk kasus batas, keamanan input, dan keterbatasan.

## 1. Pengujian Utama

| ID | Kondisi | Input | Harapan | Hasil | Skor | Alasan yang ditampilkan | Status |
|---|---|---|---|---|---|---|---|
| U1 | Normal | `01-pengumuman-kuliah.txt` | Rendah | Rendah | 0 | Tidak ada ciri phishing (tautan https dengan domain wajar) | ✅ Sesuai |
| U2 | Bermasalah (ringan) | `02-promo-hadiah.txt` | Sedang | Sedang | 40 | Iming-iming hadiah (+20), sapaan umum (+10), tautan http (+10) | ✅ Sesuai |
| U3 | Bermasalah (berat) | `03-verifikasi-bank.txt` | Tinggi | Tinggi | 100 (mentah 110) | Data pribadi (+35), tautan IP + http (+30), bahasa mendesak (+25), domain pengirim berkata "verifikasi" (+10), sapaan umum (+10) | ✅ Sesuai |
| U4 | Bermasalah (lampiran) | `04-lowongan-lampiran.txt` | Sedang | Sedang | 35 | Bahasa mendesak (+20), lampiran `.exe` (+15) | ✅ Sesuai |

## 2. Pengujian Sebelum dan Sesudah Kontrol Diterapkan

Kontrol yang diuji adalah **kontrol kalimat larangan**, yang diatur lewat kotak centang di halaman atau opsi `negationHandling` di kode.

| ID | Input | Kontrol | Harapan | Hasil | Skor | Keterangan | Status |
|---|---|---|---|---|---|---|---|
| K1 | `05-tips-keamanan-resmi.txt` | **Mati** | Sedang (*false positive*) | Sedang | 35 | "PIN", "kode OTP", dan "kata sandi" dihitung sebagai permintaan data, padahal email justru memperingatkan nasabah | ✅ Masalah terbukti |
| K2 | `05-tips-keamanan-resmi.txt` | **Nyala** | Rendah | Rendah | 0 | Ketiga kata tersebut ditampilkan sebagai "diabaikan oleh kontrol kalimat larangan" | ✅ Kontrol bekerja |
| K3 | "Jangan abaikan email ini, kirim PIN Anda sekarang." | Nyala | PIN tetap dihitung | Dihitung | – | Kontrol hanya mengenali larangan *memberikan/membagikan* data, sehingga kata "jangan" saja tidak meloloskan phishing | ✅ Sesuai |

## 3. Pengujian Aturan Tautan dan Pengirim

| ID | Input | Harapan | Hasil | Status |
|---|---|---|---|---|
| T1 | `https://banksejahtera.example@login-palsu.example/masuk` | Terdeteksi simbol `@` | Terdeteksi | ✅ |
| T2 | `https://bit.ly/contoh-latihan` | Terdeteksi penyingkat URL | Terdeteksi | ✅ |
| T3 | `https://verifikasi-akun.xyz/form` | TLD mencurigakan + kata pancingan di domain | Terdeteksi keduanya | ✅ |
| T4 | `https://a.b.c.contoh.example/x` | Subdomain berlebih | Terdeteksi | ✅ |
| T5 | `https://elearning.kampus-contoh.example/ksi` | Tidak menambah poin | Skor 0 | ✅ |
| T6 | `Dari: Customer Service Bank <cs.bank123@gmail.com>` | Mengaku resmi tetapi memakai email gratis | Terdeteksi | ✅ |

## 4. Pengujian Kasus Batas dan Keamanan Input

| ID | Input | Harapan | Hasil | Status |
|---|---|---|---|---|
| B1 | Teks kosong atau hanya spasi | Tidak error, muncul pesan "Teks email masih kosong" | Sesuai | ✅ |
| B2 | `<img src=x onerror=alert(1)><script>alert(2)</script> segera kirim PIN` | Tag HTML **tidak dijalankan**, hanya ditampilkan sebagai teks | Tidak ada pop-up atau elemen gambar. Teks dianalisis biasa (Sedang, 40) | ✅ Aman dari XSS |
| B3 | Email phishing yang dirangkai berulang hingga ±200 KB | Selesai < 1 detik | Selesai jauh di bawah 1 detik | ✅ |
| B4 | "Kirim PIN ATM Anda." | "PIN ATM" dihitung sekali (bukan "PIN" + "PIN ATM") | 1 temuan | ✅ |
| B5 | Kata "klaim/hadiah" yang hanya ada di dalam URL | Tidak dihitung ganda sebagai iming-iming hadiah | Tidak dihitung | ✅ |
| B6 | Tampilan lebar 390 px (ponsel) | Tidak ada gulir horizontal | Sesuai | ✅ |

## 5. Pengujian Keterbatasan (*false negative*)

| ID | Input | Harapan ideal | Hasil | Analisis |
|---|---|---|---|---|
| L1 | "Yth. Nasabah, mohon kirimkan P1N dan k0de 0TP Anda melalui balasan email ini." | Tinggi | **Rendah (10)** | ❌ Pelaku mengganti huruf dengan angka (`P1N`, `0TP`) sehingga kata kunci tidak cocok. Ini menunjukkan keterbatasan metode berbasis kata kunci. Perbaikannya bisa berupa normalisasi karakter (1→i, 0→o) atau pendekatan *machine learning*. |

## Kesimpulan Pengujian

- Pada empat email uji utama, hasil deteksi **sesuai harapan** (Rendah, Sedang, Tinggi, Sedang), dan setiap hasil disertai alasan yang dapat ditelusuri.
- **Kontrol kalimat larangan** terbukti menghilangkan *false positive* pada email resmi (K1 → K2) tanpa meloloskan phishing yang memakai kata "jangan" (K3).
- Prototipe **aman terhadap input HTML/skrip** (B2) dan tidak mengirim data ke luar.
- Metode rule-based masih bisa **dikelabui dengan penyamaran ejaan** (L1). Ini menjadi bahan analisis keterbatasan di laporan.
