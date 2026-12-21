/*
 * samples.js — Salinan email contoh dari folder samples/ agar bisa dimuat langsung di browser
 * (browser memblokir pembacaan file lokal saat index.html dibuka via file://).
 * Isi file ini dicek kesesuaiannya dengan folder samples/ oleh tests/run-tests.js.
 * SEMUA email, nama, dan tautan adalah FIKTIF untuk latihan.
 */
(function (root) {
  const SAMPLES = [
    {
      "file": "01-pengumuman-kuliah.txt",
      "title": "Pengumuman kuliah",
      "expected": "rendah",
      "text": "Dari: Bagian Akademik <akademik@kampus-contoh.example>\nSubjek: Perubahan Jadwal Kuliah Keamanan Sistem Informasi\n\nHalo mahasiswa kelas KSI,\n\nKuliah Keamanan Sistem Informasi minggu depan dipindahkan dari hari Rabu ke hari Kamis pukul 09.00 di ruang B-204. Materi pertemuan dapat diunduh melalui e-learning kampus:\nhttps://elearning.kampus-contoh.example/ksi/materi\n\nJika ada pertanyaan, silakan hubungi dosen pengampu saat jam konsultasi.\n\nTerima kasih,\nBagian Akademik Kampus Contoh\n"
    },
    {
      "file": "02-promo-hadiah.txt",
      "title": "Promo hadiah",
      "expected": "sedang",
      "text": "Dari: Promo Toko Hemat <promo@tokobelanja-hemat.example>\nSubjek: Selamat! Anda Terpilih Mendapatkan Voucher Belanja\n\nPelanggan yang terhormat,\n\nSelamat! Anda terpilih sebagai pemenang undian voucher belanja senilai Rp500.000 dalam program ulang tahun Toko Hemat.\n\nAmbil hadiah Anda melalui halaman berikut:\nhttp://hadiah.tokobelanja-hemat.example/voucher\n\nProgram berlaku sampai akhir bulan ini.\n\nSalam,\nTim Promo Toko Hemat\n"
    },
    {
      "file": "03-verifikasi-bank.txt",
      "title": "Verifikasi bank palsu",
      "expected": "tinggi",
      "text": "Dari: Tim Keamanan Bank Sejahtera <keamanan@banksejahtera-verifikasi.example>\nSubjek: [PENTING] Akun Anda Akan Diblokir Dalam 24 Jam\n\nYth. Nasabah,\n\nKami mendeteksi aktivitas mencurigakan pada akun Anda. Demi keamanan, akun Anda akan diblokir dalam 24 jam apabila Anda tidak segera melakukan verifikasi.\n\nLakukan verifikasi sekarang juga melalui tautan berikut:\nhttp://192.0.2.45/banksejahtera/login\n\nMasukkan nomor rekening, PIN ATM, dan kode OTP yang kami kirimkan melalui SMS untuk menyelesaikan proses verifikasi.\n\nHormat kami,\nTim Keamanan Bank Sejahtera\n"
    },
    {
      "file": "04-lowongan-lampiran.txt",
      "title": "Lowongan + lampiran .exe",
      "expected": "sedang",
      "text": "Dari: Rekrutmen PT Maju Jaya <hrd.rekrutmen@majujaya-karir.example>\nSubjek: Undangan Wawancara Kerja\n\nKepada Kandidat,\n\nBerdasarkan lamaran yang Anda kirimkan, Anda lolos ke tahap wawancara. Silakan unduh dan jalankan berkas Formulir_Wawancara.exe pada lampiran, lalu isi formulir tersebut segera hari ini juga agar jadwal wawancara dapat kami atur.\n\nTerima kasih,\nTim Rekrutmen PT Maju Jaya\n"
    },
    {
      "file": "05-tips-keamanan-resmi.txt",
      "title": "Tips keamanan resmi",
      "expected": "rendah",
      "text": "Dari: Bank Sejahtera <info@banksejahtera.example>\nSubjek: Tips Aman Bertransaksi Digital\n\nHalo Sdr. Andi Pratama,\n\nBank Sejahtera tidak pernah meminta PIN, kode OTP, atau kata sandi melalui email, telepon, maupun pesan singkat. Jangan pernah memberikan data tersebut kepada siapa pun, termasuk kepada orang yang mengaku sebagai petugas bank.\n\nInformasi lengkap tentang tips keamanan dapat dibaca di:\nhttps://www.banksejahtera.example/tips-aman\n\nSalam hangat,\nBank Sejahtera\n"
    }
  ];

  if (typeof module === 'object' && module.exports) {
    module.exports = SAMPLES;
  } else {
    root.PHISHING_SAMPLES = SAMPLES;
  }
})(typeof self !== 'undefined' ? self : this);
