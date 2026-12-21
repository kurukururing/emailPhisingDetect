/*
 * rules.js — Konfigurasi aturan deteksi phishing (rule-based berbobot).
 *
 * Semua kata kunci, pola, bobot skor, dan ambang batas dikumpulkan di sini
 * agar mudah dibaca, dijelaskan saat presentasi, dan diubah tanpa menyentuh
 * logika program (detector.js).
 *
 * Cara penilaian singkat:
 *   - Setiap kategori ciri yang ditemukan menambah poin.
 *   - Poin kategori = base + (jumlah temuan tambahan x perExtra), dibatasi max.
 *   - Total skor dibatasi 0–100, lalu dipetakan ke indikasi Rendah/Sedang/Tinggi.
 */
(function (root) {
  const RULES = {
    // Ambang batas indikasi: skor < sedang => Rendah, skor < tinggi => Sedang, selainnya Tinggi.
    thresholds: { sedang: 30, tinggi: 60 },

    // Kalimat larangan/penegasan resmi. Jika kata data pribadi muncul dalam kalimat
    // yang sama SETELAH salah satu pola ini, temuan tersebut diabaikan.
    // Contoh: "Kami tidak pernah meminta PIN Anda" bukan permintaan data.
    negationPatterns: [
      'jangan\\s+(pernah\\s+)?(memberikan|berikan|membagikan|bagikan|mengirim|kirim|menyebarkan|sebarkan|memberitahukan|beritahukan)',
      'tidak\\s+(pernah|akan)\\s+(meminta|menanyakan|mengirim)',
      'never\\s+(ask|share|send)',
      'do\\s+not\\s+(share|send|give)',
      "don't\\s+(share|send|give)"
    ],

    // Kategori ciri berbasis kata kunci di isi email.
    keywordCategories: [
      {
        id: 'urgensi',
        label: 'Bahasa mendesak atau ancaman',
        explanation:
          'Phishing sering menekan korban agar bertindak cepat tanpa berpikir, misalnya dengan ancaman pemblokiran atau batas waktu.',
        base: 15,
        perExtra: 5,
        max: 25,
        keywords: [
          'segera', 'secepatnya', 'sekarang juga', 'hari ini juga', 'dalam 24 jam', 'dalam 1x24 jam',
          'batas waktu', 'kesempatan terakhir', 'diblokir', 'dibekukan', 'ditangguhkan', 'dinonaktifkan',
          'dihapus permanen', 'darurat', 'penting', 'peringatan', 'aktivitas mencurigakan',
          'urgent', 'immediately', 'suspended', 'account locked', 'final notice'
        ]
      },
      {
        id: 'data_pribadi',
        label: 'Permintaan data pribadi atau rahasia',
        explanation:
          'Lembaga resmi tidak meminta PIN, OTP, kata sandi, atau nomor kartu lewat email. Permintaan seperti ini adalah ciri utama phishing.',
        base: 25,
        perExtra: 5,
        max: 35,
        useNegation: true,
        keywords: [
          'kata sandi', 'password', 'pin', 'pin atm', 'kode otp', 'otp', 'kode verifikasi', 'cvv', 'cvc',
          'nomor kartu', 'nomor kartu kredit', 'nomor rekening', 'nik', 'nomor ktp', 'foto ktp',
          'nama ibu kandung', 'tanggal lahir', 'username', 'user id', 'data login', 'credit card'
        ]
      },
      {
        id: 'hadiah',
        label: 'Iming-iming hadiah atau keuntungan',
        explanation:
          'Tawaran hadiah, undian, atau uang yang tidak terduga dipakai untuk memancing korban mengklik tautan atau mengirim data.',
        base: 15,
        perExtra: 5,
        max: 20,
        keywords: [
          'selamat anda', 'anda terpilih', 'pemenang', 'undian', 'hadiah', 'gratis', 'voucher', 'cashback',
          'bonus', 'klaim', 'menang', 'winner', 'free', 'prize', 'reward'
        ]
      },
      {
        id: 'sapaan_umum',
        label: 'Sapaan umum, tidak menyebut nama penerima',
        explanation:
          'Email massal phishing biasanya memakai sapaan umum karena pelaku tidak mengetahui nama korban.',
        base: 10,
        perExtra: 0,
        max: 10,
        keywords: [
          'yth. nasabah', 'yth nasabah', 'nasabah yang terhormat', 'pelanggan yang terhormat',
          'kepada pelanggan', 'pengguna yang terhormat', 'dear customer', 'dear user', 'dear valued customer'
        ]
      }
    ],

    // Kategori ciri berbasis pola (regex), misalnya nama file lampiran berbahaya.
    patternCategories: [
      {
        id: 'lampiran',
        label: 'Lampiran atau file berisiko',
        explanation:
          'File dengan ekstensi yang dapat dieksekusi atau arsip terkompresi sering dipakai untuk menyisipkan malware.',
        base: 15,
        perExtra: 5,
        max: 20,
        pattern: '[\\w-]+\\.(exe|scr|bat|cmd|js|vbs|apk|jar|msi|zip|rar|7z|iso)\\b'
      }
    ],

    // Pemeriksaan tautan (URL). Setiap jenis masalah dihitung sekali walau muncul di beberapa tautan.
    links: {
      label: 'Tautan mencurigakan',
      explanation:
        'Tautan phishing sering memakai alamat IP, koneksi tidak aman (http), penyingkat URL, domain murahan, atau kata seperti "login/verifikasi" di nama domain.',
      max: 35,
      checks: {
        http: { points: 10, reason: 'memakai http tanpa enkripsi (bukan https)' },
        ipAddress: { points: 20, reason: 'memakai alamat IP, bukan nama domain' },
        shortener: { points: 15, reason: 'memakai layanan penyingkat URL sehingga tujuan asli tersembunyi' },
        suspiciousTld: { points: 15, reason: 'memakai domain tingkat atas (TLD) yang sering disalahgunakan' },
        atSymbol: { points: 20, reason: 'mengandung simbol "@" sebelum domain untuk menyamarkan tujuan' },
        keywordInDomain: { points: 10, reason: 'nama domain mengandung kata pancingan seperti login/verifikasi/secure' },
        manySubdomains: { points: 10, reason: 'memiliki terlalu banyak subdomain (lebih dari 3 bagian)' }
      },
      shorteners: ['bit.ly', 'tinyurl.com', 's.id', 'goo.gl', 't.co', 'cutt.ly', 'shorturl.at', 'is.gd', 'ow.ly', 'rebrand.ly'],
      suspiciousTlds: ['xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'click', 'link', 'work', 'zip', 'mov', 'rest', 'icu'],
      domainKeywords: ['login', 'signin', 'verify', 'verifikasi', 'secure', 'update', 'konfirmasi', 'account', 'akun', 'validasi']
    },

    // Pemeriksaan alamat pengirim pada baris "Dari:" atau "From:".
    sender: {
      label: 'Alamat pengirim mencurigakan',
      explanation:
        'Pengirim yang mengaku lembaga resmi tetapi memakai layanan email gratis, atau domain yang meniru nama resmi, patut dicurigai.',
      max: 15,
      checks: {
        freeMail: { points: 15, reason: 'mengaku lembaga resmi tetapi memakai layanan email gratis' },
        keywordInDomain: { points: 10, reason: 'domain pengirim mengandung kata pancingan seperti verifikasi/secure/login' },
        suspiciousTld: { points: 10, reason: 'domain pengirim memakai TLD yang sering disalahgunakan' }
      },
      freeMailDomains: ['gmail.com', 'yahoo.com', 'yahoo.co.id', 'outlook.com', 'hotmail.com', 'ymail.com', 'aol.com', 'mail.com'],
      officialClaims: ['bank', 'tim keamanan', 'customer service', 'admin', 'resmi', 'official', 'support', 'helpdesk']
    }
  };

  // Ekspor agar bisa dipakai di browser (window.PHISHING_RULES) dan Node.js (require).
  if (typeof module === 'object' && module.exports) {
    module.exports = RULES;
  } else {
    root.PHISHING_RULES = RULES;
  }
})(typeof self !== 'undefined' ? self : this);
