/*
 * run-tests.js — Pengujian otomatis detektor phishing (tanpa library tambahan).
 * Jalankan dari folder utama proyek:  node tests/run-tests.js
 */
'use strict';

const fs = require('fs');
const path = require('path');
const { analyzeEmail } = require('../js/detector.js');
const SAMPLES = require('../js/samples.js');

const SAMPLES_DIR = path.join(__dirname, '..', 'samples');
let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed++;
    console.log('  LULUS  ' + name);
  } catch (err) {
    failed++;
    console.log('  GAGAL  ' + name + '\n         ' + err.message);
  }
}

function assertEqual(actual, expected, msg) {
  if (actual !== expected) {
    throw new Error((msg ? msg + ': ' : '') + 'diharapkan ' + JSON.stringify(expected) + ', didapat ' + JSON.stringify(actual));
  }
}

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

const ids = (r) => r.findings.map((f) => f.id);
const finding = (r, id) => r.findings.find((f) => f.id === id);

// ---------------------------------------------------------------------------
console.log('\nA. Pengujian email contoh (folder samples/)');
// ---------------------------------------------------------------------------
const table = [];
for (const s of SAMPLES) {
  const text = fs.readFileSync(path.join(SAMPLES_DIR, s.file), 'utf8');
  const r = analyzeEmail(text);
  table.push({ file: s.file, harapan: s.expected, hasil: r.level, skor: r.score, ciri: ids(r).join(', ') || '-' });
  test(s.file + ' → indikasi ' + s.expected, () => assertEqual(r.level, s.expected, 'indikasi'));
}
console.table(table);

// ---------------------------------------------------------------------------
console.log('\nB. Pengujian kontrol kalimat larangan (sebelum vs sesudah kontrol)');
// ---------------------------------------------------------------------------
const resmi = fs.readFileSync(path.join(SAMPLES_DIR, '05-tips-keamanan-resmi.txt'), 'utf8');
test('Tanpa kontrol: email resmi salah terdeteksi (false positive) sebagai "sedang"', () => {
  const r = analyzeEmail(resmi, { negationHandling: false });
  assertEqual(r.level, 'sedang');
  assert(ids(r).includes('data_pribadi'), 'seharusnya ada temuan data_pribadi');
});
test('Dengan kontrol: email resmi menjadi "rendah" dan kata yang diabaikan dicatat', () => {
  const r = analyzeEmail(resmi, { negationHandling: true });
  assertEqual(r.level, 'rendah');
  assert(r.ignored.length >= 3, 'seharusnya minimal 3 kata diabaikan');
});
test('Kontrol tidak meloloskan phishing: "Jangan abaikan email ini, kirim PIN Anda" tetap dihitung', () => {
  const r = analyzeEmail('Jangan abaikan email ini, kirim PIN Anda sekarang.');
  assert(ids(r).includes('data_pribadi'), 'PIN seharusnya tetap dihitung');
});

// ---------------------------------------------------------------------------
console.log('\nC. Pengujian aturan tautan dan pengirim');
// ---------------------------------------------------------------------------
test('Tautan dengan simbol @ terdeteksi', () => {
  const r = analyzeEmail('Buka https://banksejahtera.example@login-palsu.example/masuk');
  assert(finding(r, 'tautan').matches[0].issues.includes('atSymbol'), 'atSymbol tidak terdeteksi');
});
test('Penyingkat URL terdeteksi', () => {
  const r = analyzeEmail('Cek di https://bit.ly/contoh-latihan');
  assert(finding(r, 'tautan').matches[0].issues.includes('shortener'), 'shortener tidak terdeteksi');
});
test('TLD mencurigakan dan kata pancingan di domain terdeteksi', () => {
  const issues = finding(analyzeEmail('Masuk ke https://verifikasi-akun.xyz/form'), 'tautan').matches[0].issues;
  assert(issues.includes('suspiciousTld') && issues.includes('keywordInDomain'), 'issues: ' + issues);
});
test('Terlalu banyak subdomain terdeteksi', () => {
  const issues = finding(analyzeEmail('https://a.b.c.contoh.example/x'), 'tautan').matches[0].issues;
  assert(issues.includes('manySubdomains'), 'issues: ' + issues);
});
test('Tautan https wajar tidak menambah poin', () => {
  const r = analyzeEmail('Materi ada di https://elearning.kampus-contoh.example/ksi');
  assertEqual(r.score, 0);
});
test('Pengirim mengaku bank tetapi memakai email gratis terdeteksi', () => {
  const r = analyzeEmail('Dari: Customer Service Bank <cs.bank123@gmail.com>\nHalo.');
  assert(ids(r).includes('pengirim'), 'pengirim tidak terdeteksi');
});

// ---------------------------------------------------------------------------
console.log('\nD. Pengujian kasus batas dan keamanan input');
// ---------------------------------------------------------------------------
test('Input kosong tidak error dan bernilai rendah', () => {
  const r = analyzeEmail('   ');
  assertEqual(r.empty, true);
  assertEqual(r.level, 'rendah');
});
test('Input bukan string tidak error', () => {
  assertEqual(analyzeEmail(null).level, 'rendah');
});
test('Input berisi tag HTML diperlakukan sebagai teks biasa', () => {
  const r = analyzeEmail('<script>alert("xss")</script> <img src=x onerror=alert(1)>');
  assertEqual(r.level, 'rendah');
});
test('Skor maksimum dibatasi 100', () => {
  const t = fs.readFileSync(path.join(SAMPLES_DIR, '03-verifikasi-bank.txt'), 'utf8');
  const r = analyzeEmail(t);
  assertEqual(r.score, 100);
  assert(r.rawScore > 100, 'rawScore seharusnya > 100');
});
test('Kata tumpang tindih ("PIN ATM") dihitung sekali', () => {
  const f = finding(analyzeEmail('Kirim PIN ATM Anda.'), 'data_pribadi');
  assertEqual(f.evidence.length, 1);
});
test('Kata kunci di dalam URL tidak dihitung ganda', () => {
  const r = analyzeEmail('Lihat https://hadiah-klaim.kampus-contoh.example/info');
  assert(!ids(r).includes('hadiah'), 'kata di URL ikut dihitung');
});
test('Teks panjang (±200 KB) dianalisis di bawah 1 detik', () => {
  const t = fs.readFileSync(path.join(SAMPLES_DIR, '03-verifikasi-bank.txt'), 'utf8').repeat(400);
  const start = Date.now();
  analyzeEmail(t);
  const ms = Date.now() - start;
  assert(ms < 1000, 'butuh ' + ms + ' ms');
});

// ---------------------------------------------------------------------------
console.log('\nE. Konsistensi data');
// ---------------------------------------------------------------------------
test('js/samples.js sama persis dengan isi folder samples/', () => {
  const files = fs.readdirSync(SAMPLES_DIR).filter((f) => f.endsWith('.txt')).sort();
  assertEqual(SAMPLES.map((s) => s.file).sort().join(','), files.join(','), 'daftar file');
  for (const s of SAMPLES) {
    assertEqual(s.text, fs.readFileSync(path.join(SAMPLES_DIR, s.file), 'utf8'), 'isi ' + s.file);
  }
});

console.log('\nRingkasan: ' + passed + ' lulus, ' + failed + ' gagal\n');
process.exit(failed === 0 ? 0 : 1);
