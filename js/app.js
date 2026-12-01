/*
 * app.js — Menghubungkan tampilan (index.html) dengan logika deteksi (detector.js).
 *
 * Catatan keamanan: semua teks dari pengguna ditampilkan dengan textContent /
 * createTextNode, BUKAN innerHTML, sehingga input seperti <script> tidak dijalankan (anti-XSS).
 */
(function () {
  'use strict';

  const { analyzeEmail, RULES } = window.PhishingDetector;
  const SAMPLES = window.PHISHING_SAMPLES || [];

  const $ = (id) => document.getElementById(id);
  const input = $('email-input');
  const negationToggle = $('negation-toggle');

  const LEVEL_TEXT = {
    rendah: 'Indikasi RENDAH',
    sedang: 'Indikasi SEDANG',
    tinggi: 'Indikasi TINGGI'
  };
  const SUMMARY_TEXT = {
    rendah: 'Tidak banyak ciri phishing ditemukan. Tetap periksa pengirim dan tautan sebelum menindaklanjuti.',
    sedang: 'Ditemukan beberapa ciri phishing. Jangan klik tautan atau membuka lampiran sebelum memastikan keaslian email.',
    tinggi: 'Ditemukan banyak ciri phishing yang kuat. Sangat disarankan untuk tidak menanggapi email ini dan melaporkannya.'
  };

  // Helper membuat elemen dengan teks aman.
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  // ---------- Tombol contoh email ----------
  function renderSampleButtons() {
    const wrap = $('sample-buttons');
    SAMPLES.forEach((s, i) => {
      const btn = el('button', 'btn btn-small', (i + 1) + '. ' + s.title);
      btn.type = 'button';
      btn.title = 'Perkiraan: indikasi ' + s.expected;
      btn.addEventListener('click', () => {
        input.value = s.text;
        runAnalysis();
      });
      wrap.appendChild(btn);
    });
  }

  // ---------- Penanda (highlight) di teks email ----------
  function collectRanges(result) {
    const ranges = [];
    result.findings.forEach((f) => {
      (f.matches || []).forEach((m) => {
        const len = m.length !== undefined ? m.length : (m.raw || m.text).length;
        ranges.push({ start: m.index, end: m.index + len, title: f.label, ignored: false });
      });
    });
    result.ignored.forEach((m) => {
      ranges.push({ start: m.index, end: m.index + m.length, title: 'Diabaikan (kalimat larangan)', ignored: true });
    });
    // Urutkan dan buang rentang yang tumpang tindih.
    ranges.sort((a, b) => a.start - b.start || b.end - a.end);
    const clean = [];
    let lastEnd = -1;
    ranges.forEach((r) => {
      if (r.start >= lastEnd) {
        clean.push(r);
        lastEnd = r.end;
      }
    });
    return clean;
  }

  function renderHighlighted(text, result) {
    const pre = $('highlighted');
    pre.textContent = '';
    let pos = 0;
    collectRanges(result).forEach((r) => {
      if (r.start > pos) pre.appendChild(document.createTextNode(text.slice(pos, r.start)));
      const mark = el('mark', r.ignored ? 'ignored-mark' : '', text.slice(r.start, r.end));
      mark.title = r.title;
      pre.appendChild(mark);
      pos = r.end;
    });
    if (pos < text.length) pre.appendChild(document.createTextNode(text.slice(pos)));
  }

  // ---------- Hasil analisis ----------
  function renderResult(text, result) {
    $('result-empty').hidden = true;
    $('result').hidden = false;

    const badge = $('level-badge');
    badge.className = 'badge level-' + result.level;
    badge.textContent = LEVEL_TEXT[result.level];

    $('score-value').textContent = result.score;
    const fill = $('meter-fill');
    fill.className = 'meter-fill level-' + result.level;
    fill.style.width = result.score + '%';

    let summary = SUMMARY_TEXT[result.level];
    if (result.rawScore > 100) summary += ' (Total poin mentah ' + result.rawScore + ', dibatasi menjadi 100.)';
    $('summary').textContent = summary;

    const list = $('findings');
    list.textContent = '';
    if (result.findings.length === 0) {
      list.appendChild(el('li', 'no-findings', 'Tidak ada ciri phishing yang cocok dengan aturan.'));
    }
    result.findings.forEach((f) => {
      const li = el('li');
      const head = el('div', 'finding-head');
      head.appendChild(el('span', '', f.label));
      head.appendChild(el('span', 'points', '+' + f.points + ' poin'));
      li.appendChild(head);
      li.appendChild(el('p', 'finding-why', f.explanation));
      const ev = el('ul', 'evidence');
      f.evidence.forEach((e) => ev.appendChild(el('li', '', e)));
      li.appendChild(ev);
      list.appendChild(li);
    });

    const ignoredWrap = $('ignored-wrap');
    const ignoredList = $('ignored');
    ignoredList.textContent = '';
    ignoredWrap.hidden = result.ignored.length === 0;
    result.ignored.forEach((m) => {
      ignoredList.appendChild(el('li', '', '"' + m.text + '" (' + m.category + ') muncul dalam kalimat larangan, sehingga tidak dihitung.'));
    });

    renderHighlighted(text, result);
  }

  function runAnalysis() {
    const text = input.value;
    const result = analyzeEmail(text, { negationHandling: negationToggle.checked });
    if (result.empty) {
      $('result').hidden = true;
      const empty = $('result-empty');
      empty.hidden = false;
      empty.textContent = 'Teks email masih kosong. Masukkan teks email terlebih dahulu.';
      return;
    }
    renderResult(text, result);
  }

  function clearAll() {
    input.value = '';
    $('result').hidden = true;
    const empty = $('result-empty');
    empty.hidden = false;
    empty.textContent = 'Belum ada analisis. Masukkan teks email lalu tekan "Analisis Email".';
    input.focus();
  }

  // ---------- Tabel aturan (dibangkitkan dari rules.js) ----------
  function renderRulesTable() {
    const tbody = $('rules-table');
    const addRow = (label, how, examples) => {
      const tr = el('tr');
      tr.appendChild(el('td', '', label));
      tr.appendChild(el('td', '', how));
      tr.appendChild(el('td', '', examples));
      tbody.appendChild(tr);
    };
    const howKeyword = (c) =>
      c.perExtra > 0
        ? c.base + ' poin, +' + c.perExtra + ' per temuan tambahan (maks. ' + c.max + ')'
        : c.base + ' poin (maks. ' + c.max + ')';

    RULES.keywordCategories.forEach((c) => {
      const extra = c.useNegation ? ' (diabaikan jika dalam kalimat larangan)' : '';
      addRow(c.label, howKeyword(c) + extra, c.keywords.slice(0, 8).join(', ') + ', …');
    });
    RULES.patternCategories.forEach((c) => {
      addRow(c.label, howKeyword(c), 'Ekstensi: ' + c.pattern.match(/\(([^)]+)\)/)[1].split('|').join(', '));
    });
    const linkChecks = Object.values(RULES.links.checks).map((x) => x.reason + ' (+' + x.points + ')');
    addRow(RULES.links.label, 'Jumlah poin tiap jenis masalah (maks. ' + RULES.links.max + ')', linkChecks.join('; '));
    const senderChecks = Object.values(RULES.sender.checks).map((x) => x.reason + ' (+' + x.points + ')');
    addRow(RULES.sender.label, 'Dari baris "Dari:"/"From:" (maks. ' + RULES.sender.max + ')', senderChecks.join('; '));
  }

  // ---------- Inisialisasi ----------
  renderSampleButtons();
  renderRulesTable();
  $('analyze-btn').addEventListener('click', runAnalysis);
  $('clear-btn').addEventListener('click', clearAll);
  negationToggle.addEventListener('change', () => {
    if (input.value.trim() !== '') runAnalysis();
  });
  // Ctrl+Enter untuk menganalisis langsung dari textarea.
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) runAnalysis();
  });
})();
