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

  // Ikon SVG per kategori ciri (dibuat lewat DOM, bukan innerHTML).
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const ICONS = {
    urgensi: ['M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z', 'M12 6v6l4 2'],
    data_pribadi: ['M5 11h14v10H5z', 'M8 11V7a4 4 0 0 1 8 0v4'],
    hadiah: ['M3 8h18v4H3z', 'M5 12h14v9H5z', 'M12 8v13', 'M12 8c-2-4-6-4-6-1s6 1 6 1c2-4 6-4 6-1s-6 1-6 1'],
    sapaan_umum: ['M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8z', 'M4 21c0-4 4-6 8-6s8 2 8 6'],
    lampiran: ['M21 11l-8.5 8.5a5 5 0 0 1-7-7L14 4a3.5 3.5 0 0 1 5 5l-8.5 8.5a2 2 0 0 1-3-3L15 7'],
    tautan: ['M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1', 'M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1'],
    pengirim: ['M3 5h18v14H3z', 'M3 7l9 6 9-6']
  };
  function icon(id) {
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('aria-hidden', 'true');
    (ICONS[id] || ['M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z']).forEach((d) => {
      const path = document.createElementNS(SVG_NS, 'path');
      path.setAttribute('d', d);
      svg.appendChild(path);
    });
    return svg;
  }

  // Poin maksimum tiap kategori (untuk bar kecil di kartu alasan).
  const MAX_POINTS = {};
  RULES.keywordCategories.concat(RULES.patternCategories).forEach((c) => { MAX_POINTS[c.id] = c.max; });
  MAX_POINTS.tautan = RULES.links.max;
  MAX_POINTS.pengirim = RULES.sender.max;

  const reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const GAUGE_LEN = 2 * Math.PI * 52;
  let countTimer = null;

  function animateNumber(node, to) {
    if (countTimer) cancelAnimationFrame(countTimer);
    if (reduceMotion) { node.textContent = to; return; }
    const start = performance.now();
    const dur = 700;
    const step = (now) => {
      const t = Math.min(1, (now - start) / dur);
      node.textContent = Math.round(to * (1 - Math.pow(1 - t, 3)));
      if (t < 1) countTimer = requestAnimationFrame(step);
    };
    countTimer = requestAnimationFrame(step);
  }

  function updateCharCount() {
    $('char-count').textContent = input.value.length + ' karakter';
  }

  // ---------- Tombol contoh email ----------
  function renderSampleButtons() {
    const wrap = $('sample-buttons');
    SAMPLES.forEach((s, i) => {
      const btn = el('button', 'sample-chip');
      btn.type = 'button';
      btn.title = 'Perkiraan: indikasi ' + s.expected;
      btn.appendChild(el('span', 'sample-dot dot-' + s.expected));
      btn.appendChild(el('span', 'sample-num', String(i + 1)));
      btn.appendChild(document.createTextNode(s.title));
      btn.addEventListener('click', () => {
        input.value = s.text;
        updateCharCount();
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
    const resultBox = $('result');
    resultBox.hidden = false;
    resultBox.className = 'result result-' + result.level;
    if (!reduceMotion) {
      resultBox.classList.remove('enter');
      void resultBox.offsetWidth; // ulang animasi masuk
      resultBox.classList.add('enter');
    }

    const arc = $('gauge-arc');
    arc.setAttribute('class', 'gauge-arc arc-' + result.level);
    arc.style.strokeDasharray = GAUGE_LEN;
    arc.style.strokeDashoffset = GAUGE_LEN * (1 - result.score / 100);
    animateNumber($('gauge-num'), result.score);

    $('stat-findings').textContent = result.findings.length;
    $('stat-raw').textContent = result.rawScore;
    $('stat-links').textContent = result.links.length;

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
      const li = el('li', 'finding');
      const ic = el('div', 'finding-icon');
      ic.appendChild(icon(f.id));
      li.appendChild(ic);
      const body = el('div', 'finding-body');
      const head = el('div', 'finding-head');
      head.appendChild(el('span', 'finding-title', f.label));
      head.appendChild(el('span', 'points', '+' + f.points));
      body.appendChild(head);
      const bar = el('div', 'finding-bar');
      const barFill = el('span');
      const max = MAX_POINTS[f.id] || 100;
      barFill.style.width = Math.min(100, Math.round((f.points / max) * 100)) + '%';
      bar.appendChild(barFill);
      bar.title = f.points + ' dari maks. ' + max + ' poin';
      body.appendChild(bar);
      body.appendChild(el('p', 'finding-why', f.explanation));
      const ev = el('ul', 'evidence');
      f.evidence.forEach((e) => ev.appendChild(el('li', '', e)));
      body.appendChild(ev);
      li.appendChild(body);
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
      $('result-empty').hidden = false;
      $('result-empty-text').textContent = 'Teks email masih kosong. Masukkan teks email terlebih dahulu.';
      return;
    }
    renderResult(text, result);
  }

  function clearAll() {
    input.value = '';
    updateCharCount();
    $('result').hidden = true;
    $('result-empty').hidden = false;
    $('result-empty-text').textContent = 'Belum ada analisis. Masukkan teks email lalu tekan "Analisis Email".';
    input.focus();
  }

  // ---------- Kartu aturan (dibangkitkan dari rules.js) ----------
  function renderRulesTable() {
    const grid = $('rules-grid');
    const addCard = (id, label, max, how, examples) => {
      const card = el('article', 'rule-card');
      const top = el('div', 'rule-top');
      const ic = el('div', 'finding-icon');
      ic.appendChild(icon(id));
      top.appendChild(ic);
      top.appendChild(el('h3', '', label));
      top.appendChild(el('span', 'rule-max', 'maks. ' + max));
      card.appendChild(top);
      card.appendChild(el('p', 'rule-how', how));
      const tags = el('div', 'rule-tags');
      examples.forEach((x) => tags.appendChild(el('span', 'tag', x)));
      card.appendChild(tags);
      grid.appendChild(card);
    };
    const howKeyword = (c) =>
      c.perExtra > 0
        ? c.base + ' poin, +' + c.perExtra + ' per temuan tambahan.'
        : c.base + ' poin per temuan.';

    RULES.keywordCategories.forEach((c) => {
      const extra = c.useNegation ? ' Diabaikan jika dalam kalimat larangan.' : '';
      addCard(c.id, c.label, c.max, howKeyword(c) + extra, c.keywords.slice(0, 6).concat('…'));
    });
    RULES.patternCategories.forEach((c) => {
      const exts = c.pattern.match(/\(([^)]+)\)/)[1].split('|').map((x) => '.' + x);
      addCard(c.id, c.label, c.max, howKeyword(c), exts);
    });
    addCard('tautan', RULES.links.label, RULES.links.max, 'Jumlah poin tiap jenis masalah pada tautan.',
      Object.values(RULES.links.checks).map((x) => x.reason + ' +' + x.points));
    addCard('pengirim', RULES.sender.label, RULES.sender.max, 'Diperiksa dari baris "Dari:" / "From:".',
      Object.values(RULES.sender.checks).map((x) => x.reason + ' +' + x.points));
  }

  // ---------- Inisialisasi ----------
  renderSampleButtons();
  renderRulesTable();
  $('analyze-btn').addEventListener('click', runAnalysis);
  $('clear-btn').addEventListener('click', clearAll);
  input.addEventListener('input', updateCharCount);
  negationToggle.addEventListener('change', () => {
    if (input.value.trim() !== '') runAnalysis();
  });
  // Ctrl+Enter untuk menganalisis langsung dari textarea.
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) runAnalysis();
  });
})();
