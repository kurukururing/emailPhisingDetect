/*
 * detector.js — Logika analisis email phishing berbasis aturan berbobot.
 *
 * Fungsi utama: analyzeEmail(text, options) -> hasil analisis
 *   {
 *     score:    0–100,
 *     level:    'rendah' | 'sedang' | 'tinggi',
 *     findings: [ { id, label, explanation, points, evidence: [...], matches: [...] } ],
 *     ignored:  [ temuan yang diabaikan karena kalimat larangan ],
 *     links:    [ daftar tautan yang ditemukan beserta masalahnya ]
 *   }
 *
 * Seluruh pemrosesan berjalan lokal: teks email tidak dikirim ke server mana pun.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory(require('./rules.js'));
  } else {
    root.PhishingDetector = factory(root.PHISHING_RULES);
  }
})(typeof self !== 'undefined' ? self : this, function (RULES) {
  'use strict';

  const DEFAULT_OPTIONS = { negationHandling: true };

  // Escape karakter khusus regex agar kata kunci dicari apa adanya.
  function escapeRegex(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  // Ubah kata kunci menjadi regex: cocok sebagai kata utuh, tidak peka huruf besar/kecil,
  // dan spasi boleh diselingi tanda baca (mis. "selamat anda" cocok dengan "Selamat! Anda").
  function keywordToRegex(keyword) {
    const body = keyword
      .split(/\s+/)
      .map(escapeRegex)
      .join('[\\s.,!:;-]+');
    return new RegExp('(?<![\\p{L}\\p{N}])' + body + '(?![\\p{L}\\p{N}])', 'giu');
  }

  // Ambil awal kalimat tempat posisi `index` berada (dibatasi . ! ? atau baris baru).
  function sentenceBefore(text, index) {
    let start = index;
    while (start > 0 && !/[.!?\n]/.test(text[start - 1])) start--;
    return text.slice(start, index);
  }

  const negationRegexes = RULES.negationPatterns.map((p) => new RegExp(p, 'i'));

  function isNegated(text, index) {
    const before = sentenceBefore(text, index);
    return negationRegexes.some((re) => re.test(before));
  }

  // Cari semua kata kunci; jika tumpang tindih (mis. "pin" di dalam "pin atm"), ambil yang terpanjang.
  function findKeywordMatches(text, keywords) {
    const all = [];
    for (const kw of keywords) {
      for (const m of text.matchAll(keywordToRegex(kw))) {
        all.push({ keyword: kw, text: m[0], index: m.index, length: m[0].length });
      }
    }
    all.sort((a, b) => a.index - b.index || b.length - a.length);
    const kept = [];
    let lastEnd = -1;
    for (const m of all) {
      if (m.index >= lastEnd) {
        kept.push(m);
        lastEnd = m.index + m.length;
      }
    }
    return kept;
  }

  // Hitung poin kategori dari jumlah temuan unik.
  function categoryPoints(cat, uniqueCount) {
    if (uniqueCount === 0) return 0;
    return Math.min(cat.max, cat.base + (uniqueCount - 1) * cat.perExtra);
  }

  function uniqueLower(list) {
    return [...new Set(list.map((s) => s.toLowerCase()))];
  }

  function tldOf(hostname) {
    const parts = hostname.split('.');
    return parts[parts.length - 1].toLowerCase();
  }

  function isIpAddress(hostname) {
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);
  }

  // Bagian teks berupa tautan atau alamat email tidak diperiksa oleh kata kunci/pola,
  // karena sudah dinilai tersendiri oleh pemeriksaan tautan dan pengirim
  // (mencegah poin ganda, mis. kata "klaim" di dalam URL "klaim-hadiah.example").
  function buildSkipChecker(text) {
    const ranges = extractLinks(text)
      .concat([...text.matchAll(/[\w.+-]+@[\w-]+(?:\.[\w-]+)+/g)].map((m) => ({ index: m.index, length: m[0].length })))
      .map((r) => [r.index, r.index + r.length]);
    return (i) => ranges.some(([a, b]) => i >= a && i < b);
  }

  // ---------- Pemeriksaan kata kunci ----------
  function checkKeywordCategories(text, opts, insideSkip, findings, ignored) {
    for (const cat of RULES.keywordCategories) {
      const matches = findKeywordMatches(text, cat.keywords).filter((m) => !insideSkip(m.index));
      const counted = [];
      for (const m of matches) {
        if (cat.useNegation && opts.negationHandling && isNegated(text, m.index)) {
          ignored.push({ category: cat.label, text: m.text, index: m.index, length: m.length });
        } else {
          counted.push(m);
        }
      }
      const evidence = uniqueLower(counted.map((m) => m.text));
      const points = categoryPoints(cat, evidence.length);
      if (points > 0) {
        findings.push({
          id: cat.id,
          label: cat.label,
          explanation: cat.explanation,
          points,
          evidence: evidence.map((e) => '"' + e + '"'),
          matches: counted
        });
      }
    }
  }

  // ---------- Pemeriksaan pola (regex) ----------
  function checkPatternCategories(text, insideSkip, findings) {
    for (const cat of RULES.patternCategories) {
      const re = new RegExp(cat.pattern, 'gi');
      const matches = [...text.matchAll(re)]
        .filter((m) => !insideSkip(m.index))
        .map((m) => ({ text: m[0], index: m.index, length: m[0].length }));
      const evidence = uniqueLower(matches.map((m) => m.text));
      const points = categoryPoints(cat, evidence.length);
      if (points > 0) {
        findings.push({
          id: cat.id,
          label: cat.label,
          explanation: cat.explanation,
          points,
          evidence: evidence.map((e) => '"' + e + '"'),
          matches
        });
      }
    }
  }

  // ---------- Pemeriksaan tautan ----------
  function extractLinks(text) {
    const re = /\b(?:https?:\/\/|www\.)[^\s<>"'()]+/gi;
    return [...text.matchAll(re)].map((m) => {
      const raw = m[0].replace(/[.,;:!?]+$/, ''); // buang tanda baca di akhir kalimat
      return { raw, index: m.index, length: raw.length };
    });
  }

  function analyzeLink(raw) {
    const cfg = RULES.links;
    const issues = [];
    let url;
    try {
      url = new URL(/^https?:\/\//i.test(raw) ? raw : 'http://' + raw);
    } catch (e) {
      return { issues: [], hostname: null };
    }
    const host = url.hostname.toLowerCase();
    const explicitHttp = /^http:\/\//i.test(raw);

    if (explicitHttp) issues.push('http');
    if (isIpAddress(host)) issues.push('ipAddress');
    if (cfg.shorteners.includes(host.replace(/^www\./, ''))) issues.push('shortener');
    if (!isIpAddress(host) && cfg.suspiciousTlds.includes(tldOf(host))) issues.push('suspiciousTld');
    if (url.username || url.password || /^[^/]*@/.test(raw.replace(/^https?:\/\//i, ''))) issues.push('atSymbol');
    if (!isIpAddress(host) && cfg.domainKeywords.some((k) => host.includes(k))) issues.push('keywordInDomain');
    if (!isIpAddress(host) && host.split('.').length > 3) issues.push('manySubdomains');

    return { issues, hostname: host };
  }

  function checkLinks(text, findings) {
    const cfg = RULES.links;
    const links = extractLinks(text).map((l) => Object.assign(l, analyzeLink(l.raw)));
    const issueTypes = [...new Set(links.flatMap((l) => l.issues))];
    if (issueTypes.length === 0) return links;

    const points = Math.min(cfg.max, issueTypes.reduce((sum, t) => sum + cfg.checks[t].points, 0));
    const evidence = links
      .filter((l) => l.issues.length > 0)
      .map((l) => l.raw + ' → ' + l.issues.map((t) => cfg.checks[t].reason).join('; '));

    findings.push({
      id: 'tautan',
      label: cfg.label,
      explanation: cfg.explanation,
      points,
      evidence,
      matches: links.filter((l) => l.issues.length > 0)
    });
    return links;
  }

  // ---------- Pemeriksaan pengirim ----------
  function checkSender(text, findings) {
    const cfg = RULES.sender;
    const line = text.match(/^[ \t]*(?:dari|from)[ \t]*:[ \t]*(.+)$/im);
    if (!line) return;
    const senderLine = line[1];
    const emailMatch = senderLine.match(/[\w.+-]+@([\w-]+(?:\.[\w-]+)+)/);
    if (!emailMatch) return;

    const domain = emailMatch[1].toLowerCase();
    const issues = [];
    const claimsOfficial = cfg.officialClaims.some((c) => keywordToRegex(c).test(senderLine));

    if (cfg.freeMailDomains.includes(domain) && claimsOfficial) issues.push('freeMail');
    if (RULES.links.domainKeywords.some((k) => domain.includes(k))) issues.push('keywordInDomain');
    if (RULES.links.suspiciousTlds.includes(tldOf(domain))) issues.push('suspiciousTld');
    if (issues.length === 0) return;

    const points = Math.min(cfg.max, issues.reduce((sum, t) => sum + cfg.checks[t].points, 0));
    const lineIndex = line.index + line[0].indexOf(emailMatch[0]);
    findings.push({
      id: 'pengirim',
      label: cfg.label,
      explanation: cfg.explanation,
      points,
      evidence: [emailMatch[0] + ' → ' + issues.map((t) => cfg.checks[t].reason).join('; ')],
      matches: [{ text: emailMatch[0], index: lineIndex, length: emailMatch[0].length }]
    });
  }

  function levelFromScore(score) {
    if (score >= RULES.thresholds.tinggi) return 'tinggi';
    if (score >= RULES.thresholds.sedang) return 'sedang';
    return 'rendah';
  }

  /**
   * Analisis teks email.
   * @param {string} text - isi email (boleh termasuk baris "Dari:" dan "Subjek:")
   * @param {{negationHandling?: boolean}} options - negationHandling=false mematikan kontrol kalimat larangan
   */
  function analyzeEmail(text, options) {
    const opts = Object.assign({}, DEFAULT_OPTIONS, options);
    const input = typeof text === 'string' ? text : '';
    const findings = [];
    const ignored = [];

    if (input.trim() === '') {
      return { score: 0, level: 'rendah', findings, ignored, links: [], empty: true };
    }

    const insideSkip = buildSkipChecker(input);
    checkSender(input, findings);
    checkKeywordCategories(input, opts, insideSkip, findings, ignored);
    checkPatternCategories(input, insideSkip, findings);
    const links = checkLinks(input, findings);

    const rawScore = findings.reduce((sum, f) => sum + f.points, 0);
    const score = Math.min(100, rawScore);
    findings.sort((a, b) => b.points - a.points);

    return { score, rawScore, level: levelFromScore(score), findings, ignored, links, empty: false };
  }

  return { analyzeEmail, levelFromScore, RULES };
});
