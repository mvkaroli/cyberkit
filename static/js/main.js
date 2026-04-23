/**
 * main.js – CyberKit Frontend Logic
 * Handles all API calls, result rendering, and UI state.
 */

'use strict';

// ── Panel navigation ──────────────────────────────────────────────────────────
const PANEL_META = {
  home:       { title: 'dashboard',     desc: 'Select a tool to begin scanning' },
  port:       { title: 'port_scanner',  desc: 'TCP port scan with banner grabbing' },
  subdomain:  { title: 'subdomain_enum', desc: 'DNS-based subdomain discovery' },
  dirbrute:   { title: 'dir_bruteforce', desc: 'HTTP path brute forcing' },
  headers:    { title: 'header_analyzer', desc: 'HTTP security header analysis' },
  techdetect: { title: 'tech_detector', desc: 'Web technology fingerprinting' },
  whois:      { title: 'whois_lookup',  desc: 'Domain WHOIS information' },
  ipinfo:     { title: 'ip_information', desc: 'IP geolocation and ISP data' },
  password:   { title: 'password_checker', desc: 'Password entropy and strength scoring' },
};

function showPanel(name, navEl) {
  // Hide all panels
  document.querySelectorAll('.tool-panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));

  const panel = document.getElementById('panel-' + name);
  if (panel) panel.classList.add('active');
  if (navEl) navEl.classList.add('active');

  const meta = PANEL_META[name] || {};
  document.getElementById('pageTitle').textContent = meta.title || name;
  document.getElementById('pageDesc').textContent  = meta.desc  || '';
}

// ── Generic API call helper ───────────────────────────────────────────────────
async function apiPost(endpoint, payload) {
  const resp = await fetch(endpoint, {
    method:  'POST',
    headers: { 'Content-Type': 'application/json' },
    body:    JSON.stringify(payload),
  });
  return resp.json();
}

// ── Loader helpers ────────────────────────────────────────────────────────────
function setLoading(prefix, state, msg = '') {
  const bar  = document.getElementById(prefix + '-loader');
  const text = document.getElementById(prefix + '-loader-text');
  const btn  = document.getElementById(prefix + '-btn');
  if (bar)  bar.classList.toggle('active', state);
  if (text) { text.classList.toggle('active', state); if (msg) text.textContent = msg; }
  if (btn)  btn.disabled = state;
}

function showResult(prefix) {
  document.getElementById(prefix + '-result').classList.add('visible');
}

// ── Escape HTML ───────────────────────────────────────────────────────────────
function esc(s) {
  return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

// ── Status code badge ─────────────────────────────────────────────────────────
function codeBadge(code) {
  const cls = code >= 200 && code < 300 ? 'code-200'
            : code >= 300 && code < 400 ? 'code-301'
            : code === 401              ? 'code-401'
            : code === 403              ? 'code-403'
            : '';
  return `<span class="code ${cls}">${code}</span>`;
}

// ══════════════════════════════════════════════════════════════════════════════
//  PORT SCANNER
// ══════════════════════════════════════════════════════════════════════════════
async function runPortScan() {
  const target    = document.getElementById('port-target').value.trim();
  const portRange = document.getElementById('port-range').value.trim() || '1-1024';
  const threads   = parseInt(document.getElementById('port-threads').value) || 300;

  if (!target) { alert('Enter a target IP or hostname'); return; }

  setLoading('port', true, `Scanning ${target} [${portRange}] with ${threads} threads...`);

  const data = await apiPost('/api/port-scan', { target, port_range: portRange, threads });

  setLoading('port', false);
  showResult('port');

  const countEl = document.getElementById('port-count');
  const bodyEl  = document.getElementById('port-result-body');

  if (data.error) {
    countEl.textContent = 'ERROR';
    bodyEl.innerHTML = `<div class="info-box error">✗ ${esc(data.error)}</div>`;
    return;
  }

  countEl.textContent = `${data.open_count} open / ${data.total_scanned} scanned`;

  if (!data.open_ports.length) {
    bodyEl.innerHTML = `<div class="info-box info">No open ports found in range ${esc(portRange)}.</div>`;
    return;
  }

  let html = `<div class="terminal">
    <div class="t-line"><span class="t-key">Target</span><span class="t-val green">${esc(data.target)}</span></div>
    <div class="t-line"><span class="t-key">Resolved IP</span><span class="t-val cyan">${esc(data.ip)}</span></div>
    <div class="t-line"><span class="t-key">Port Range</span><span class="t-val">${esc(portRange)}</span></div>
    <div class="t-line"><span class="t-key">Total Scanned</span><span class="t-val">${data.total_scanned}</span></div>
    <div class="t-line"><span class="t-key">Open Ports</span><span class="t-val green">${data.open_count}</span></div>
  </div>
  <table class="result-table">
    <thead><tr><th>PORT</th><th>STATE</th><th>SERVICE</th><th>BANNER</th></tr></thead>
    <tbody>`;

  for (const p of data.open_ports) {
    html += `<tr>
      <td class="t-val amber">${p.port}</td>
      <td><span class="chip chip-green">OPEN</span></td>
      <td class="t-val cyan">${esc(p.service)}</td>
      <td class="t-val" style="font-size:.76rem;max-width:300px;word-break:break-all">${esc(p.banner) || '<span style="color:var(--muted)">—</span>'}</td>
    </tr>`;
  }

  html += '</tbody></table>';
  bodyEl.innerHTML = html;
}


// ══════════════════════════════════════════════════════════════════════════════
//  SUBDOMAIN ENUM
// ══════════════════════════════════════════════════════════════════════════════
async function runSubdomain() {
  const domain  = document.getElementById('sub-domain').value.trim();
  const threads = parseInt(document.getElementById('sub-threads').value) || 200;

  if (!domain) { alert('Enter a domain name'); return; }

  setLoading('sub', true, `Enumerating subdomains of ${domain} with ${threads} threads...`);

  const data = await apiPost('/api/subdomain', { domain, threads });

  setLoading('sub', false);
  showResult('sub');

  const countEl = document.getElementById('sub-count');
  const bodyEl  = document.getElementById('sub-result-body');

  if (data.error) {
    countEl.textContent = 'ERROR';
    bodyEl.innerHTML = `<div class="info-box error">✗ ${esc(data.error)}</div>`;
    return;
  }

  countEl.textContent = `${data.found_count} found / ${data.wordlist_size} tested`;

  if (!data.subdomains.length) {
    bodyEl.innerHTML = `<div class="info-box info">No live subdomains found for ${esc(domain)}.</div>`;
    return;
  }

  let html = `<table class="result-table">
    <thead><tr><th>SUBDOMAIN</th><th>IP ADDRESS(ES)</th><th>STATUS</th></tr></thead>
    <tbody>`;

  for (const s of data.subdomains) {
    html += `<tr>
      <td class="t-val green">${esc(s.subdomain)}</td>
      <td class="t-val cyan">${esc(s.ips)}</td>
      <td><span class="chip chip-green">LIVE</span></td>
    </tr>`;
  }

  html += '</tbody></table>';
  bodyEl.innerHTML = html;
}


// ══════════════════════════════════════════════════════════════════════════════
//  DIRECTORY BRUTE FORCE
// ══════════════════════════════════════════════════════════════════════════════
async function runDirBrute() {
  const url     = document.getElementById('dir-url').value.trim();
  const threads = parseInt(document.getElementById('dir-threads').value) || 50;

  if (!url) { alert('Enter a target URL'); return; }

  setLoading('dir', true, `Probing paths on ${url} with ${threads} threads...`);

  const data = await apiPost('/api/dir-brute', { url, threads });

  setLoading('dir', false);
  showResult('dir');

  const countEl = document.getElementById('dir-count');
  const bodyEl  = document.getElementById('dir-result-body');

  if (data.error) {
    countEl.textContent = 'ERROR';
    bodyEl.innerHTML = `<div class="info-box error">✗ ${esc(data.error)}</div>`;
    return;
  }

  countEl.textContent = `${data.found_count} found / ${data.paths_tested} probed`;

  if (!data.results.length) {
    bodyEl.innerHTML = `<div class="info-box info">No interesting paths found.</div>`;
    return;
  }

  let html = `<table class="result-table">
    <thead><tr><th>STATUS</th><th>PATH</th><th>SIZE</th><th>REDIRECT</th></tr></thead>
    <tbody>`;

  for (const r of data.results) {
    html += `<tr>
      <td>${codeBadge(r.status)}</td>
      <td><a href="${esc(r.url)}" target="_blank" class="t-val cyan" style="text-decoration:none">${esc(r.path)}</a></td>
      <td class="t-val" style="color:var(--muted)">${esc(r.size) || '—'}</td>
      <td class="t-val" style="font-size:.75rem;color:var(--muted)">${esc(r.redirect) || '—'}</td>
    </tr>`;
  }

  html += '</tbody></table>';
  bodyEl.innerHTML = html;
}


// ══════════════════════════════════════════════════════════════════════════════
//  HEADER ANALYZER
// ══════════════════════════════════════════════════════════════════════════════
async function runHeaders() {
  const url = document.getElementById('hdr-url').value.trim();
  if (!url) { alert('Enter a URL'); return; }

  setLoading('hdr', true, 'Fetching and analysing HTTP headers...');

  const data = await apiPost('/api/headers', { url });

  setLoading('hdr', false);
  showResult('hdr');

  const countEl = document.getElementById('hdr-count');
  const bodyEl  = document.getElementById('hdr-result-body');

  if (data.error) {
    countEl.textContent = 'ERROR';
    bodyEl.innerHTML = `<div class="info-box error">✗ ${esc(data.error)}</div>`;
    return;
  }

  countEl.textContent = `Score: ${data.sec_score}/100  Grade: ${data.grade}`;

  const fillCls = data.sec_score >= 80 ? 'fill-good' : data.sec_score >= 60 ? 'fill-ok' : data.sec_score >= 40 ? 'fill-warn' : 'fill-bad';

  let html = `
  <div class="result-body">
    <div class="sec-score-row">
      <div class="grade-badge grade-${data.grade}">${data.grade}</div>
      <div style="flex:1">
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:.3rem">
          <span style="font-family:var(--mono);font-size:.8rem">Security Score</span>
          <span style="font-family:var(--mono);font-size:.88rem;color:var(--${data.grade === 'A' || data.grade === 'B' ? 'green' : data.grade === 'C' ? 'amber' : 'red'})">${data.sec_score} / 100</span>
        </div>
        <div class="sec-score-bar-wrap">
          <div class="sec-score-bar-fill ${fillCls}" style="width:${data.sec_score}%"></div>
        </div>
      </div>
    </div>

    <div class="terminal">
      <div class="t-line"><span class="t-key">URL</span><span class="t-val">${esc(data.url)}</span></div>
      <div class="t-line"><span class="t-key">Status Code</span><span class="t-val">${codeBadge(data.status_code)}</span></div>
      <div class="t-line"><span class="t-key">Server</span><span class="t-val amber">${esc(data.server)}</span></div>
      <div class="t-line"><span class="t-key">Headers Missing</span><span class="t-val red">${data.missing_count}</span></div>
      <div class="t-line"><span class="t-key">Headers Present</span><span class="t-val green">${data.present_count}</span></div>
    </div>`;

  // Missing headers
  if (data.missing_security.length) {
    html += `<div class="t-section" style="padding:0 1rem">⚠ MISSING SECURITY HEADERS</div>`;
    html += `<table class="result-table">
      <thead><tr><th>HEADER</th><th>SEVERITY</th><th>DESCRIPTION</th></tr></thead><tbody>`;
    for (const h of data.missing_security) {
      const sevCls = h.severity === 'HIGH' ? 'chip-red' : h.severity === 'MEDIUM' ? 'chip-amber' : '';
      html += `<tr>
        <td class="t-val red">${esc(h.header)}</td>
        <td><span class="chip ${sevCls}">${h.severity}</span></td>
        <td style="font-size:.78rem;color:var(--muted)">${esc(h.description)}</td>
      </tr>`;
    }
    html += '</tbody></table>';
  }

  // Present headers
  if (data.present_security.length) {
    html += `<div class="t-section" style="padding:0 1rem;margin-top:.75rem">✓ SECURITY HEADERS PRESENT</div>`;
    html += `<table class="result-table">
      <thead><tr><th>HEADER</th><th>VALUE</th></tr></thead><tbody>`;
    for (const h of data.present_security) {
      html += `<tr>
        <td class="t-val green">${esc(h.header)}</td>
        <td style="font-size:.76rem;max-width:400px;word-break:break-all">${esc(h.value)}</td>
      </tr>`;
    }
    html += '</tbody></table>';
  }

  // Info leaks
  if (data.info_leaks.length) {
    html += `<div class="t-section" style="padding:0 1rem;margin-top:.75rem">🔎 INFO-LEAKING HEADERS</div>`;
    html += `<table class="result-table">
      <thead><tr><th>HEADER</th><th>VALUE</th></tr></thead><tbody>`;
    for (const h of data.info_leaks) {
      html += `<tr>
        <td class="t-val amber">${esc(h.header)}</td>
        <td class="t-val">${esc(h.value)}</td>
      </tr>`;
    }
    html += '</tbody></table>';
  }

  html += '</div>';
  bodyEl.innerHTML = html;
}


// ══════════════════════════════════════════════════════════════════════════════
//  TECH DETECTOR
// ══════════════════════════════════════════════════════════════════════════════
async function runTechDetect() {
  const url = document.getElementById('tech-url').value.trim();
  if (!url) { alert('Enter a URL'); return; }

  setLoading('tech', true, 'Fingerprinting web technologies...');

  const data = await apiPost('/api/tech-detect', { url });

  setLoading('tech', false);
  showResult('tech');

  const countEl = document.getElementById('tech-count');
  const bodyEl  = document.getElementById('tech-result-body');

  if (data.error) {
    countEl.textContent = 'ERROR';
    bodyEl.innerHTML = `<div class="info-box error">✗ ${esc(data.error)}</div>`;
    return;
  }

  countEl.textContent = `${data.tech_count} technologies detected`;

  if (!data.tech_count) {
    bodyEl.innerHTML = `<div class="info-box info">No technologies could be fingerprinted.</div>`;
    return;
  }

  const catColors = {
    'Web Server': 'chip-blue', 'Backend': 'chip-amber', 'CMS': 'chip-green',
    'JS Framework': 'chip-cyan', 'CDN': 'chip-red', 'Analytics': '',
    'Security': 'chip-green',
  };

  let html = '<div class="result-body">';

  // Category chips summary
  html += '<div style="margin-bottom:1rem">';
  for (const [cat, items] of Object.entries(data.grouped)) {
    const cls = catColors[cat] || '';
    html += `<span class="chip ${cls}" style="font-size:.78rem;padding:4px 12px;margin:3px">${cat}: ${items.map(i => i.name).join(', ')}</span>`;
  }
  html += '</div>';

  // Detailed table
  html += `<table class="result-table">
    <thead><tr><th>CATEGORY</th><th>TECHNOLOGY</th><th>SOURCE</th><th>EVIDENCE</th></tr></thead>
    <tbody>`;

  for (const t of data.all) {
    const cls = catColors[t.category] || '';
    html += `<tr>
      <td><span class="chip ${cls}">${esc(t.category)}</span></td>
      <td class="t-val green" style="font-weight:600">${esc(t.name)}</td>
      <td><span class="chip">${esc(t.source)}</span></td>
      <td style="font-size:.76rem;color:var(--muted);max-width:300px;word-break:break-all">${esc(t.evidence)}</td>
    </tr>`;
  }

  html += '</tbody></table></div>';
  bodyEl.innerHTML = html;
}


// ══════════════════════════════════════════════════════════════════════════════
//  WHOIS
// ══════════════════════════════════════════════════════════════════════════════
async function runWhois() {
  const domain = document.getElementById('whois-domain').value.trim();
  if (!domain) { alert('Enter a domain'); return; }

  setLoading('whois', true, 'Querying WHOIS server...');

  const data = await apiPost('/api/whois', { domain });

  setLoading('whois', false);
  showResult('whois');

  const countEl = document.getElementById('whois-count');
  const bodyEl  = document.getElementById('whois-result-body');

  if (data.error) {
    countEl.textContent = 'ERROR';
    bodyEl.innerHTML = `<div class="info-box error">✗ ${esc(data.error)}</div>`;
    return;
  }

  countEl.textContent = data.domain;

  const fields = [
    ['Domain',          data.domain],
    ['Registrar',       data.registrar],
    ['Registrant Name', data.registrant_name],
    ['Registrant Org',  data.registrant_org],
    ['Creation Date',   data.creation_date],
    ['Expiry Date',     data.expiry_date],
    ['Updated Date',    data.updated_date],
    ['DNSSEC',          data.dnssec],
  ];

  let html = '<div class="terminal">';
  for (const [k, v] of fields) {
    if (!v) continue;
    html += `<div class="t-line"><span class="t-key">${esc(k)}</span><span class="t-val ${k === 'Expiry Date' ? 'amber' : 'cyan'}">${esc(v)}</span></div>`;
  }

  if (data.name_servers?.length) {
    html += `<div class="t-line"><span class="t-key">Name Servers</span><span class="t-val">${data.name_servers.map(esc).join(' &nbsp;|&nbsp; ')}</span></div>`;
  }
  if (data.statuses?.length) {
    html += `<div class="t-line"><span class="t-key">Statuses</span><span class="t-val">${data.statuses.map(s => `<span class="chip chip-blue">${esc(s)}</span>`).join(' ')}</span></div>`;
  }

  html += '<hr class="t-divider">';
  html += `<div class="t-section">RAW WHOIS</div>`;
  html += `<pre style="font-size:.72rem;color:var(--muted);white-space:pre-wrap;word-break:break-all;max-height:300px;overflow-y:auto;padding:.5rem 0">${esc(data.raw)}</pre>`;
  html += '</div>';

  bodyEl.innerHTML = html;
}


// ══════════════════════════════════════════════════════════════════════════════
//  IP INFO
// ══════════════════════════════════════════════════════════════════════════════
async function runIpInfo() {
  const target = document.getElementById('ip-target').value.trim();
  if (!target) { alert('Enter an IP or domain'); return; }

  setLoading('ip', true, 'Querying IP geolocation database...');

  const data = await apiPost('/api/ip-info', { target });

  setLoading('ip', false);
  showResult('ip');

  const countEl = document.getElementById('ip-count');
  const bodyEl  = document.getElementById('ip-result-body');

  if (data.error) {
    countEl.textContent = 'ERROR';
    bodyEl.innerHTML = `<div class="info-box error">✗ ${esc(data.error)}</div>`;
    return;
  }

  countEl.textContent = data.query || data.resolved_ip;

  const cells = [
    { lbl: 'IP Address',   val: data.query       || '—' },
    { lbl: 'Country',      val: `${data.country || '—'} ${data.countryCode ? '('+data.countryCode+')' : ''}` },
    { lbl: 'Region',       val: data.regionName  || '—' },
    { lbl: 'City',         val: data.city        || '—' },
    { lbl: 'ZIP Code',     val: data.zip         || '—' },
    { lbl: 'Timezone',     val: data.timezone    || '—' },
    { lbl: 'ISP',          val: data.isp         || '—' },
    { lbl: 'Organisation', val: data.org         || '—' },
    { lbl: 'ASN',          val: data.as          || '—' },
    { lbl: 'Coordinates',  val: data.lat && data.lon ? `${data.lat}, ${data.lon}` : '—' },
  ];

  let html = '<div class="result-body"><div class="info-grid">';
  for (const c of cells) {
    html += `<div class="info-cell"><div class="lbl">${esc(c.lbl)}</div><div class="val">${esc(c.val)}</div></div>`;
  }
  html += '</div>';

  if (data.lat && data.lon) {
    html += `<div style="margin-top:.75rem">
      <a href="https://maps.google.com/?q=${data.lat},${data.lon}" target="_blank" class="scan-btn" style="width:fit-content;text-decoration:none">
        🗺 Open in Google Maps
      </a>
    </div>`;
  }

  html += '</div>';
  bodyEl.innerHTML = html;
}


// ══════════════════════════════════════════════════════════════════════════════
//  PASSWORD CHECKER  (live)
// ══════════════════════════════════════════════════════════════════════════════
let pwDebounce = null;

function livePassword() {
  clearTimeout(pwDebounce);
  pwDebounce = setTimeout(async () => {
    const pw = document.getElementById('pw-input').value;
    if (!pw) {
      document.getElementById('pw-result-body').innerHTML =
        '<div class="terminal" style="color:var(--muted)">Type a password above to see live analysis...</div>';
      document.getElementById('pw-count').textContent = '';
      return;
    }

    const data = await apiPost('/api/password', { password: pw });
    renderPassword(data);
  }, 250);
}

function renderPassword(data) {
  const countEl = document.getElementById('pw-count');
  const bodyEl  = document.getElementById('pw-result-body');

  countEl.textContent = `${data.label}  —  Score: ${data.score}/100`;

  const fillCls = data.score >= 80 ? 'fill-good' : data.score >= 65 ? 'fill-ok' : data.score >= 45 ? 'fill-warn' : 'fill-bad';
  const gradeColor = data.grade === 'A' || data.grade === 'B' ? 'green' : data.grade === 'C' ? 'amber' : 'red';

  let html = `
  <div class="result-body">
    <div class="sec-score-row">
      <div class="grade-badge grade-${data.grade}">${data.grade}</div>
      <div style="flex:1">
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:.3rem">
          <span style="font-family:var(--mono);font-size:.8rem">${esc(data.label)}</span>
          <span style="font-family:var(--mono);font-size:.88rem;color:var(--${gradeColor})">${data.score} / 100</span>
        </div>
        <div class="sec-score-bar-wrap">
          <div class="sec-score-bar-fill ${fillCls}" style="width:${data.score}%"></div>
        </div>
      </div>
    </div>

    <div class="pw-cracktime">
      ⏱ Estimated crack time (1B guesses/sec): <strong>${esc(data.crack_time)}</strong>
      &nbsp;&nbsp;|&nbsp;&nbsp; Entropy: ${data.entropy} bits
      &nbsp;&nbsp;|&nbsp;&nbsp; Length: ${data.length} chars
    </div>

    <div class="pw-checks">`;

  for (const c of data.checks) {
    const cls   = c.pass ? 'pass' : (c.points < 0 ? 'warn' : 'fail');
    const tick  = c.pass ? '✓' : (c.points < 0 ? '⚠' : '✗');
    html += `<div class="pw-check ${cls}"><span class="tick">${tick}</span>${esc(c.check)}</div>`;
  }

  html += '</div></div>';
  bodyEl.innerHTML = html;
}

function togglePwVisibility() {
  const inp = document.getElementById('pw-input');
  inp.type  = inp.type === 'password' ? 'text' : 'password';
}


// ══════════════════════════════════════════════════════════════════════════════
//  HISTORY PANEL
// ══════════════════════════════════════════════════════════════════════════════
function openHistory() {
  document.getElementById('historyPanel').classList.add('open');
  document.getElementById('backdrop').classList.add('active');
  loadHistory();
}

function closeHistory() {
  document.getElementById('historyPanel').classList.remove('open');
  document.getElementById('backdrop').classList.remove('active');
}

async function loadHistory() {
  const listEl = document.getElementById('historyList');
  listEl.innerHTML = '<div style="padding:1rem;color:var(--muted);font-family:var(--mono);font-size:.8rem">Loading...</div>';

  const rows = await fetch('/api/history').then(r => r.json());

  if (!rows.length) {
    listEl.innerHTML = '<div style="padding:1rem;color:var(--muted);font-family:var(--mono);font-size:.8rem">No scans recorded yet.</div>';
    return;
  }

  listEl.innerHTML = rows.map(r => `
    <div class="history-item">
      <div class="h-tool">${esc(r.tool)}</div>
      <div class="h-target">${esc(r.target)}</div>
      <div class="h-summary">${esc(r.summary)}</div>
      <div style="display:flex;align-items:center;justify-content:space-between">
        <div class="h-time">${esc(r.scanned_at)}</div>
        <button onclick="deleteHistory(${r.id}, this)"
          style="background:none;border:none;color:var(--muted);cursor:pointer;font-size:.75rem;padding:0"
          title="Delete">✕</button>
      </div>
    </div>
  `).join('');
}

async function deleteHistory(id, btn) {
  await fetch(`/api/delete/${id}`, { method: 'POST' });
  btn.closest('.history-item').remove();
}

async function exportCSV() {
  window.location.href = '/api/export-csv';
}

async function clearAll() {
  if (!confirm('Clear all scan history? This cannot be undone.')) return;
  await fetch('/api/clear', { method: 'POST' });
  if (document.getElementById('historyPanel').classList.contains('open')) {
    loadHistory();
  }
}
