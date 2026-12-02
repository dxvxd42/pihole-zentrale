'use strict';
/* Pi-hole Zentrale – moderne Oberfläche für die Pi-hole-v6-API */

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmt = n => Number(n || 0).toLocaleString('de-DE');
const pct = n => (Number(n) || 0).toLocaleString('de-DE', { maximumFractionDigits: 1 }) + ' %';
const tstr = t => new Date(t * 1000).toLocaleString('de-DE', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
const hm = t => new Date(t * 1000).toLocaleTimeString('de-DE', { hour: '2-digit', minute: '2-digit' });
const ago = t => { const s = Date.now() / 1000 - t; if (s < 90) return 'gerade eben'; if (s < 5400) return Math.round(s / 60) + ' Min.'; if (s < 129600) return Math.round(s / 3600) + ' Std.'; return Math.round(s / 86400) + ' Tagen'; };
const dur = s => { s = Math.round(s); const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60); return (d ? d + ' T ' : '') + (h ? h + ' Std ' : '') + m + ' Min'; };

const BLOCKED = new Set(['GRAVITY', 'REGEX', 'DENYLIST', 'EXTERNAL_BLOCKED_IP', 'EXTERNAL_BLOCKED_NULL', 'EXTERNAL_BLOCKED_NXRA', 'EXTERNAL_BLOCKED_EDE15', 'GRAVITY_CNAME', 'REGEX_CNAME', 'DENYLIST_CNAME', 'SPECIAL_DOMAIN']);
const STATUS_DE = {
  GRAVITY: 'Sperrliste', REGEX: 'Regex-Sperre', DENYLIST: 'Eigene Sperre', GRAVITY_CNAME: 'Sperrliste (CNAME)', REGEX_CNAME: 'Regex (CNAME)', DENYLIST_CNAME: 'Eigene Sperre (CNAME)',
  EXTERNAL_BLOCKED_IP: 'Extern gesperrt', EXTERNAL_BLOCKED_NULL: 'Extern gesperrt', EXTERNAL_BLOCKED_NXRA: 'Extern gesperrt', EXTERNAL_BLOCKED_EDE15: 'Extern gesperrt', SPECIAL_DOMAIN: 'Spezial-Domain',
  FORWARDED: 'Aus dem Internet', CACHE: 'Aus dem Speicher', CACHE_STALE: 'Aus dem Speicher (wird erneuert)', RETRIED: 'Erneut gefragt', RETRIED_DNSSEC: 'Erneut gefragt (DNSSEC)', IN_PROGRESS: 'Antwort steht aus', DBBUSY: 'DB belegt', UNKNOWN: 'Unbekannt'
};
/* Kurze Erklärung je Status – Tooltip in der Abfragen-Liste */
const STATUS_HELP = {
  FORWARDED: 'War neu: Der Pi-hole hat verschlüsselt im Internet nachgefragt (bei Heimnetz-Namen den Router).',
  CACHE: 'Dieselbe Frage kam kurz vorher schon – sofort aus dem Speicher beantwortet, ohne Internet.',
  CACHE_STALE: 'Gespeicherte Antwort war gerade abgelaufen: trotzdem sofort geliefert, die frische wird im Hintergrund geholt.',
  RETRIED: 'Die erste Antwort kam nicht rechtzeitig, deshalb wurde noch einmal gefragt.',
  RETRIED_DNSSEC: 'Für die Echtheitsprüfung (DNSSEC) wurde noch einmal gefragt.',
  IN_PROGRESS: 'Die Antwort war noch unterwegs – oder es kam nie eine.',
  SPECIAL_DOMAIN: 'Absichtlich gesperrt, damit Geräte den Pi-hole nicht umgehen (z. B. iCloud Private Relay, verschlüsseltes DNS des Geräts).'
};
const BLOCK_HELP = 'Steht auf einer Sperrliste: Das Gerät bekommt keine Adresse, Werbung oder Tracker werden nicht geladen.';

/* Übersicht „Ergebnis“: Status → verständliche Gruppe + Erklärung */
const RESULT_GROUPS = {
  'Blockiert': BLOCK_HELP,
  'Sofort aus dem Speicher': 'Dieselbe Frage kam kurz vorher schon. Der Pi-hole kannte die Antwort und gab sie sofort zurück – ohne Internet, in unter 1 ms.',
  'Aus dem Speicher, wird erneuert': 'Die gespeicherte Antwort war gerade abgelaufen. Das Gerät bekam sie trotzdem sofort, der Pi-hole holt im Hintergrund die frische.',
  'Im Internet nachgefragt': 'Neue Frage: Der Pi-hole hat verschlüsselt im Internet nachgefragt (meist 20–100 ms). Namen aus dem Heimnetz fragt er beim Router (z. B. FritzBox).',
  'Erneut nachgefragt': 'Die erste Antwort kam nicht rechtzeitig, deshalb wurde noch einmal gefragt.',
  'Antwort steht aus': 'Im Moment der Zählung war die Antwort noch unterwegs – oder es kam nie eine (z. B. Server nicht erreichbar).',
  'Sonstiges': 'Seltene Fälle, z. B. Datenbank kurz belegt.'
};
const resultGroup = k => BLOCKED.has(k) ? 'Blockiert' : ({ CACHE: 'Sofort aus dem Speicher', CACHE_STALE: 'Aus dem Speicher, wird erneuert', FORWARDED: 'Im Internet nachgefragt', RETRIED: 'Erneut nachgefragt', RETRIED_DNSSEC: 'Erneut nachgefragt', IN_PROGRESS: 'Antwort steht aus' }[k] || 'Sonstiges');

/* Übersicht „Wer hat geantwortet?“ */
function upstreamInfo(u) {
  if (u.ip === 'blocklist') return ['Niemand – blockiert', 'Gesperrte Anfragen verlassen dein Netz gar nicht erst.'];
  if (u.ip === 'cache') return ['Pi-hole-Speicher', 'Die Antwort war schon bekannt und kam sofort, ohne Internet.'];
  if (u.port === 5335) return ['Internet über Unbound', 'Verschlüsselt über Quad9 – dein Internetanbieter sieht nicht, was gefragt wurde.'];
  if (/fritz\.box$/i.test(u.name || '')) return ['FritzBox', 'Namen von Geräten im Heimnetz (z. B. „Mac.fritz.box“) kennt nur die FritzBox.'];
  if (/^(192\.168\.|10\.|172\.(1[6-9]|2\d|3[01])\.|f[cd][0-9a-f]{2}:)/i.test(u.ip)) return ['Router', 'Namen von Geräten im Heimnetz kennt nur der Router.'];
  return [u.name || u.ip, ''];
}

/* Übersicht „Abfrage-Arten“ */
const TYPE_INFO = {
  A: ['Adresse (IPv4)', 'Die klassische Adresse eines Servers, z. B. 17.253.144.10.'],
  AAAA: ['Adresse (IPv6)', 'Dasselbe im neuen Format. Geräte fragen meist beides – deshalb sind A und AAAA fast gleich groß.'],
  PTR: ['Name zu einer Adresse', 'Die Rückfrage „Wie heißt das Gerät mit dieser Adresse?“ – kommt meist von Geräten, die sich im Heimnetz gegenseitig suchen.'],
  HTTPS: ['Verbindungs-Infos', 'Wie verbinde ich mich am besten (z. B. schnelleres HTTP/3)? Fragen vor allem Apple-Geräte und Browser.'],
  SVCB: ['Dienst-Infos', 'Ähnlich wie HTTPS, z. B. die Suche nach verschlüsseltem DNS.'],
  TXT: ['Text-Infos', 'Zusatzinfos einer Domain, z. B. zur Prüfung von E-Mail-Absendern.'],
  SRV: ['Dienst-Standort', 'Wo läuft ein bestimmter Dienst (z. B. Chat, Kalender)?'],
  MX: ['Mailserver', 'Welcher Server nimmt E-Mails für diese Domain an?'],
  NS: ['Zuständiger Namensserver', 'Wer verwaltet diese Domain?'],
  SOA: ['Domain-Verwaltung', 'Verwaltungsinfos einer Domain.'],
  DS: ['Echtheitsprüfung', 'Schlüssel für DNSSEC – prüft, dass Antworten nicht gefälscht sind.'],
  DNSKEY: ['Echtheitsprüfung', 'Schlüssel für DNSSEC – prüft, dass Antworten nicht gefälscht sind.'],
  ANY: ['Alles auf einmal', 'Fragt alle Angaben gleichzeitig – selten.'],
  OTHER: ['Sonstige', 'Seltene Arten.']
};

const PALETTE = ['#7cc443', '#ff8fb0', '#d6a5b6', '#4f8f24', '#f2b544', '#b3e086', '#8f0f36', '#fde3ea'];
const FIXED = { 'Blockiert': '#ff3d73', 'Niemand – blockiert': '#ff3d73', 'Sofort aus dem Speicher': '#d6a5b6', 'Pi-hole-Speicher': '#d6a5b6', 'Aus dem Speicher, wird erneuert': '#b07a8e', 'Im Internet nachgefragt': '#7cc443', 'Internet über Unbound': '#7cc443', 'FritzBox': '#f2b544', 'Router': '#f2b544', 'Antwort steht aus': '#f2b544', 'Erneut nachgefragt': '#8f0f36', 'Sonstiges': '#6b3a4b', 'Andere': '#6b3a4b' };

/* ---------- API ---------- */
let SID = null;
try { SID = sessionStorage.getItem('sid'); } catch { }

async function api(path, opts = {}) {
  const headers = { ...(opts.body ? { 'Content-Type': 'application/json' } : {}), ...(SID ? { 'X-FTL-SID': SID } : {}) };
  const res = await fetch('/api/' + path, { method: opts.method || 'GET', headers, body: opts.body ? JSON.stringify(opts.body) : undefined, credentials: 'omit' });
  if (res.status === 401) { showLogin(); throw new Error('Nicht angemeldet'); }
  if (opts.raw) return res;
  const txt = await res.text();
  let data = {};
  try { data = txt ? JSON.parse(txt) : {}; } catch { data = { text: txt }; }
  if (!res.ok) throw new Error(data?.error?.message ? data.error.message + (data.error.hint ? ' – ' + data.error.hint : '') : 'Fehler ' + res.status);
  return data;
}
const enc = encodeURIComponent;

/* ---------- UI helpers ---------- */
let toastT;
function toast(msg, bad = false) {
  const t = $('#toast'); t.textContent = msg; t.className = 'toast' + (bad ? ' bad' : '');
  clearTimeout(toastT); toastT = setTimeout(() => t.classList.add('hidden'), 3200);
}
async function run(fn, okMsg) {
  try { const r = await fn(); if (okMsg) toast(okMsg); return r; }
  catch (e) { if (e.message !== 'Nicht angemeldet') toast(e.message, true); throw e; }
}
function modal(title, bodyHtml, okLabel = 'Speichern') {
  return new Promise(resolve => {
    $('#modalTitle').textContent = title; $('#modalBody').innerHTML = bodyHtml; $('#modalOk').textContent = okLabel;
    const m = $('#modal'); m.classList.remove('hidden');
    const done = v => { m.classList.add('hidden'); $('#modalOk').onclick = $('#modalCancel').onclick = null; document.removeEventListener('keydown', key); resolve(v); };
    const key = e => { if (e.key === 'Escape') done(null); };
    document.addEventListener('keydown', key);
    $('#modalOk').onclick = () => done($('#modalBody'));
    $('#modalCancel').onclick = () => done(null);
    const f = $('#modalBody input, #modalBody textarea'); if (f) f.focus();
  });
}
const confirmBox = (title, text, ok = 'Löschen') => modal(title, `<p>${esc(text)}</p>`, ok).then(Boolean);
const sw = (checked, attrs = '') => `<label class="sw"><input type="checkbox" ${checked ? 'checked' : ''} ${attrs}><span></span></label>`;

function showTip(e, html) { const t = $('#tip'); t.innerHTML = html; t.classList.remove('hidden'); const x = Math.min(e.clientX + 14, innerWidth - t.offsetWidth - 8); t.style.left = x + 'px'; t.style.top = (e.clientY - t.offsetHeight - 10) + 'px'; }
function hideTip() { $('#tip').classList.add('hidden'); }

/* ---------- Charts (SVG, ohne Bibliothek) ---------- */
function barChart(el, rows) {
  const W = 1000, H = 220, pb = 22, pl = 36;
  const max = Math.max(1, ...rows.map(r => r.total));
  const nice = Math.pow(10, Math.floor(Math.log10(max))); const top = Math.ceil(max / nice) * nice;
  const bw = (W - pl) / rows.length;
  let s = `<svg class="chart" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">`;
  for (let i = 0; i <= 4; i++) { const y = (H - pb) * (1 - i / 4); s += `<line x1="${pl}" x2="${W}" y1="${y}" y2="${y}" stroke="var(--line)" stroke-width="1" vector-effect="non-scaling-stroke"/>`; }
  rows.forEach((r, i) => {
    const x = pl + i * bw, sc = (H - pb) / top;
    const hb = r.blocked * sc, ho = (r.total - r.blocked) * sc;
    s += `<g data-i="${i}"><rect x="${x}" y="0" width="${bw}" height="${H - pb}" fill="transparent"/>`;
    s += `<rect x="${x + bw * .12}" y="${H - pb - ho - hb}" width="${bw * .76}" height="${ho}" fill="var(--ok)" opacity=".9"/>`;
    s += `<rect x="${x + bw * .12}" y="${H - pb - hb}" width="${bw * .76}" height="${hb}" fill="var(--block)"/></g>`;
  });
  s += '</svg>';
  const labels = [0, .25, .5, .75, 1].map(f => rows[Math.min(rows.length - 1, Math.floor(f * (rows.length - 1)))]).map(r => r ? hm(r.timestamp) : '');
  el.innerHTML = `<div style="position:relative">${s}<div class="muted small" style="position:absolute;left:0;top:-4px">${fmt(top)}</div><div class="muted small" style="display:flex;justify-content:space-between;padding-left:36px;margin-top:-18px">${labels.map(l => `<span>${l}</span>`).join('')}</div></div>
  <div class="legend"><span><i style="background:var(--ok)"></i>Erlaubt</span><span><i style="background:var(--block)"></i>Blockiert</span></div>`;
  $$('g[data-i]', el).forEach(g => {
    const r = rows[g.dataset.i];
    g.onmousemove = e => showTip(e, `<b>${hm(r.timestamp)} – ${hm(r.timestamp + 600)}</b><br>${fmt(r.total)} Anfragen<br><span style="color:var(--block)">${fmt(r.blocked)} blockiert</span>`);
    g.onmouseleave = hideTip;
  });
}
/* entries: [Name, Anzahl, Erklärung?] */
function donut(el, entries) {
  entries = entries.filter(e => e[1] > 0).sort((a, b) => b[1] - a[1]);
  if (entries.length > 7) { const rest = entries.slice(6).reduce((s, e) => s + e[1], 0); entries = [...entries.slice(0, 6), ['Andere', rest, 'Mehrere seltene Einträge zusammengefasst.']]; }
  const tot = entries.reduce((s, e) => s + e[1], 0);
  if (!tot) { el.innerHTML = '<div class="empty">Noch keine Daten</div>'; return; }
  let a = -Math.PI / 2, paths = '', free = 0;
  const cols = entries.map(e => FIXED[e[0]] || PALETTE[free++ % PALETTE.length]);
  entries.forEach((e, i) => {
    const f = e[1] / tot, a2 = a + f * Math.PI * 2 - (f === 1 ? 0.0001 : 0);
    const r = 50, ri = 32, c = 60;
    const p = (ang, rad) => `${c + rad * Math.cos(ang)} ${c + rad * Math.sin(ang)}`;
    const large = a2 - a > Math.PI ? 1 : 0;
    paths += `<path data-i="${i}" d="M${p(a, r)} A${r} ${r} 0 ${large} 1 ${p(a2, r)} L${p(a2, ri)} A${ri} ${ri} 0 ${large} 0 ${p(a, ri)}Z" fill="${cols[i]}"/>`;
    a = a2;
  });
  el.innerHTML = `<div class="donut-wrap"><svg class="donut" viewBox="0 0 120 120">${paths}</svg><div class="donut-legend">${entries.map((e, i) => `<div class="dl-row">
      <div class="dl-head"><span class="dl-name"><i style="background:${cols[i]}"></i>${esc(e[0])}</span><span class="dl-val">${pct(e[1] / tot * 100)} <span class="muted">· ${fmt(e[1])}</span></span></div>
      ${e[2] ? `<div class="dl-desc">${esc(e[2])}</div>` : ''}</div>`).join('')}</div></div>`;
  $$('path[data-i]', el).forEach(p => {
    const e = entries[p.dataset.i];
    p.onmousemove = ev => showTip(ev, `<b>${esc(e[0])}</b><br>${fmt(e[1])} Anfragen (${pct(e[1] / tot * 100)})`);
    p.onmouseleave = hideTip;
  });
}
function topList(el, items, blocked, onClick) {
  if (!items.length) { el.innerHTML = '<div class="empty">Noch keine Daten</div>'; return; }
  const max = Math.max(...items.map(i => i.count));
  el.innerHTML = `<div class="toplist">${items.map((it, i) => `<div class="toprow ${blocked ? 'blk' : ''}"><div class="bar" style="width:${it.count / max * 100}%"></div><span class="name" data-i="${i}" title="${esc(it.title || it.label)}">${esc(it.label)}</span><span class="cnt">${fmt(it.count)}</span></div>`).join('')}</div>`;
  if (onClick) $$('.name', el).forEach(n => n.onclick = () => onClick(items[n.dataset.i]));
}

/* ---------- Blocking-Status ---------- */
let blockTimer;
async function refreshBlocking() {
  const b = await api('dns/blocking');
  const st = $('#blockState'), btn = $('#blockBtn');
  clearInterval(blockTimer);
  if (b.blocking === 'enabled') { st.className = 'pill on'; st.textContent = 'Schutz aktiv'; btn.textContent = 'Pausieren ▾'; btn.dataset.on = '1'; }
  else {
    st.className = 'pill off'; btn.textContent = 'Wieder einschalten'; btn.dataset.on = '0';
    let left = b.timer;
    const upd = () => { st.textContent = left ? `Pausiert (${Math.floor(left / 60)}:${String(Math.floor(left % 60)).padStart(2, '0')})` : 'Pausiert'; };
    upd();
    if (left) blockTimer = setInterval(() => { left--; if (left <= 0) { clearInterval(blockTimer); refreshBlocking(); } else upd(); }, 1000);
  }
}
$('#blockBtn').onclick = async e => {
  e.stopPropagation();
  if ($('#blockBtn').dataset.on === '0') { await run(() => api('dns/blocking', { method: 'POST', body: { blocking: true, timer: null } }), 'Schutz wieder aktiv'); refreshBlocking(); }
  else $('#blockMenu').classList.toggle('hidden');
};
$$('#blockMenu button').forEach(b => b.onclick = async () => {
  $('#blockMenu').classList.add('hidden');
  const t = +b.dataset.t;
  await run(() => api('dns/blocking', { method: 'POST', body: { blocking: false, timer: t || null } }), 'Schutz pausiert');
  refreshBlocking();
});
document.addEventListener('click', () => $('#blockMenu').classList.add('hidden'));

/* ---------- Gruppen-Cache ---------- */
let groupsCache = null;
async function groups(force) { if (!groupsCache || force) groupsCache = (await api('groups')).groups; return groupsCache; }
const groupName = id => (groupsCache || []).find(g => g.id === id)?.name ?? id;
function groupChecks(selected = [0]) { return `<div class="checks">${groupsCache.map(g => `<label><input type="checkbox" name="grp" value="${g.id}" ${selected.includes(g.id) ? 'checked' : ''}>${esc(g.name)}</label>`).join('')}</div>`; }
const readGroups = body => $$('input[name=grp]:checked', body).map(i => +i.value);


/* ---------- Erklärungen je Reiter ---------- */
const HELP = {
  dash: `<div class="why"><b>Wozu?</b> Auf einen Blick sehen, <b>ob der Pi-hole arbeitet</b> und wie viel er dir erspart. Außerdem fallen hier <b>Auffälligkeiten</b> auf: Schickt ein Gerät plötzlich tausende Anfragen (z. B. ein Fernseher, der ständig Nutzungsdaten sendet), steht es oben bei „Aktivste Geräte“.</div>
    <p>Bevor ein Gerät eine Seite öffnet, fragt es: <b>„Welche Adresse hat beispiel.de?“</b> – das ist eine <b>Anfrage</b>. Eine einzige Webseite löst oft 20–100 Anfragen aus (Bilder, Schriften, Werbung, Tracker …).</p>
    <ul>
      <li><b>Anfragen:</b> alle Fragen deiner Geräte in den letzten 24 Stunden.</li>
      <li><b>Blockiert:</b> so oft wurde Werbung oder ein Tracker verhindert. <b>Anteil blockiert</b> liegt normalerweise bei 10–30 %.</li>
      <li><b>Domains auf Sperrlisten:</b> so viele bekannte Werbe-/Tracking-Adressen kennt der Pi-hole.</li>
      <li><b>Zeitverlauf:</b> jeder Balken sind 10 Minuten – <span style="color:var(--ok)">grün</span> erlaubt, <span style="color:var(--block)">rot</span> blockiert. Mit der Maus drüberfahren zeigt die Zahlen.</li>
      <li><b>Die drei Kreise:</b> unter jedem Eintrag steht, was er bedeutet; dahinter Anteil und Anzahl. Viel <b>„aus dem Speicher“</b> ist gut – das spart Zeit und Internet.</li>
    </ul>
    <p class="tip-line">💡 Klick auf eine Domain oder ein Gerät in den Listen unten zeigt dir die passenden Anfragen.</p>`,
  queries: `<div class="why"><b>Wozu?</b> Vor allem zur <b>Fehlersuche</b>: Geht eine Seite, ein Link oder eine App nicht, siehst du hier, ob der Pi-hole etwas blockiert hat – und gibst es mit einem Klick frei. Außerdem siehst du, <b>was ein Gerät im Hintergrund tut</b>, z. B. mit welchen Hersteller-Servern dein Fernseher spricht.</div>
    <p>Hier steht <b>jede einzelne Anfrage</b>, die neueste oben. So siehst du genau, welches Gerät wann welche Adresse wissen wollte.</p>
    <ul>
      <li><span class="tag ok">Aus dem Internet</span> erlaubt – war neu, die Antwort kam verschlüsselt aus dem Internet (oder vom Router).</li>
      <li><span class="tag cache">Aus dem Speicher</span> erlaubt – dieselbe Frage kam kurz vorher schon, deshalb sofort beantwortet.</li>
      <li><span class="tag block">Sperrliste</span> blockiert – die Adresse steht auf einer Sperrliste, Werbung wird nicht geladen.</li>
      <li><b>Typ:</b> A = IPv4-Adresse, AAAA = IPv6-Adresse, HTTPS = Verbindungsdaten, PTR = Rückfrage „wer ist diese IP?“ (harmlos, macht das Netz selbst).</li>
    </ul>
    <p class="tip-line">💡 <b>Eine Seite oder App geht nicht?</b> Filter auf „Nur blockierte“, nach der Uhrzeit schauen und bei der passenden Domain <b>Erlauben</b> drücken. Mit <b>Sperren</b> verbietest du eine Adresse.</p>`,
  domains: `<div class="why"><b>Wozu?</b> Zum <b>Feinjustieren</b>. Sperrlisten sind nie perfekt: Was du brauchst, aber blockiert wird (Paketverfolgung, Gutschein-Links, eine Shopping-App), <b>erlaubst</b> du hier dauerhaft. Und was auf keiner Liste steht (z. B. TikTok, Glücksspiel-Seiten), kannst du gezielt <b>sperren</b>.</div>
    <p><b>Deine eigenen Regeln.</b> Sie gelten zusätzlich zu den Sperrlisten – und haben Vorrang: Was du hier erlaubst, wird nie blockiert.</p>
    <ul>
      <li><b>Erlauben:</b> Ausnahme für eine Adresse, die eine Sperrliste fälschlich blockiert.</li>
      <li><b>Sperren:</b> eine Adresse zusätzlich verbieten, z. B. eine Seite, die nicht aufgerufen werden soll.</li>
      <li><b>genau:</b> nur exakt diese Adresse (z. B. <span class="mono">ads.example.com</span>).</li>
      <li><b>inkl. Subdomains:</b> die Adresse und alles davor (z. B. <span class="mono">example.com</span> erfasst auch <span class="mono">www.</span>, <span class="mono">ads.</span> …). Meist die beste Wahl.</li>
      <li><b>Regex:</b> Suchmuster für Fortgeschrittene – brauchst du normalerweise nicht.</li>
    </ul>
    <p class="tip-line">💡 Mit dem Schalter kannst du eine Regel kurz ausschalten, ohne sie zu löschen.</p>`,
  lists: `<div class="why"><b>Wozu?</b> Die Listen bestimmen, <b>wie stark gefiltert wird</b>. Statt jede Werbeadresse selbst einzutragen, übernimmst du Listen, die andere täglich pflegen. Zusätzliche Listen lohnen sich für <b>mehr Schutz</b> – z. B. „HaGeZi Bedrohungen“ gegen Betrugs- und Phishing-Seiten – oder wenn noch zu viel Werbung durchkommt.</div>
    <p><b>Sperrlisten</b> sind Listen mit tausenden bekannten Werbe-, Tracking- und Schadseiten-Adressen. Sie werden von Freiwilligen gepflegt; der Pi-hole lädt sie <b>jeden Sonntag automatisch</b> neu.</p>
    <ul>
      <li><b>Neue Liste:</b> Adresse eintragen (oder einen Vorschlag anklicken) → Hinzufügen → <b>Listen aktualisieren</b>. Erst danach wirkt sie.</li>
      <li><b>Mehr Listen = mehr blockiert</b>, aber auch öfter mal eine Seite, die nicht richtig geht.</li>
      <li><b>Empfehlung:</b> Die vorhandene StevenBlack-Liste reicht für den Anfang. Als Zusatz ist <b>HaGeZi Multi</b> gut und ausgewogen.</li>
      <li><b>Erlaubt-Liste:</b> das Gegenteil – eine Liste von Ausnahmen. Brauchst du selten.</li>
    </ul>`,
  clients: `<div class="why"><b>Wozu?</b> Hier siehst du, <b>welche Geräte überhaupt im Netz sind</b> – ein unbekanntes Gerät fällt so schnell auf. Und es ist die <b>Voraussetzung für eigene Regeln</b>: Nur ein eingetragenes Gerät kannst du einer Gruppe zuweisen.</div>
    <p><b>Geräte</b> sind alles, was den Pi-hole fragt: Handy, Laptop, Fernseher, Konsole …</p>
    <ul>
      <li><b>Im Netz gesehen</b> (unten) füllt sich von selbst, sobald die FritzBox den Pi-hole als DNS-Server verteilt.</li>
      <li><b>Eintragen musst du ein Gerät nur</b>, wenn es andere Regeln bekommen soll als der Rest – dann weist du ihm eine Gruppe zu (siehe Reiter <a data-go="groups">Gruppen</a>).</li>
      <li>Am besten über die <b>MAC-Adresse</b> eintragen (Knopf „Eintragen“ macht das automatisch) – die bleibt gleich, die IP kann sich ändern.</li>
      <li>Nicht eingetragene Geräte gehören automatisch zur Gruppe <b>„Default“</b>.</li>
    </ul>`,
  groups: `<div class="why"><b>Wozu?</b> Wenn <b>nicht alle Geräte gleich behandelt</b> werden sollen: ein Kinder-Tablet mit Jugendschutz-Liste, ein Arbeitslaptop ganz ohne Filter, ein Fernseher mit extra strenger Tracking-Sperre oder Gäste, bei denen nichts kaputtgehen soll. Brauchst du keins davon, kannst du Gruppen ignorieren.</div>
    <p><b>Gruppen</b> erlauben unterschiedliche Regeln für unterschiedliche Geräte. Ohne eigene Gruppen gilt für alle Geräte dasselbe – das reicht für die meisten.</p>
    <ul>
      <li><b>Default</b> ist die Standardgruppe: Alle Geräte und alle Sperrlisten gehören automatisch dazu.</li>
      <li><b>Beispiel strenger Fernseher:</b> Gruppe „Fernseher“ anlegen → unter <a data-go="lists">Sperrlisten</a> eine strenge Liste bearbeiten und nur dieser Gruppe geben → unter <a data-go="clients">Geräte</a> den Fernseher eintragen und der Gruppe zuweisen.</li>
      <li><b>Beispiel ohne Filter:</b> Gruppe „Ohne Filter“ anlegen und einem Gerät <i>nur</i> diese Gruppe geben – dann wird bei ihm nichts blockiert.</li>
      <li>Schalter aus = die Regeln dieser Gruppe gelten vorübergehend nicht.</li>
    </ul>`,
  localdns: `<div class="why"><b>Wozu?</b> Damit du Geräte im Heimnetz <b>mit einem Namen statt mit Zahlen</b> erreichst – praktisch für alles mit eigener Weboberfläche: Drucker, Netzwerkspeicher, Kamera, Smart-Home-Zentrale oder den Pi-hole selbst. Lesezeichen funktionieren auch nach einem Gerätetausch weiter – du änderst nur die IP hinter dem Namen. <b>Brauchst du nur, wenn du solche Geräte hast.</b> Namen, die die FritzBox kennt (z. B. <span class="mono">fritz.box</span>), gehen automatisch.</div>
    <p>Hier gibst du Geräten im Heimnetz <b>eigene Namen</b>, damit du dir keine Zahlen merken musst – z. B. <span class="mono">drucker.lan</span> statt <span class="mono">192.168.178.40</span>.</p>
    <ul>
      <li><b>Namen (A-Eintrag):</b> Name → IP-Adresse. Danach kannst du im Browser z. B. <span class="mono">http://nas.lan</span> eingeben.</li>
      <li><b>Weiterleitung (CNAME):</b> ein zweiter Name für einen schon vorhandenen, z. B. <span class="mono">pihole.lan → pi.hole</span>.</li>
      <li>Endung <b>.lan</b> verwenden. Funktioniert nur zu Hause und nur auf Geräten, die den Pi-hole nutzen.</li>
      <li>Das Gerät sollte eine <b>feste IP</b> haben (in der FritzBox „immer die gleiche IPv4-Adresse zuweisen“).</li>
    </ul>`,
  system: `<div class="why"><b>Wozu?</b> Zum <b>Nachsehen, ob der Pi gesund ist</b> (Temperatur, Auslastung, Updates) und ob die <b>Verschlüsselung aktiv</b> ist. Die Aktionen helfen bei Problemen – „DNS neu starten“, wenn etwas hängt – oder wenn du gespeicherte Anfragen löschen möchtest.</div>
    <p>Zustand des Raspberry Pi und grundlegende Einstellungen.</p>
    <ul>
      <li><b>Auslastung:</b> Prozessor und Speicher sind beim Pi-hole fast immer niedrig. <b>Temperatur</b> bis ca. 70 °C ist in Ordnung.</li>
      <li><b>Versionen:</b> Steht dort „verfügbar“, gibt es ein Update – per Terminal: <span class="mono">ssh pihole 'sudo pihole -up'</span>.</li>
      <li><b>Verschlüsseltes DNS:</b> Grün = alle Anfragen ins Internet sind verschlüsselt, dein Internetanbieter sieht nicht, welche Seiten du aufrufst.</li>
      <li><b>Aktionen:</b> „DNS neu starten“ ist harmlos (2 Sekunden Pause) und hilft bei Hängern. „Protokoll leeren“ löscht alle Statistiken und Anfragen – nicht rückgängig zu machen.</li>
    </ul>`,
};
let helpOpen = {};
try { helpOpen = JSON.parse(localStorage.getItem('helpOpen') || '{}'); } catch { }
function renderHelp(name) {
  const el = $('#help'), h = HELP[name];
  if (!h) { el.innerHTML = ''; return; }
  const open = helpOpen[name] !== false;
  el.innerHTML = `<details class="help" ${open ? 'open' : ''}><summary><span class="help-ico">?</span>So funktioniert's<span class="help-hint">${open ? 'zuklappen' : 'aufklappen'}</span></summary><div class="help-body">${h}</div></details>`;
  const d = $('details', el);
  d.addEventListener('toggle', () => { helpOpen[name] = d.open; $('.help-hint', d).textContent = d.open ? 'zuklappen' : 'aufklappen'; try { localStorage.setItem('helpOpen', JSON.stringify(helpOpen)); } catch { } });
  $$('a[data-go]', el).forEach(a => a.onclick = e => { e.preventDefault(); go(a.dataset.go); });
}

/* ---------- Views ---------- */
const views = {};
let refreshT;

views.dash = {
  title: 'Übersicht',
  async render(v) {
    v.innerHTML = `
      <div class="grid kpis">
        <div class="card kpi"><div class="label">Anfragen (24 Std.)</div><div class="val" id="k1">–</div><div class="sub" id="k1s"></div></div>
        <div class="card kpi red"><div class="label">Blockiert</div><div class="val" id="k2">–</div><div class="sub" id="k2s"></div></div>
        <div class="card kpi"><div class="label">Anteil blockiert</div><div class="val" id="k3">–</div><div class="sub" id="k3s"></div></div>
        <div class="card kpi green"><div class="label">Domains auf Sperrlisten</div><div class="val" id="k4">–</div><div class="sub" id="k4s"></div></div>
      </div>
      <div class="card mt"><h2>Anfragen im Zeitverlauf <span class="muted">letzte 24 Stunden</span></h2><p class="hint">Wann wie viel los war – nachts ist es meist ruhig.</p><div id="hist"></div></div>
      <div class="grid three mt">
        <div class="card"><h2>Was wurde gefragt?</h2><p class="hint">Die Art der Anfrage. Fast immer geht es um die Adresse eines Servers.</p><div id="types"></div></div>
        <div class="card"><h2>Wer hat geantwortet?</h2><p class="hint">Woher die Antwort für das Gerät kam.</p><div id="ups"></div></div>
        <div class="card"><h2>Was ist passiert?</h2><p class="hint">Was der Pi-hole mit jeder Anfrage gemacht hat – wie „Wer hat geantwortet?“, nur genauer aufgeschlüsselt.</p><div id="stat"></div></div>
      </div>
      <div class="grid three mt">
        <div class="card"><h2>Häufigste Domains</h2><p class="hint">Die am meisten angefragten erlaubten Adressen.</p><div id="topd"></div></div>
        <div class="card"><h2>Häufigste Blockierte</h2><p class="hint">Diese Werbe-/Tracking-Adressen wurden am öftesten verhindert.</p><div id="topb"></div></div>
        <div class="card"><h2>Aktivste Geräte</h2><p class="hint">Welche Geräte am meisten fragen. Ein Gerät mit mehreren Adressen (Handys wechseln ihre IPv6-Adresse) wird zusammengezählt. Klick zeigt seine Anfragen.</p><div id="topc"></div></div>
      </div>`;
    await this.update();
    refreshT = setInterval(() => this.update().catch(() => { }), 10000);
  },
  async update() {
    const [s, h, td, tb, tc, up] = await Promise.all([api('stats/summary'), api('history'), api('stats/top_domains?count=10'), api('stats/top_domains?blocked=true&count=10'), api('stats/top_clients?count=60'), api('stats/upstreams')]);
    if (!$('#k1')) return;
    $('#k1').textContent = fmt(s.queries.total); $('#k1s').textContent = `${fmt(s.clients.active)} aktive Geräte · ${s.queries.frequency.toLocaleString('de-DE', { maximumFractionDigits: 1 })}/s`;
    $('#k2').textContent = fmt(s.queries.blocked); $('#k2s').textContent = `${fmt(s.queries.unique_domains)} verschiedene Domains`;
    $('#k3').textContent = pct(s.queries.percent_blocked); $('#k3s').textContent = `${fmt(s.queries.cached)} sofort aus dem Speicher beantwortet`;
    $('#k4').textContent = fmt(s.gravity.domains_being_blocked); $('#k4s').textContent = 'aktualisiert vor ' + ago(s.gravity.last_update);
    barChart($('#hist'), h.history);
    donut($('#types'), Object.entries(s.queries.types).map(([k, n]) => { const t = TYPE_INFO[k]; return t ? [k === 'OTHER' ? t[0] : `${k} – ${t[0]}`, n, t[1]] : [k, n]; }));
    const ups = {}; for (const u of up.upstreams) { const [l, d] = upstreamInfo(u); ups[l] = ups[l] || [l, 0, d]; ups[l][1] += u.count; }
    donut($('#ups'), Object.values(ups));
    const grp = {}; for (const [k, n] of Object.entries(s.queries.status)) { const l = resultGroup(k); grp[l] = grp[l] || [l, 0, RESULT_GROUPS[l]]; grp[l][1] += n; }
    donut($('#stat'), Object.values(grp));
    const goQ = q => { qFilter = q; go('queries'); };
    topList($('#topd'), td.domains.map(d => ({ label: d.domain, count: d.count })), false, it => goQ({ domain: it.label }));
    topList($('#topb'), tb.domains.map(d => ({ label: d.domain, count: d.count })), true, it => goQ({ domain: it.label }));
    // Gleicher Name = gleiches Gerät (Handys nutzen mehrere, wechselnde IPv6-Adressen)
    const byDev = new Map();
    for (const c of tc.clients) {
      const key = c.name || c.ip, g = byDev.get(key) || { name: c.name, ips: [], count: 0 };
      g.ips.push(c.ip); g.count += c.count; byDev.set(key, g);
    }
    const devs = [...byDev.values()].sort((a, b) => b.count - a.count).slice(0, 10);
    topList($('#topc'), devs.map(g => {
      const short = g.name ? g.name.replace(/\.(fritz\.box|lan|local)$/i, '') : '';
      const label = !g.name ? g.ips[0] : g.ips.length > 1 ? `${short} (${g.ips.length} Adressen)` : `${short} (${g.ips[0]})`;
      return { label, title: (g.name ? g.name + '\n' : '') + g.ips.join('\n'), client: g.name || g.ips[0], count: g.count };
    }), false, it => goQ({ client: it.client }));
  }
};

let qFilter = {};
views.queries = {
  title: 'Abfragen',
  async render(v) {
    v.innerHTML = `<div class="card">
      <div class="toolbar">
        <input type="search" id="qDom" placeholder="Domain suchen (z. B. google)" value="${esc(qFilter.domain || '')}">
        <input type="search" id="qCli" placeholder="Gerät / IP" value="${esc(qFilter.client || '')}" style="max-width:180px">
        <select id="qStat"><option value="">Alle</option><option value="blocked">Nur blockierte</option><option value="allowed">Nur erlaubte</option></select>
        <select id="qLen"><option>100</option><option selected>250</option><option>1000</option></select>
        <button class="btn" id="qGo">Aktualisieren</button>
        <label class="small muted" style="display:flex;gap:6px;align-items:center">${sw(false, 'id="qLive"')} Live</label>
      </div>
      <div class="table-wrap"><table><thead><tr><th>Zeit</th><th>Typ</th><th>Domain</th><th>Gerät</th><th>Status</th><th>Antwort</th><th></th></tr></thead><tbody id="qBody"><tr><td colspan="7" class="empty">Lade …</td></tr></tbody></table></div>
      <div class="muted small" id="qInfo" style="margin-top:10px"></div></div>`;
    if (qFilter.status) $('#qStat').value = qFilter.status;
    const load = () => this.load().catch(() => { });
    $('#qGo').onclick = load; $('#qStat').onchange = load; $('#qLen').onchange = load;
    let deb; [$('#qDom'), $('#qCli')].forEach(i => i.oninput = () => { clearTimeout(deb); deb = setTimeout(load, 350); });
    $('#qLive').onchange = e => { clearInterval(refreshT); if (e.target.checked) refreshT = setInterval(load, 3000); };
    await load();
  },
  async load() {
    const dom = $('#qDom').value.trim(), cli = $('#qCli').value.trim(), st = $('#qStat').value;
    qFilter = { domain: dom, client: cli, status: st };
    const p = new URLSearchParams({ length: $('#qLen').value });
    if (dom) p.set('domain', dom.includes('*') ? dom : `*${dom}*`);
    if (cli) p.set(/^[\d.:a-f]+$/i.test(cli) ? 'client_ip' : 'client_name', cli.includes('*') ? cli : `*${cli}*`);
    const d = await api('queries?' + p);
    let rows = d.queries;
    if (st === 'blocked') rows = rows.filter(q => BLOCKED.has(q.status)); else if (st === 'allowed') rows = rows.filter(q => !BLOCKED.has(q.status));
    if (!$('#qBody')) return;
    $('#qBody').innerHTML = rows.length ? rows.map((q, i) => {
      const b = BLOCKED.has(q.status), cls = b ? 'block' : (q.status.startsWith('CACHE') ? 'cache' : 'ok');
      return `<tr><td class="mono">${tstr(q.time)}</td><td><span class="tag">${esc(q.type)}</span></td><td class="dom" title="${esc(q.domain)}">${esc(q.domain)}${q.cname ? `<div class="muted small">↳ ${esc(q.cname)}</div>` : ''}</td>
        <td>${esc(q.client.name || q.client.ip)}${q.client.name ? `<div class="muted small">${esc(q.client.ip)}</div>` : ''}</td>
        <td><span class="tag ${cls}" title="${esc(STATUS_HELP[q.status] || (b ? BLOCK_HELP : ''))}">${esc(STATUS_DE[q.status] || q.status)}</span>${q.dnssec && q.dnssec !== 'UNKNOWN' ? `<div class="muted small">DNSSEC: ${esc(q.dnssec)}</div>` : ''}</td>
        <td class="muted small">${esc(q.reply?.type || '')}${q.reply?.time > 0 ? ` · ${(q.reply.time * 1000).toLocaleString('de-DE', { maximumFractionDigits: 1 })} ms` : ''}</td>
        <td class="actions">${b ? `<button class="btn small" data-a="allow" data-i="${i}">Erlauben</button>` : `<button class="btn small danger" data-a="deny" data-i="${i}">Sperren</button>`}</td></tr>`;
    }).join('') : '<tr><td colspan="7" class="empty">Keine passenden Abfragen</td></tr>';
    $('#qInfo').textContent = `${fmt(rows.length)} angezeigt · ${fmt(d.recordsFiltered)} passend von ${fmt(d.recordsTotal)} insgesamt`;
    $$('#qBody button').forEach(btn => btn.onclick = async () => {
      const q = rows[btn.dataset.i], type = btn.dataset.a;
      await run(() => api(`domains/${type}/exact`, { method: 'POST', body: { domain: q.domain, comment: 'über Abfragen-Liste', enabled: true } }), type === 'allow' ? `${q.domain} erlaubt` : `${q.domain} gesperrt`);
    });
  }
};

views.domains = {
  title: 'Domains',
  async render(v) {
    await groups();
    v.innerHTML = `<div class="card"><h2>Domain hinzufügen</h2>
      <div class="toolbar">
        <input class="grow" id="dName" placeholder="z. B. example.com oder Regex wie (\\.|^)tiktok\\.com$">
        <select id="dType"><option value="deny/exact">Sperren (genau)</option><option value="allow/exact">Erlauben (genau)</option><option value="deny/regex">Sperren (Regex)</option><option value="allow/regex">Erlauben (Regex)</option><option value="deny/wild">Sperren inkl. Subdomains</option><option value="allow/wild">Erlauben inkl. Subdomains</option></select>
        <input id="dCom" placeholder="Kommentar (optional)" style="max-width:220px">
        <button class="btn primary" id="dAdd">Hinzufügen</button>
      </div></div>
      <div class="card mt"><div class="toolbar"><input type="search" id="dSearch" placeholder="Suchen …"><select id="dFilter"><option value="">Alle</option><option value="allow">Erlaubt</option><option value="deny">Gesperrt</option></select></div>
      <div class="table-wrap"><table><thead><tr><th>Domain</th><th>Art</th><th>Gruppen</th><th>Kommentar</th><th>Aktiv</th><th></th></tr></thead><tbody id="dBody"></tbody></table></div></div>`;
    $('#dAdd').onclick = async () => {
      let name = $('#dName').value.trim(); if (!name) return;
      let [type, kind] = $('#dType').value.split('/');
      if (kind === 'wild') { kind = 'regex'; name = '(\\.|^)' + name.replace(/^\*\.?/, '').replace(/\./g, '\\.') + '$'; }
      await run(() => api(`domains/${type}/${kind}`, { method: 'POST', body: { domain: name, comment: $('#dCom').value.trim() || null, enabled: true } }), 'Hinzugefügt');
      $('#dName').value = ''; $('#dCom').value = ''; this.load();
    };
    $('#dName').onkeydown = e => { if (e.key === 'Enter') $('#dAdd').click(); };
    $('#dSearch').oninput = () => this.draw(); $('#dFilter').onchange = () => this.draw();
    await this.load();
  },
  async load() { this.rows = (await api('domains')).domains; this.draw(); },
  draw() {
    const q = $('#dSearch').value.toLowerCase(), f = $('#dFilter').value;
    const rows = this.rows.filter(d => (!f || d.type === f) && (!q || d.domain.toLowerCase().includes(q) || (d.comment || '').toLowerCase().includes(q)));
    $('#dBody').innerHTML = rows.length ? rows.map(d => `<tr data-id="${d.id}"><td class="dom mono" title="${esc(d.domain)}">${esc(d.domain)}</td>
      <td><span class="tag ${d.type === 'deny' ? 'block' : 'ok'}">${d.type === 'deny' ? 'Gesperrt' : 'Erlaubt'}${d.kind === 'regex' ? ' · Regex' : ''}</span></td>
      <td class="small">${d.groups.map(g => esc(groupName(g))).join(', ')}</td><td class="muted small">${esc(d.comment || '')}</td>
      <td>${sw(d.enabled, 'data-a="toggle"')}</td><td class="actions"><button class="btn small ghost" data-a="edit">Bearbeiten</button><button class="btn small danger" data-a="del">Löschen</button></td></tr>`).join('')
      : '<tr><td colspan="6" class="empty">Noch keine eigenen Einträge. Tipp: In der Abfragen-Liste kannst du Domains mit einem Klick erlauben oder sperren.</td></tr>';
    $$('#dBody tr[data-id]').forEach(tr => {
      const d = this.rows.find(x => x.id === +tr.dataset.id);
      const url = `domains/${d.type}/${d.kind}/${enc(d.domain)}`;
      const put = body => api(url, { method: 'PUT', body: { type: d.type, kind: d.kind, comment: d.comment, groups: d.groups, enabled: d.enabled, ...body } });
      $('[data-a=toggle]', tr).onchange = e => run(() => put({ enabled: e.target.checked }), e.target.checked ? 'Aktiviert' : 'Deaktiviert').then(() => this.load());
      $('[data-a=del]', tr).onclick = async () => { if (await confirmBox('Eintrag löschen?', d.domain)) { await run(() => api(url, { method: 'DELETE' }), 'Gelöscht'); this.load(); } };
      $('[data-a=edit]', tr).onclick = async () => {
        const b = await modal('Eintrag bearbeiten', `<p class="mono">${esc(d.domain)}</p><div class="form-row"><label>Art</label><select id="mType"><option value="deny" ${d.type === 'deny' ? 'selected' : ''}>Sperren</option><option value="allow" ${d.type === 'allow' ? 'selected' : ''}>Erlauben</option></select></div>
          <div class="form-row"><label>Kommentar</label><input id="mCom" value="${esc(d.comment || '')}"></div><div class="form-row"><label>Gruppen</label>${groupChecks(d.groups)}</div>`);
        if (!b) return;
        const nt = $('#mType', b).value;
        const com = $('#mCom', b).value.trim() || null, grp = readGroups(b);
        if (nt === d.type) await run(() => put({ comment: com, groups: grp }), 'Gespeichert');
        else await run(async () => {
          // Pi-hole kann die Art nicht per PUT ändern: neu anlegen, dann alten Eintrag löschen
          await api(`domains/${nt}/${d.kind}`, { method: 'POST', body: { domain: d.domain, comment: com, groups: grp, enabled: d.enabled } });
          await api(url, { method: 'DELETE' });
        }, nt === 'allow' ? 'Jetzt erlaubt' : 'Jetzt gesperrt');
        this.load();
      };
    });
  }
};

views.lists = {
  title: 'Sperrlisten',
  async render(v) {
    await groups();
    v.innerHTML = `<div class="card"><h2>Liste hinzufügen</h2>
      <div class="toolbar"><input class="grow" id="lUrl" placeholder="https://… (Adresse einer Sperrliste)">
      <select id="lType"><option value="block">Sperrliste</option><option value="allow">Erlaubt-Liste</option></select>
      <input id="lCom" placeholder="Kommentar" style="max-width:200px"><button class="btn primary" id="lAdd">Hinzufügen</button></div>
      <p class="muted small" style="margin:0">Bekannte Listen: <a data-u="https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/multi.txt">HaGeZi Multi</a> · <a data-u="https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt">HaGeZi Pro</a> · <a data-u="https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.txt">HaGeZi Bedrohungen</a> · <a data-u="https://v.firebog.net/hosts/Easyprivacy.txt">EasyPrivacy</a> — nach dem Hinzufügen „Listen aktualisieren“ drücken.</p></div>
      <div class="card mt"><h2>Eingetragene Listen <button class="btn primary small" id="gUpd">Listen aktualisieren</button></h2>
      <div class="table-wrap"><table><thead><tr><th>Adresse</th><th>Art</th><th>Domains</th><th>Stand</th><th>Gruppen</th><th>Aktiv</th><th></th></tr></thead><tbody id="lBody"></tbody></table></div>
      <pre class="log hidden mt" id="gLog"></pre></div>`;
    $$('a[data-u]', v).forEach(a => a.onclick = () => { $('#lUrl').value = a.dataset.u; $('#lCom').value = a.textContent; });
    $('#lAdd').onclick = async () => {
      const u = $('#lUrl').value.trim(); if (!u) return;
      await run(() => api('lists?type=' + $('#lType').value, { method: 'POST', body: { address: u, comment: $('#lCom').value.trim() || null, enabled: true } }), 'Liste hinzugefügt – jetzt „Listen aktualisieren“');
      $('#lUrl').value = $('#lCom').value = ''; this.load();
    };
    $('#gUpd').onclick = () => this.gravity();
    await this.load();
  },
  async load() {
    this.rows = (await api('lists')).lists;
    const stat = { 1: ['ok', 'Aktuell'], 2: ['ok', 'Unverändert'], 3: ['block', 'Fehler, alte Kopie'], 4: ['block', 'Fehler'] };
    $('#lBody').innerHTML = this.rows.length ? this.rows.map(l => `<tr data-id="${l.id}"><td class="dom" title="${esc(l.address)}"><span class="mono">${esc(l.address)}</span>${l.comment ? `<div class="muted small">${esc(l.comment)}</div>` : ''}</td>
      <td><span class="tag ${l.type === 'block' ? 'block' : 'ok'}">${l.type === 'block' ? 'Sperren' : 'Erlauben'}</span></td>
      <td>${fmt(l.number)}${l.invalid_domains ? `<div class="muted small">${fmt(l.invalid_domains)} ungültig</div>` : ''}</td>
      <td class="small">${l.date_updated ? 'vor ' + ago(l.date_updated) : '–'}${stat[l.status] ? `<div><span class="tag ${stat[l.status][0]}">${stat[l.status][1]}</span></div>` : ''}</td>
      <td class="small">${l.groups.map(g => esc(groupName(g))).join(', ')}</td><td>${sw(l.enabled, 'data-a="toggle"')}</td>
      <td class="actions"><button class="btn small ghost" data-a="edit">Bearbeiten</button><button class="btn small danger" data-a="del">Löschen</button></td></tr>`).join('') : '<tr><td colspan="7" class="empty">Keine Listen</td></tr>';
    $$('#lBody tr[data-id]').forEach(tr => {
      const l = this.rows.find(x => x.id === +tr.dataset.id);
      const url = `lists/${enc(l.address)}?type=${l.type}`;
      const put = body => api(url, { method: 'PUT', body: { type: l.type, comment: l.comment, groups: l.groups, enabled: l.enabled, ...body } });
      $('[data-a=toggle]', tr).onchange = e => run(() => put({ enabled: e.target.checked }), 'Gespeichert – Listen aktualisieren nicht vergessen').then(() => this.load());
      $('[data-a=del]', tr).onclick = async () => { if (await confirmBox('Liste entfernen?', l.address)) { await run(() => api(url, { method: 'DELETE' }), 'Entfernt'); this.load(); } };
      $('[data-a=edit]', tr).onclick = async () => {
        const b = await modal('Liste bearbeiten', `<p class="mono small" style="overflow-wrap:anywhere">${esc(l.address)}</p><div class="form-row"><label>Kommentar</label><input id="mCom" value="${esc(l.comment || '')}"></div><div class="form-row"><label>Gruppen</label>${groupChecks(l.groups)}</div>`);
        if (b) { await run(() => put({ comment: $('#mCom', b).value.trim() || null, groups: readGroups(b) }), 'Gespeichert'); this.load(); }
      };
    });
  },
  async gravity() {
    const log = $('#gLog'), btn = $('#gUpd'); log.classList.remove('hidden'); log.textContent = ''; btn.disabled = true; btn.textContent = 'Aktualisiere …';
    try {
      const res = await api('action/gravity', { method: 'POST', raw: true });
      const rd = res.body.getReader(), dec = new TextDecoder();
      for (; ;) { const { done, value } = await rd.read(); if (done) break; log.textContent += dec.decode(value).replace(/\x1b\[[0-9;]*[A-Za-z]/g, '').replace(/\r/g, ''); log.scrollTop = log.scrollHeight; }
      toast('Listen aktualisiert'); this.load();
    } catch (e) { toast(e.message, true); }
    btn.disabled = false; btn.textContent = 'Listen aktualisieren';
  }
};

views.clients = {
  title: 'Geräte',
  async render(v) {
    await groups();
    v.innerHTML = `<div class="card"><h2>Gerät hinzufügen</h2><div class="toolbar"><input class="grow" id="cId" list="cSug" placeholder="IP, MAC, Hostname oder Netz (z. B. 192.168.178.0/24)"><datalist id="cSug"></datalist>
      <input id="cCom" placeholder="Name / Kommentar" style="max-width:220px"><button class="btn primary" id="cAdd">Hinzufügen</button></div></div>
      <div class="card mt"><h2>Eingetragene Geräte</h2><div class="table-wrap"><table><thead><tr><th>Gerät</th><th>Kommentar</th><th>Gruppen</th><th></th></tr></thead><tbody id="cBody"></tbody></table></div></div>
      <div class="card mt"><h2>Im Netz gesehen</h2><div class="table-wrap"><table><thead><tr><th>Name</th><th>IP</th><th>MAC / Hersteller</th><th>Anfragen</th><th>Zuletzt</th><th></th></tr></thead><tbody id="nBody"></tbody></table></div></div>`;
    api('clients/_suggestions').then(s => { $('#cSug').innerHTML = (s.clients || []).map(c => `<option value="${esc(c.hwaddr || c.addresses?.split(',')[0] || '')}">${esc([c.names, c.addresses, c.macVendor].filter(Boolean).join(' · '))}</option>`).join(''); }).catch(() => { });
    $('#cAdd').onclick = () => this.add($('#cId').value.trim(), $('#cCom').value.trim());
    await this.load();
  },
  async add(id, com) {
    if (!id) return;
    await run(() => api('clients', { method: 'POST', body: { client: id, comment: com || null, groups: [0] } }), 'Gerät hinzugefügt');
    $('#cId').value = $('#cCom').value = ''; this.load();
  },
  async load() {
    const [c, n] = await Promise.all([api('clients'), api('network/devices?max_devices=100&max_addresses=3')]);
    this.rows = c.clients;
    $('#cBody').innerHTML = this.rows.length ? this.rows.map(x => `<tr data-id="${x.id}"><td class="mono">${esc(x.client)}${x.name ? `<div class="muted small">${esc(x.name)}</div>` : ''}</td><td>${esc(x.comment || '')}</td>
      <td class="small">${x.groups.map(g => esc(groupName(g))).join(', ')}</td><td class="actions"><button class="btn small ghost" data-a="edit">Gruppen</button><button class="btn small danger" data-a="del">Löschen</button></td></tr>`).join('') : '<tr><td colspan="4" class="empty">Noch keine Geräte eingetragen</td></tr>';
    $$('#cBody tr[data-id]').forEach(tr => {
      const x = this.rows.find(r => r.id === +tr.dataset.id), url = 'clients/' + enc(x.client);
      $('[data-a=del]', tr).onclick = async () => { if (await confirmBox('Gerät entfernen?', x.client)) { await run(() => api(url, { method: 'DELETE' }), 'Entfernt'); this.load(); } };
      $('[data-a=edit]', tr).onclick = async () => {
        const b = await modal('Gerät bearbeiten', `<p class="mono">${esc(x.client)}</p><div class="form-row"><label>Kommentar</label><input id="mCom" value="${esc(x.comment || '')}"></div><div class="form-row"><label>Gruppen</label>${groupChecks(x.groups)}</div>`);
        if (b) { await run(() => api(url, { method: 'PUT', body: { comment: $('#mCom', b).value.trim() || null, groups: readGroups(b) } }), 'Gespeichert'); this.load(); }
      };
    });
    const devs = (n.devices || []).filter(d => d.numQueries > 0 || d.ips?.length).sort((a, b) => b.lastQuery - a.lastQuery);
    $('#nBody').innerHTML = devs.length ? devs.map((d, i) => { const ip = d.ips?.[0]; return `<tr><td>${esc(ip?.name || '–')}</td><td class="mono">${(d.ips || []).map(x => esc(x.ip)).join('<br>')}</td>
      <td class="small mono">${esc(d.hwaddr)}<div class="muted">${esc(d.macVendor || '')}</div></td><td>${fmt(d.numQueries)}</td><td class="small">${d.lastQuery ? 'vor ' + ago(d.lastQuery) : '–'}</td>
      <td class="actions"><button class="btn small" data-i="${i}">Eintragen</button></td></tr>`; }).join('') : '<tr><td colspan="6" class="empty">Noch keine Geräte gesehen – sobald die FritzBox den Pi als DNS verteilt, erscheinen sie hier.</td></tr>';
    $$('#nBody button').forEach(b => b.onclick = () => { const d = devs[b.dataset.i]; const id = d.hwaddr?.startsWith('ip-') ? d.ips?.[0]?.ip : d.hwaddr; this.add(id, d.ips?.[0]?.name || d.macVendor || ''); });
  }
};

views.groups = {
  title: 'Gruppen',
  async render(v) {
    v.innerHTML = `<div class="card"><h2>Gruppe anlegen</h2><div class="toolbar"><input class="grow" id="gName" placeholder="Name, z. B. Fernseher"><input id="gCom" placeholder="Kommentar" style="max-width:240px"><button class="btn primary" id="gAdd">Anlegen</button></div></div>
      <div class="card mt"><div class="table-wrap"><table><thead><tr><th>Name</th><th>Kommentar</th><th>Aktiv</th><th></th></tr></thead><tbody id="gBody"></tbody></table></div></div>`;
    $$('a[data-go]', v).forEach(a => a.onclick = () => go(a.dataset.go));
    $('#gAdd').onclick = async () => { const n = $('#gName').value.trim(); if (!n) return; await run(() => api('groups', { method: 'POST', body: { name: n, comment: $('#gCom').value.trim() || null, enabled: true } }), 'Gruppe angelegt'); $('#gName').value = $('#gCom').value = ''; this.load(); };
    await this.load();
  },
  async load() {
    const rows = await groups(true);
    $('#gBody').innerHTML = rows.map(g => `<tr data-id="${g.id}"><td><b>${esc(g.name)}</b></td><td class="muted">${esc(g.comment || '')}</td><td>${sw(g.enabled, 'data-a="toggle"')}</td>
      <td class="actions"><button class="btn small ghost" data-a="edit">Bearbeiten</button>${g.id === 0 ? '' : '<button class="btn small danger" data-a="del">Löschen</button>'}</td></tr>`).join('');
    $$('#gBody tr[data-id]').forEach(tr => {
      const g = rows.find(r => r.id === +tr.dataset.id), url = 'groups/' + enc(g.name);
      const put = body => api(url, { method: 'PUT', body: { name: g.name, comment: g.comment, enabled: g.enabled, ...body } });
      $('[data-a=toggle]', tr).onchange = e => run(() => put({ enabled: e.target.checked }), 'Gespeichert').then(() => this.load());
      const del = $('[data-a=del]', tr); if (del) del.onclick = async () => { if (await confirmBox('Gruppe löschen?', g.name)) { await run(() => api(url, { method: 'DELETE' }), 'Gelöscht'); this.load(); } };
      $('[data-a=edit]', tr).onclick = async () => {
        const b = await modal('Gruppe bearbeiten', `<div class="form-row"><label>Name</label><input id="mName" value="${esc(g.name)}"></div><div class="form-row"><label>Kommentar</label><input id="mCom" value="${esc(g.comment || '')}"></div>`);
        if (b) { await run(() => put({ name: $('#mName', b).value.trim() || g.name, comment: $('#mCom', b).value.trim() || null }), 'Gespeichert'); this.load(); }
      };
    });
  }
};

views.localdns = {
  title: 'Lokales DNS',
  async render(v) {
    v.innerHTML = `<div class="grid two">
        <div class="card"><h2>Namen (A-Einträge)</h2><div class="toolbar"><input class="grow" id="hName" placeholder="Name, z. B. nas.lan"><input id="hIp" placeholder="IP-Adresse" style="max-width:160px"><button class="btn primary" id="hAdd">+</button></div>
          <div class="table-wrap"><table><thead><tr><th>Name</th><th>IP</th><th></th></tr></thead><tbody id="hBody"></tbody></table></div></div>
        <div class="card"><h2>Weiterleitungen (CNAME)</h2><div class="toolbar"><input class="grow" id="cnSrc" placeholder="Alias, z. B. pihole.lan"><input class="grow" id="cnDst" placeholder="Ziel, z. B. pi.hole"><button class="btn primary" id="cnAdd">+</button></div>
          <div class="table-wrap"><table><thead><tr><th>Alias</th><th>Ziel</th><th></th></tr></thead><tbody id="cnBody"></tbody></table></div></div>
      </div>`;
    $('#hAdd').onclick = async () => { const n = $('#hName').value.trim(), ip = $('#hIp').value.trim(); if (!n || !ip) return; await run(() => api('config/dns/hosts/' + enc(`${ip} ${n}`), { method: 'PUT' }), 'Hinzugefügt'); $('#hName').value = $('#hIp').value = ''; this.load(); };
    $('#cnAdd').onclick = async () => { const s = $('#cnSrc').value.trim(), d = $('#cnDst').value.trim(); if (!s || !d) return; await run(() => api('config/dns/cnameRecords/' + enc(`${s},${d}`), { method: 'PUT' }), 'Hinzugefügt'); $('#cnSrc').value = $('#cnDst').value = ''; this.load(); };
    await this.load();
  },
  async load() {
    const [h, c] = await Promise.all([api('config/dns/hosts'), api('config/dns/cnameRecords')]);
    const hosts = h.config.dns.hosts, cn = c.config.dns.cnameRecords;
    $('#hBody').innerHTML = hosts.length ? hosts.map((e, i) => { const [ip, ...names] = e.split(/\s+/); return `<tr><td class="mono">${esc(names.join(' '))}</td><td class="mono">${esc(ip)}</td><td class="actions"><button class="btn small danger" data-i="${i}">Löschen</button></td></tr>`; }).join('') : '<tr><td colspan="3" class="empty">Keine Einträge</td></tr>';
    $('#cnBody').innerHTML = cn.length ? cn.map((e, i) => { const [s, d] = e.split(','); return `<tr><td class="mono">${esc(s)}</td><td class="mono">${esc(d)}</td><td class="actions"><button class="btn small danger" data-i="${i}">Löschen</button></td></tr>`; }).join('') : '<tr><td colspan="3" class="empty">Keine Einträge</td></tr>';
    $$('#hBody button').forEach(b => b.onclick = async () => { await run(() => api('config/dns/hosts/' + enc(hosts[b.dataset.i]), { method: 'DELETE' }), 'Gelöscht'); this.load(); });
    $$('#cnBody button').forEach(b => b.onclick = async () => { await run(() => api('config/dns/cnameRecords/' + enc(cn[b.dataset.i]), { method: 'DELETE' }), 'Gelöscht'); this.load(); });
  }
};

views.system = {
  title: 'System',
  async render(v) {
    v.innerHTML = `<div id="sysMsgs"></div>
      <div class="grid three">
        <div class="card"><h2>Raspberry Pi</h2><dl class="kv" id="sysHost"></dl></div>
        <div class="card"><h2>Auslastung</h2><div id="sysLoad"></div></div>
        <div class="card"><h2>Versionen</h2><dl class="kv" id="sysVer"></dl></div>
      </div>
      <div class="grid two mt">
        <div class="card"><h2>Verschlüsseltes DNS</h2><div id="sysDns"></div></div>
        <div class="card"><h2>Einstellungen</h2><div id="sysSet"></div></div>
      </div>
      <div class="card mt"><h2>Aktionen</h2><div class="toolbar" style="margin:0">
        <button class="btn" data-act="restartdns">DNS neu starten</button>
        <button class="btn" data-act="flush/logs">Abfrage-Protokoll leeren</button>
        <button class="btn" data-act="flush/arp">Geräteliste leeren</button>
        <a class="btn" href="/admin/">Original-Oberfläche öffnen</a>
      </div></div>
      <div id="mobileFoot"><button class="btn" id="mTheme">Hell / Dunkel</button><button class="btn" id="mLogout">Abmelden</button></div>`;
    $('#mTheme').onclick = toggleTheme; $('#mLogout').onclick = logout;
    $$('[data-act]', v).forEach(b => b.onclick = async () => {
      if (b.dataset.act !== 'restartdns' && !(await confirmBox(b.textContent + '?', 'Das lässt sich nicht rückgängig machen.', 'Ja, ausführen'))) return;
      await run(() => api('action/' + b.dataset.act, { method: 'POST' }), 'Erledigt');
    });
    await this.update();
    refreshT = setInterval(() => this.update(true).catch(() => { }), 5000);
  },
  async update(quick) {
    const [sys, sen, host] = await Promise.all([api('info/system'), api('info/sensors'), quick ? null : api('info/host')]);
    if (!$('#sysLoad')) return;
    const s = sys.system, ram = s.memory.ram['%used'], cpu = s.cpu.load.percent[0], tmp = sen.sensors.cpu_temp;
    const meter = (label, val, txt, warn, bad) => `<div style="margin-bottom:14px"><div style="display:flex;justify-content:space-between"><span>${label}</span><b>${txt}</b></div><div class="meter ${val >= bad ? 'bad' : val >= warn ? 'warn' : ''}"><div style="width:${Math.min(100, val)}%"></div></div></div>`;
    $('#sysLoad').innerHTML = meter('Prozessor', cpu, pct(cpu), 70, 90) + meter('Arbeitsspeicher', ram, pct(ram), 75, 90) + meter('Temperatur', tmp / 85 * 100, tmp.toLocaleString('de-DE', { maximumFractionDigits: 1 }) + ' °C', 70, 82) + `<div class="muted small">Läuft seit ${dur(s.uptime)}</div>`;
    if (quick) return;
    const h = host.host;
    $('#sysHost').innerHTML = `<dt>Modell</dt><dd>${esc(h.model || h.uname.machine)}</dd><dt>Name</dt><dd>${esc(h.uname.nodename)}</dd><dt>Kernel</dt><dd class="small">${esc(h.uname.release)}</dd><dt>Kerne</dt><dd>${s.cpu.nprocs}</dd>`;
    const [ver, cfg, msgs, ups_] = await Promise.all([api('info/version'), api('config'), api('info/messages'), api('stats/upstreams')]);
    const ub = ups_.upstreams.find(u => u.port === 5335);
    const vv = ver.version, upd = k => vv[k].remote?.version && vv[k].remote.version !== vv[k].local.version ? ` <span class="tag block">${esc(vv[k].remote.version)} verfügbar</span>` : ' <span class="tag ok">aktuell</span>';
    $('#sysVer').innerHTML = `<dt>Pi-hole</dt><dd>${esc(vv.core.local.version)}${upd('core')}</dd><dt>FTL</dt><dd>${esc(vv.ftl.local.version)}${upd('ftl')}</dd><dt>Original-Web</dt><dd>${esc(vv.web.local.version)}${upd('web')}</dd>`;
    $('#sysMsgs').innerHTML = (msgs.messages || []).map(m => `<div class="notice">${esc(m.plain || m.html?.replace(/<[^>]+>/g, '') || m.type)}</div>`).join('');
    const c = cfg.config, ups = c.dns.upstreams;
    const enc_ = ups.length && ups.every(u => /^127\.0\.0\.1#5335$/.test(u));
    $('#sysDns').innerHTML = `<div class="notice ${enc_ ? 'ok' : ''}" style="margin-bottom:12px">${enc_ ? '🔒 Alle Anfragen ins Internet laufen über <b>Unbound</b> und sind per <b>DNS-over-TLS</b> verschlüsselt (Quad9, Schweiz). DNSSEC wird von Unbound geprüft.' : '⚠️ Pi-hole fragt nicht ausschließlich über Unbound an – Anfragen sind evtl. unverschlüsselt.'}</div>
      <dl class="kv"><dt>Upstream</dt><dd class="mono">${ups.map(esc).join(', ')}</dd><dt>Anbieter</dt><dd>Quad9 · dns.quad9.net (Port 853)</dd><dt>Weitergeleitet</dt><dd>${fmt(ub?.count)} Anfragen (24 Std.)</dd><dt>Antwortzeit</dt><dd>${ub?.statistics?.response ? (ub.statistics.response * 1000).toLocaleString('de-DE', { maximumFractionDigits: 0 }) + ' ms im Schnitt' : '–'}</dd></dl>`;
    const S = [
      ['dns.queryLogging', 'Abfragen protokollieren', 'Speichert, welches Gerät welche Domain angefragt hat.', 'bool'],
      ['dns.blockESNI', 'Verschlüsseltes SNI blocken', 'Verhindert eine Umgehung über ESNI-Anfragen.', 'bool'],
      ['dns.specialDomains.mozillaCanary', 'Firefox-DoH abschalten', 'Sorgt dafür, dass Firefox nicht am Pi-hole vorbei fragt.', 'bool'],
      ['dns.specialDomains.iCloudPrivateRelay', 'iCloud Privat-Relay blocken', 'Apple-Geräte nutzen dann den Pi-hole statt Apples Relay.', 'bool'],
      ['misc.privacylevel', 'Datenschutz-Stufe', '0 = alles anzeigen · 1 = Domains verbergen · 2 = Domains+Geräte · 3 = anonym', [0, 1, 2, 3]],
      ['dns.blocking.mode', 'Antwort bei Sperre', 'NULL (0.0.0.0) ist empfohlen.', ['NULL', 'IP_NODATA_AAAA', 'IP', 'NXDOMAIN', 'NODATA']],
    ];
    const get = p => p.split('.').reduce((o, k) => o?.[k], c);
    $('#sysSet').innerHTML = S.map(([p, l, d, t], i) => `<div class="setting"><div><div>${l}</div><div class="desc">${d}</div></div>${t === 'bool' ? sw(get(p), `data-i="${i}"`) : `<select data-i="${i}">${t.map(o => `<option ${o == get(p) ? 'selected' : ''}>${o}</option>`).join('')}</select>`}</div>`).join('') + '<p class="muted small">Weitere Einstellungen (DHCP, Ratenbegrenzung, Passwort, 2FA …) in der <a href="/admin/settings/all">Original-Oberfläche</a>.</p>';
    $$('#sysSet [data-i]').forEach(el => el.onchange = async () => {
      const [p, , , t] = S[el.dataset.i]; let val = t === 'bool' ? el.checked : el.value; if (typeof t[0] === 'number') val = +val;
      const obj = p.split('.').reduceRight((acc, k) => ({ [k]: acc }), val);
      await run(() => api('config', { method: 'PATCH', body: { config: obj } }), 'Gespeichert');
    });
  }
};

/* ---------- Navigation ---------- */
function go(name) {
  clearInterval(refreshT); hideTip();
  const view = views[name] || views.dash;
  $$('#nav a').forEach(a => a.classList.toggle('active', a.dataset.view === name));
  $('#viewTitle').textContent = view.title;
  renderHelp(views[name] ? name : 'dash');
  if (location.hash !== '#' + name) history.replaceState(null, '', '#' + name);
  view.render($('#view')).catch(e => { if (e.message !== 'Nicht angemeldet') $('#view').innerHTML = `<div class="card"><p class="err">${esc(e.message)}</p></div>`; });
  scrollTo(0, 0);
}
$$('#nav a').forEach(a => a.onclick = () => { if (a.dataset.view !== 'queries') qFilter = {}; go(a.dataset.view); });

/* ---------- Login / Theme ---------- */
function showLogin() { clearInterval(refreshT); SID = null; try { sessionStorage.removeItem('sid'); } catch { } $('#app').classList.add('hidden'); $('#login').classList.remove('hidden'); $('#loginPw').focus(); }
async function start() {
  $('#login').classList.add('hidden'); $('#app').classList.remove('hidden');
  await refreshBlocking(); await groups(true);
  go(location.hash.slice(1) || 'dash');
}
$('#loginForm').onsubmit = async e => {
  e.preventDefault(); $('#loginErr').textContent = '';
  const body = { password: $('#loginPw').value }; const totp = $('#loginTotp').value.trim(); if (totp) body.totp = +totp;
  try {
    const res = await fetch('/api/auth', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), credentials: 'omit' });
    const d = await res.json();
    if (d.session?.valid && d.session.sid) { SID = d.session.sid; try { sessionStorage.setItem('sid', SID); } catch { } $('#loginPw').value = ''; start(); }
    else if (d.session?.totp && !totp) { $('#loginTotp').classList.remove('hidden'); $('#loginTotp').focus(); $('#loginErr').textContent = 'Bitte 2FA-Code eingeben'; }
    else $('#loginErr').textContent = d.error?.message === 'Too many requests' ? 'Zu viele Versuche – kurz warten' : 'Passwort falsch';
  } catch { $('#loginErr').textContent = 'Pi-hole nicht erreichbar'; }
};
async function logout() { try { await api('auth', { method: 'DELETE' }); } catch { } showLogin(); }
$('#logoutBtn').onclick = logout;
function applyTheme(t) { if (t) document.documentElement.dataset.theme = t; else delete document.documentElement.dataset.theme; }
function toggleTheme() {
  const cur = document.documentElement.dataset.theme || 'dark';
  const nx = cur === 'dark' ? 'light' : 'dark'; applyTheme(nx); try { localStorage.setItem('theme', nx); } catch { }
}
$('#themeBtn').onclick = toggleTheme;
try { applyTheme(localStorage.getItem('theme')); } catch { }

(async () => {
  if (!SID) {
    // Ohne Passwort eingerichtet? Dann direkt rein.
    try { const d = await (await fetch('/api/auth', { credentials: 'omit' })).json(); if (d.session?.valid && !d.session.sid) { start(); return; } } catch { }
    showLogin(); return;
  }
  try { await start(); } catch { showLogin(); }
})();
