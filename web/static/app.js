/* Vigie — dependency-free UI. */
'use strict';
(() => {
  // ------------------------------------------------------------------ utils
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ESC[c]);
  const safeURL = (u) => (/^https?:\/\//i.test(u || '') ? u : '#');
  const SEVS = ['critical', 'high', 'medium', 'low', 'unknown'];
  const debounce = (fn, ms) => { let h; return (...a) => { clearTimeout(h); h = setTimeout(() => fn(...a), ms); }; };
  const fmtNum = (n, d = 1) => (n ? Number(n).toFixed(d) : '—');
  const pct = (n) => (n ? (n * 100 < 1 ? (n * 100).toFixed(2) : (n * 100).toFixed(0)) + '%' : '—');

  // ------------------------------------------------------------------ i18n
  const I18N = {
    en: {
      'nav.board': 'Board', 'nav.sources': 'Sources', 'nav.assets': 'Perimeter', 'nav.wall': 'Wall',
      search: 'Search CVE, vendor, product…  ( / )', all: 'All', critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', unknown: 'Unknown',
      kev: 'KEV', exploited: 'Exploited', perimeter: 'Perimeter', total: 'Active', window: 'Window', sort: 'Sort',
      'sort.score': 'Priority', 'sort.recent': 'Most recent', 'sort.cvss': 'CVSS', 'sort.epss': 'EPSS', 'sort.published': 'Published',
      hideAcked: 'Hide handled', loadMore: 'Load more', nothing: 'Nothing here. Quiet day… or sources still warming up.',
      id: 'ID', vuln: 'Vulnerability', flags: 'Signals', score: 'Score', seen: 'Seen', impacts: 'impacts',
      summary: 'Summary', products: 'Affected products', matches: 'Why it concerns you', sightings: 'Sightings (who reported it first)',
      refs: 'References', published: 'Published', firstSeen: 'First seen', firstBy: 'first reported by', leadTime: 'before official publication',
      ack: 'Mark as handled', unack: 'Reopen', note: 'Note (optional)', handled: 'Handled',
      sources: 'Sources', runNow: 'Run now', lastRun: 'last run', never: 'never', items: 'items', every: 'every', newItems: 'new',
      assets: 'Your perimeter', components: 'components', uploadSBOM: 'Upload SBOM', noAssets: 'No asset configured yet. Declare your products in the configuration (assets:) or upload an SBOM.',
      timeline: 'Activity', topVendors: 'Top vendors', firstReport: 'Fastest sources', live: 'live', offline: 'offline',
      'w.counters': 'Last {0}h', 'w.perimeter': 'Perimeter', impactedAssets: 'assets impacted', vulns: 'vulns', maxScore: 'max score', allClear: 'All clear', allClearN: 'All {0} perimeters clear', 'unit.h': ['hour', 'hours'], 'unit.d': ['day', 'days'], 'unit.w': ['week', 'weeks'], 'w.critical': 'Top priority', 'w.kev': 'Exploited in the wild', 'w.vendors': 'Vendors',
      'w.timeline': 'Activity', 'w.sources': 'Sources health', 'w.firstreport': 'Fastest sources', newAlert: 'New alert', escalated: 'Escalated',
      admin: 'Admin token', adminPrompt: 'Admin token (server.auth.adminToken):', saved: 'Saved', started: 'Started', export: 'Export CSV', feed: 'Atom feed',
      notAffected: 'all clear', score_help: 'Priority score 0-100: CVSS, EPSS, KEV, exploitation, perimeter and freshness.',
    },
    fr: {
      'nav.board': 'Tableau', 'nav.sources': 'Sources', 'nav.assets': 'Périmètre', 'nav.wall': 'Mur',
      search: 'Rechercher CVE, éditeur, produit…  ( / )', all: 'Tout', critical: 'Critique', high: 'Haute', medium: 'Moyenne', low: 'Faible', unknown: 'Inconnue',
      kev: 'KEV', exploited: 'Exploitées', perimeter: 'Périmètre', total: 'Actives', window: 'Fenêtre', sort: 'Tri',
      'sort.score': 'Priorité', 'sort.recent': 'Plus récentes', 'sort.cvss': 'CVSS', 'sort.epss': 'EPSS', 'sort.published': 'Publication',
      hideAcked: 'Masquer traitées', loadMore: 'Voir plus', nothing: 'Rien ici. Journée calme… ou sources en cours de chargement.',
      id: 'ID', vuln: 'Vulnérabilité', flags: 'Signaux', score: 'Score', seen: 'Vu', impacts: 'impacte',
      summary: 'Résumé', products: 'Produits affectés', matches: 'Pourquoi ça vous concerne', sightings: 'Signalements (qui l\'a vue en premier)',
      refs: 'Références', published: 'Publiée', firstSeen: 'Vue la 1re fois', firstBy: 'signalée en premier par', leadTime: 'avant la publication officielle',
      ack: 'Marquer comme traitée', unack: 'Rouvrir', note: 'Note (optionnelle)', handled: 'Traitée',
      sources: 'Sources', runNow: 'Lancer', lastRun: 'dernier passage', never: 'jamais', items: 'éléments', every: 'toutes les', newItems: 'nouvelles',
      assets: 'Votre périmètre', components: 'composants', uploadSBOM: 'Importer un SBOM', noAssets: 'Aucun actif déclaré. Ajoutez vos produits dans la configuration (assets:) ou importez un SBOM.',
      timeline: 'Activité', topVendors: 'Éditeurs', firstReport: 'Sources les plus rapides', live: 'en direct', offline: 'hors ligne',
      'w.counters': 'Dernières {0}h', 'w.perimeter': 'Périmètre', impactedAssets: 'actifs impactés', vulns: 'vulns', maxScore: 'score max', allClear: 'RAS', allClearN: 'Aucun des {0} périmètres impacté', 'unit.h': ['heure', 'heures'], 'unit.d': ['jour', 'jours'], 'unit.w': ['semaine', 'semaines'], 'w.critical': 'Priorités', 'w.kev': 'Exploitées activement', 'w.vendors': 'Éditeurs',
      'w.timeline': 'Activité', 'w.sources': 'Santé des sources', 'w.firstreport': 'Sources les plus rapides', newAlert: 'Nouvelle alerte', escalated: 'Escalade',
      admin: 'Jeton admin', adminPrompt: 'Jeton admin (server.auth.adminToken) :', saved: 'Enregistré', started: 'Lancé', export: 'Export CSV', feed: 'Flux Atom',
      notAffected: 'RAS', score_help: 'Score de priorité 0-100 : CVSS, EPSS, KEV, exploitation, périmètre et fraîcheur.',
    },
  };
  let lang = 'en';
  const t = (k, ...a) => (I18N[lang][k] ?? I18N.en[k] ?? k).replace(/\{(\d)\}/g, (_, i) => a[i]);
  // "30d" -> "30 jours" / "30 days" (config windows: 72h, 30d, 2w).
  const fmtWindow = (w) => {
    const m = /^(\d+)([hdw])$/.exec(w || '');
    if (!m) return w || '';
    const n = +m[1], u = I18N[lang]['unit.' + m[2]] || I18N.en['unit.' + m[2]];
    return `${n} ${u[n === 1 ? 0 : 1]}`;
  };
  const sevLabel = (s) => t(s || 'unknown');
  let rtf;
  const ago = (iso) => {
    if (!iso || iso.startsWith('0001')) return '';
    const s = (new Date(iso) - Date.now()) / 1000;
    const units = [['year', 31536000], ['month', 2592000], ['day', 86400], ['hour', 3600], ['minute', 60]];
    for (const [u, n] of units) if (Math.abs(s) >= n) return rtf.format(Math.round(s / n), u);
    return rtf.format(Math.round(s), 'second');
  };
  const fmtDate = (iso) => (iso && !iso.startsWith('0001') ? new Date(iso).toLocaleString(lang, { dateStyle: 'medium', timeStyle: 'short', timeZone: TZ }) : '—');
  let TZ;

  // ------------------------------------------------------------------ api
  const adminToken = () => localStorage.getItem('vigie.admin') || '';
  async function api(path, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    if (adminToken()) headers.Authorization = 'Bearer ' + adminToken();
    const r = await fetch(path, { credentials: 'same-origin', ...opts, headers });
    if (!r.ok) {
      let msg = r.statusText;
      try { msg = (await r.json()).error || msg; } catch (_) { /* not json */ }
      throw new Error(msg);
    }
    return (r.headers.get('content-type') || '').includes('json') ? r.json() : r.text();
  }
  const toast = (msg) => { const el = $('#toast'); el.textContent = msg; el.hidden = false; clearTimeout(toast.h); toast.h = setTimeout(() => (el.hidden = true), 3500); };

  // ------------------------------------------------------------------ state
  const S = {
    ui: null, admin: false, stats: null, items: [], total: 0, sources: [],
    f: { window: '72h', sev: [], matched: false, kev: false, exploited: false, hideAcked: false, sort: 'score', source: '', vendor: '', asset: '', view: '' },
    wall: location.pathname.replace(/\/$/, '') === '/wall' || location.hash.startsWith('#/wall'),
  };

  const params = (extra = {}) => {
    const f = S.f, p = new URLSearchParams();
    const q = $('#q').value.trim();
    if (q) p.set('q', q);
    if (f.window !== 'all') p.set('since', f.window);
    if (f.sev.length) p.set('severity', f.sev.join(','));
    for (const k of ['matched', 'kev', 'exploited', 'hideAcked']) if (f[k]) p.set(k, '1');
    for (const k of ['source', 'vendor', 'asset', 'sort']) if (f[k]) p.set(k, f[k]);
    for (const [k, v] of Object.entries(extra)) p.set(k, v);
    return p;
  };

  // ------------------------------------------------------------------ fragments
  const sevTag = (s) => `<span class="tag sev c-${esc(s)}">${esc(sevLabel(s))}</span>`;
  const flags = (v) => {
    let h = '';
    for (const m of v.matches || []) h += `<span class="tag asset" title="${esc(m.reason)}">🎯 ${esc(m.asset)}</span>`;
    if (v.kev) h += '<span class="tag kev">KEV</span>';
    else if (v.exploited) h += `<span class="tag exp">${esc(t('exploited'))}</span>`;
    if (v.acked) h += `<span class="tag">✓ ${esc(t('handled'))}</span>`;
    return h;
  };
  const productLine = (v) => {
    const names = [];
    for (const p of v.products || []) {
      const n = [p.vendor, p.product || p.package].filter(Boolean).join(' ');
      if (n && !names.includes(n)) names.push(n);
      if (names.length >= 4) break;
    }
    return names.join(' · ');
  };
  const scoreBar = (v) => `<span class="score c-${esc(v.severity)}" title="${esc(t('score_help'))}"><i style="--w:${Math.min(100, v.score || 0)}%"></i>${Math.round(v.score || 0)}</span>`;
  const rowHTML = (v, fresh) => `
    <div class="row c-${esc(v.severity)} ${v.acked ? 'acked' : ''} ${fresh ? 'new' : ''}" data-id="${esc(v.id)}">
      <span class="sev"></span>
      <span class="id">${esc(v.id)}</span>
      <span class="t"><b>${esc(v.title)}</b><small>${esc(productLine(v) || (v.summary || '').slice(0, 160))}</small></span>
      <span class="flags hide-m">${flags(v)}</span>
      <span class="num hide-m">${fmtNum(v.cvss)}</span>
      <span class="num hide-m hide-s">${pct(v.epss)}</span>
      <span class="hide-s">${scoreBar(v)}</span>
      <span class="when">${esc(ago(v.signalAt && v.signalAt > v.firstSeen ? v.signalAt : v.firstSeen))}</span>
    </div>`;

  // ------------------------------------------------------------------ charts
  function timelineSVG(buckets, h = 120) {
    if (!buckets || !buckets.length) return '';
    const w = 600, n = buckets.length, bw = w / n;
    const max = Math.max(1, ...buckets.map((b) => b.critical + b.high + b.medium + b.low + b.unknown));
    let bars = '';
    buckets.forEach((b, i) => {
      let y = h - 14;
      for (const s of SEVS) {
        const v = b[s]; if (!v) continue;
        const bh = (v / max) * (h - 20);
        y -= bh;
        bars += `<rect x="${(i * bw + 0.5).toFixed(1)}" y="${y.toFixed(1)}" width="${Math.max(1, bw - 1).toFixed(1)}" height="${bh.toFixed(1)}" fill="var(--${s})"><title>${esc(new Date(b.t).toLocaleString(lang))} — ${s}: ${v}</title></rect>`;
      }
    });
    return `<svg class="chart" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">${bars}<text x="0" y="${h - 2}">${esc(new Date(buckets[0].t).toLocaleDateString(lang))}</text><text x="${w}" y="${h - 2}" text-anchor="end">${esc(t('live'))}</text><text x="${w}" y="10" text-anchor="end">${max}</text></svg>`;
  }
  const barsHTML = (kvs, n = 8) => {
    if (!kvs || !kvs.length) return '<div class="muted">—</div>';
    const max = Math.max(...kvs.map((k) => k.count));
    return '<div class="bars">' + kvs.slice(0, n).map((k) => `<div class="b"><span title="${esc(k.key)}">${esc(k.key)}</span><i style="width:${(k.count / max) * 100}%"></i><span>${k.count}</span></div>`).join('') + '</div>';
  };

  // ------------------------------------------------------------------ board
  async function renderBoard() {
    setNav('list');
    const ui = S.ui.ui;
    const app = $('#app');
    const views = [{ name: '', label: t('all') }, ...(ui.views || []).map((v) => ({ name: v.name, label: v.name, filter: v.filter }))];
    app.innerHTML = `
      <section class="kpis" id="kpis"></section>
      <div class="bar">
        <div class="tabs" id="views">${views.map((v) => `<button class="tab ${S.f.view === v.name ? 'on' : ''}" data-view="${esc(v.name)}">${esc(v.label)}</button>`).join('')}</div>
        <span class="spacer"></span>
        <label class="muted">${esc(t('window'))}</label>
        <select id="win">${['24h', '72h', '7d', '30d', '90d', 'all'].map((w) => `<option ${S.f.window === w ? 'selected' : ''} value="${w}">${w === 'all' ? t('all') : w}</option>`).join('')}</select>
        <label class="muted">${esc(t('sort'))}</label>
        <select id="sort">${['score', 'recent', 'cvss', 'epss', 'published'].map((s) => `<option ${S.f.sort === s ? 'selected' : ''} value="${s}">${esc(t('sort.' + s))}</option>`).join('')}</select>
      </div>
      <div class="bar" id="filters">
        ${SEVS.slice(0, 4).map((s) => `<button class="chip ${S.f.sev.includes(s) ? 'on' : ''}" data-sev="${s}">${esc(sevLabel(s))}</button>`).join('')}
        <button class="chip ${S.f.matched ? 'on' : ''}" data-toggle="matched">🎯 ${esc(t('perimeter'))}</button>
        <button class="chip ${S.f.kev ? 'on' : ''}" data-toggle="kev">KEV</button>
        <button class="chip ${S.f.exploited ? 'on' : ''}" data-toggle="exploited">🔥 ${esc(t('exploited'))}</button>
        <button class="chip ${S.f.hideAcked ? 'on' : ''}" data-toggle="hideAcked">${esc(t('hideAcked'))}</button>
        <select id="src"><option value="">${esc(t('sources'))}: ${esc(t('all'))}</option>${S.sources.map((s) => `<option ${S.f.source === s.name ? 'selected' : ''}>${esc(s.name)}</option>`).join('')}</select>
        <input type="text" id="vendor" placeholder="vendor / product" value="${esc(S.f.vendor)}" size="14">
        <span class="spacer"></span>
        <a class="btn" id="csv" href="#">${esc(t('export'))}</a>
        <a class="btn" id="atom" href="#" target="_blank" rel="noopener">${esc(t('feed'))}</a>
      </div>
      <div class="layout">
        <div><div class="list" id="list"></div><div class="more" id="more"></div></div>
        <aside class="side">
          <div class="card"><h3>${esc(t('timeline'))}</h3><div id="tl" style="height:130px"></div></div>
          <div class="card"><h3>${esc(t('topVendors'))}</h3><div id="tv"></div></div>
          <div class="card"><h3>${esc(t('firstReport'))}</h3><div id="fr"></div></div>
        </aside>
      </div>`;
    $('#views').onclick = (e) => {
      const b = e.target.closest('[data-view]'); if (!b) return;
      const v = views.find((x) => x.name === b.dataset.view);
      Object.assign(S.f, { view: v.name, sev: [], matched: false, kev: false, exploited: false, vendor: '', source: '', asset: '' });
      const f = v.filter || {};
      if (f.minSeverity) S.f.sev = SEVS.slice(0, SEVS.indexOf(f.minSeverity) + 1).filter((s) => s !== 'unknown');
      if (f.matchedOnly) S.f.matched = true;
      if (f.kevOnly) S.f.kev = true;
      if (f.exploitedOnly) S.f.exploited = true;
      if (f.vendors && f.vendors.length) S.f.vendor = f.vendors[0];
      if (f.sources && f.sources.length) S.f.source = f.sources[0];
      if (f.assets && f.assets.length) S.f.asset = f.assets[0];
      renderBoard();
    };
    $('#filters').onclick = (e) => {
      const b = e.target.closest('[data-sev],[data-toggle]'); if (!b) return;
      if (b.dataset.sev) { const s = b.dataset.sev; S.f.sev = S.f.sev.includes(s) ? S.f.sev.filter((x) => x !== s) : [...S.f.sev, s]; }
      else S.f[b.dataset.toggle] = !S.f[b.dataset.toggle];
      b.classList.toggle('on');
      loadList();
    };
    $('#win').onchange = (e) => { S.f.window = e.target.value; loadList(); loadStats(); };
    $('#sort').onchange = (e) => { S.f.sort = e.target.value; loadList(); };
    $('#src').onchange = (e) => { S.f.source = e.target.value; loadList(); };
    $('#vendor').oninput = debounce((e) => { S.f.vendor = e.target.value.trim(); loadList(); }, 300);
    $('#list').onclick = (e) => { const r = e.target.closest('.row[data-id]'); if (r) location.hash = '#/vuln/' + encodeURIComponent(r.dataset.id); };
    $('#kpis').onclick = (e) => {
      const k = e.target.closest('[data-k]'); if (!k) return;
      Object.assign(S.f, { sev: [], matched: false, kev: false, exploited: false });
      const key = k.dataset.k;
      if (SEVS.includes(key)) S.f.sev = [key]; else if (key !== 'total') S.f[key] = true;
      renderBoard();
    };
    loadStats();
    loadList();
  }

  async function loadStats() {
    const win = S.f.window === 'all' ? '365d' : S.f.window;
    try { S.stats = await api('/api/v1/stats?window=' + win); } catch (e) { return toast(e.message); }
    const st = S.stats;
    const k = (key, label, n, color) => `<div class="kpi" data-k="${key}" style="--c:${color}"><div class="n">${n}</div><div class="l">${esc(label)}</div></div>`;
    if ($('#kpis')) {
      $('#kpis').innerHTML = k('critical', t('critical'), st.bySeverity.critical, 'var(--critical)') + k('high', t('high'), st.bySeverity.high, 'var(--high)') +
        k('kev', t('kev'), st.kev, 'var(--kev)') + k('exploited', t('exploited'), st.exploited, 'var(--critical)') +
        k('matched', '🎯 ' + t('perimeter'), st.matched, 'var(--accent)') + k('total', t('total'), st.total, 'var(--muted)');
      $('#tl').innerHTML = timelineSVG(st.timeline, 130);
      $('#tv').innerHTML = barsHTML(st.topVendors);
      $('#fr').innerHTML = barsHTML(st.firstReport, 6);
    }
  }

  async function loadList(append = false) {
    const list = $('#list'); if (!list) return;
    const p = params({ limit: 100, offset: append ? S.items.length : 0 });
    const csv = params({ limit: 1000 }); $('#csv').href = '/api/v1/export.csv?' + csv;
    $('#atom').href = '/feed.atom?' + params();
    let res;
    try { res = await api('/api/v1/vulns?' + p); } catch (e) { return toast(e.message); }
    S.items = append ? S.items.concat(res.items) : res.items;
    S.total = res.total;
    const head = `<div class="row head"><span></span><span>${esc(t('id'))}</span><span>${esc(t('vuln'))}</span><span class="hide-m" style="text-align:right">${esc(t('flags'))}</span><span class="num hide-m">CVSS</span><span class="num hide-m hide-s">EPSS</span><span class="hide-s" style="text-align:right">${esc(t('score'))}</span><span class="when">${esc(t('seen'))}</span></div>`;
    list.innerHTML = S.items.length ? head + S.items.map((v) => rowHTML(v)).join('') : `<div class="empty">${esc(t('nothing'))}</div>`;
    $('#more').innerHTML = S.items.length < S.total ? `<button class="btn" id="mb">${esc(t('loadMore'))} (${S.items.length}/${S.total})</button>` : (S.total ? `<span class="muted">${S.total}</span>` : '');
    const mb = $('#mb'); if (mb) mb.onclick = () => loadList(true);
  }

  // ------------------------------------------------------------------ detail
  async function openVuln(id) {
    let v;
    try { v = await api('/api/v1/vulns/' + encodeURIComponent(id)); } catch (e) { toast(e.message); return closeDrawer(); }
    const d = $('#drawer');
    const pub = v.published && !v.published.startsWith('0001') ? new Date(v.published) : null;
    const sources = (v.sources || []).slice().sort((a, b) => new Date(a.seenAt) - new Date(b.seenAt));
    const first = sources[0];
    let lead = '';
    if (first && pub) {
      const diff = (pub - new Date(first.seenAt)) / 3600000;
      if (diff > 1) lead = ` — <b>${diff >= 48 ? Math.round(diff / 24) + 'd' : Math.round(diff) + 'h'}</b> ${esc(t('leadTime'))}`;
    }
    const prods = (v.products || []).slice(0, 40);
    d.innerHTML = `
      <button class="btn close" id="dc">✕</button>
      <div class="flags" style="justify-content:flex-start">${sevTag(v.severity)} ${flags(v)}</div>
      <h1>${esc(v.title)}</h1>
      <div class="mono muted">${esc(v.id)}${(v.aliases || []).length ? ' · ' + v.aliases.map(esc).join(' · ') : ''}</div>
      <h2>${esc(t('score'))}</h2>
      <div class="metrics">
        <div class="metric c-${esc(v.severity)}"><b style="color:var(--c)">${Math.round(v.score || 0)}</b><span>${esc(t('score'))}</span></div>
        <div class="metric"><b>${fmtNum(v.cvss)}</b><span title="${esc(v.cvssVector || '')}">CVSS</span></div>
        <div class="metric"><b>${pct(v.epss)}</b><span>EPSS${v.epssPercentile ? ' · p' + Math.round(v.epssPercentile * 100) : ''}</span></div>
        <div class="metric"><b>${v.kev ? '✔' : '—'}</b><span>CISA KEV</span></div>
        <div class="metric"><b style="font-size:14px">${esc(fmtDate(v.published))}</b><span>${esc(t('published'))}</span></div>
        <div class="metric"><b style="font-size:14px">${esc(fmtDate(v.firstSeen))}</b><span>${esc(t('firstSeen'))}</span></div>
      </div>
      ${(v.matches || []).length ? `<h2>🎯 ${esc(t('matches'))}</h2><table class="t">${v.matches.map((m) => `<tr><td><b>${esc(m.asset)}</b></td><td>${esc(m.component)}</td><td class="why">${esc(m.reason)}</td></tr>`).join('')}</table>` : ''}
      ${v.summary ? `<h2>${esc(t('summary'))}</h2><div class="summary">${esc(v.summary)}</div>` : ''}
      ${prods.length ? `<h2>${esc(t('products'))}</h2><table class="t"><tr><th>Vendor</th><th>Product / package</th><th>Versions</th></tr>${prods.map((p) => `<tr><td>${esc(p.vendor || p.ecosystem || '')}</td><td>${esc(p.product || '')}${p.package && p.package !== p.product ? ' <span class="muted mono">' + esc(p.package) + '</span>' : ''}</td><td class="mono">${esc(p.versions || '')}</td></tr>`).join('')}</table>` : ''}
      <h2>${esc(t('sightings'))}</h2>
      ${first ? `<p class="muted">${esc(t('firstBy'))} <b>${esc(first.source)}</b>${lead}</p>` : ''}
      <ul class="timeline">${sources.map((s, i) => `<li class="${i === 0 ? 'first' : ''}"><b>${esc(s.source)}</b> <span class="muted">${esc(fmtDate(s.seenAt))}</span>${s.url ? ` — <a href="${esc(safeURL(s.url))}" target="_blank" rel="noopener noreferrer">${esc(s.title || s.url)}</a>` : ''}</li>`).join('')}</ul>
      ${(v.tags || []).length ? `<h2>Tags</h2><div class="flags" style="justify-content:flex-start">${v.tags.map((x) => `<span class="tag">${esc(x)}</span>`).join('')}</div>` : ''}
      ${(v.references || []).length ? `<h2>${esc(t('refs'))}</h2><ul class="refs">${v.references.slice(0, 30).map((r) => `<li><a href="${esc(safeURL(r))}" target="_blank" rel="noopener noreferrer">${esc(r)}</a></li>`).join('')}</ul>` : ''}
      <h2>${esc(t('handled'))}</h2>
      ${v.ackNote ? `<p>${esc(v.ackNote)}</p>` : ''}
      <button class="btn ${v.acked ? '' : 'primary'}" id="ackb">${esc(v.acked ? t('unack') : t('ack'))}</button>
    `;
    d.hidden = false; $('#scrim').hidden = false;
    $('#dc').onclick = closeDrawer;
    $('#ackb').onclick = async () => {
      if (!S.admin && !(await askAdmin())) return;
      const note = v.acked ? '' : (prompt(t('note')) ?? null);
      if (note === null) return;
      try { await api('/api/v1/vulns/' + encodeURIComponent(v.id) + '/ack', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ acked: !v.acked, note }) }); openVuln(v.id); loadList(); } catch (e) { toast(e.message); }
    };
  }
  function closeDrawer() {
    $('#drawer').hidden = true; $('#scrim').hidden = true;
    if (location.hash.startsWith('#/vuln/')) history.replaceState(null, '', location.pathname + location.search + (S.lastRoute || '#/'));
  }
  async function askAdmin() {
    const tok = prompt(t('adminPrompt'), adminToken());
    if (tok === null) return false;
    localStorage.setItem('vigie.admin', tok.trim());
    const ui = await api('/api/v1/ui').catch(() => ({}));
    S.admin = !!ui.admin;
    if (!S.admin) toast('403');
    return S.admin;
  }

  // ------------------------------------------------------------------ sources
  async function renderSources() {
    setNav('sources');
    let list;
    try { list = await api('/api/v1/sources'); } catch (e) { return toast(e.message); }
    S.sources = list;
    const cats = {};
    for (const s of list) (cats[s.category || 'custom'] ||= []).push(s);
    $('#app').innerHTML = `<div class="section-title"><h2>${esc(t('sources'))}</h2><span class="muted">${list.filter((s) => s.enabled).length}/${list.length}</span><span class="spacer"></span>${S.admin ? '' : `<button class="btn" id="unlock">🔑 ${esc(t('admin'))}</button>`}</div>` +
      Object.entries(cats).map(([cat, ss]) => `<h3 class="muted" style="text-transform:uppercase;letter-spacing:.08em;font-size:12px">${esc(cat)}</h3><div class="grid" style="margin-bottom:18px">${ss.map((s) => `
        <div class="card">
          <h3><span class="dot ${esc(s.health)}"></span>${esc(s.name)} <span class="tag">${esc(s.type)}</span>${s.running ? ' <span class="tag">⟳</span>' : ''}</h3>
          <div class="meta">${s.url ? `<a href="${esc(safeURL(s.url))}" target="_blank" rel="noopener noreferrer">${esc(s.url.replace(/^https?:\/\//, '').slice(0, 60))}</a>` : 'API'}</div>
          <div class="meta">${esc(t('every'))} ${Math.round(s.interval / 60)} min · ${esc(t('lastRun'))}: ${esc(s.state.lastRun && !s.state.lastRun.startsWith('0001') ? ago(s.state.lastRun) : t('never'))}
            · ${s.state.lastItems} ${esc(t('items'))} · ${s.state.lastNew} ${esc(t('newItems'))} · ${s.state.durationMs} ms</div>
          ${s.state.lastError ? `<div class="err">${esc(s.state.lastError)}</div>` : ''}
          ${s.enabled ? `<div style="margin-top:8px"><button class="btn" data-run="${esc(s.name)}">▶ ${esc(t('runNow'))}</button></div>` : ''}
        </div>`).join('')}</div>`).join('');
    $('#app').onclick = async (e) => {
      if (e.target.id === 'unlock') { if (await askAdmin()) renderSources(); return; }
      const b = e.target.closest('[data-run]'); if (!b) return;
      if (!S.admin && !(await askAdmin())) return;
      try { await api('/api/v1/sources/' + encodeURIComponent(b.dataset.run) + '/run', { method: 'POST' }); toast(t('started') + ': ' + b.dataset.run); b.disabled = true; } catch (err) { toast(err.message); }
    };
  }

  // ------------------------------------------------------------------ assets
  async function renderAssets() {
    setNav('assets');
    let assets, st;
    try { [assets, st] = await Promise.all([api('/api/v1/assets'), api('/api/v1/stats?window=30d')]); } catch (e) { return toast(e.message); }
    const byName = Object.fromEntries((st.assets || []).map((a) => [a.name, a]));
    $('#app').innerHTML = `<div class="section-title"><h2>${esc(t('assets'))}</h2><span class="muted">30d</span><span class="spacer"></span>
        <input type="file" id="sbomf" accept=".json,application/json" hidden><button class="btn" id="sbomb">⇪ ${esc(t('uploadSBOM'))}</button></div>` +
      (assets.length ? `<div class="grid">${assets.map((a) => { const s = byName[a.name] || { status: 'ok', total: 0, critical: 0, high: 0, exploited: 0 }; return `
        <div class="card asset ${esc(s.status)}" data-asset="${esc(a.name)}" style="cursor:pointer">
          <h3>${esc(a.name)} ${a.criticality ? `<span class="tag">${esc(a.criticality)}</span>` : ''}</h3>
          <div class="meta">${esc(a.description || '')}${a.owner ? ' · ' + esc(a.owner) : ''}</div>
          <div style="display:flex;gap:18px;margin-top:8px">
            <div><div class="big">${s.total}</div><div class="meta">${esc(t('total'))}</div></div>
            <div><div class="big" style="color:var(--critical)">${s.critical}</div><div class="meta">${esc(t('critical'))}</div></div>
            <div><div class="big" style="color:var(--high)">${s.high}</div><div class="meta">${esc(t('high'))}</div></div>
            <div><div class="big" style="color:var(--kev)">${s.exploited}</div><div class="meta">${esc(t('exploited'))}</div></div>
          </div>
          <div class="meta" style="margin-top:6px">${a.componentCount} ${esc(t('components'))}</div>
          <div class="comps">${(a.components || []).slice(0, 40).map((c) => `<span class="tag">${esc(c.name || c.product || c.package || c.cpe || c.vendor || (c.keywords || []).join(','))}${c.version ? ' ' + esc(c.version) : ''}</span>`).join('')}</div>
        </div>`; }).join('')}</div>` : `<div class="empty">${esc(t('noAssets'))}</div>`);
    $('#app').onclick = async (e) => {
      if (e.target.id === 'sbomb') { if (!S.admin && !(await askAdmin())) return; $('#sbomf').click(); return; }
      const c = e.target.closest('[data-asset]');
      if (c) { Object.assign(S.f, { asset: c.dataset.asset, matched: false, view: '' }); location.hash = '#/'; }
    };
    $('#sbomf').onchange = async (e) => {
      const file = e.target.files[0]; if (!file) return;
      const name = prompt('Asset name', file.name.replace(/\.(cdx|spdx)?\.?json$/i, ''));
      if (!name) return;
      try { const r = await api('/api/v1/assets/' + encodeURIComponent(name) + '/sbom', { method: 'POST', body: await file.text() }); toast(`${r.components} ${t('components')} → ${name}`); setTimeout(renderAssets, 1500); } catch (err) { toast(err.message); }
    };
  }

  // ------------------------------------------------------------------ wall
  const WALL_SIZES = { counters: '2x1', perimeter: '2x1', critical: '2x2', kev: '1x2', vendors: '1x1', timeline: '1x1', sources: '2x1', firstreport: '2x1' };
  let wallTimers = [];
  async function renderWall() {
    document.body.classList.add('wall');
    const w = S.ui.ui.wall;
    const hours = w.hoursWindow || 72;
    const cols = w.columns || 4;
    const specs = (w.widgets || []).map((s) => { const [name, size] = s.split(':'); const [cw, ch] = (size || WALL_SIZES[name] || '1x1').split('x').map(Number); return { name, cw: Math.min(cw || 1, cols), ch: ch || 1 }; });
    const cells = specs.reduce((a, s) => a + s.cw * s.ch, 0);
    const rows = Math.max(1, Math.ceil(cells / cols));
    const minSev = w.minSeverity || 'high';
    const q = (extra) => new URLSearchParams({ since: hours + 'h', hideAcked: '1', ...extra });
    const pw = w.perimeterWindow || '30d';
    const wantPerim = w.perimeterTicker !== false || specs.some((s) => s.name === 'perimeter');
    let stats, top, kev, srcs, perim = null;
    try {
      [stats, top, kev, srcs, perim] = await Promise.all([
        api('/api/v1/stats?window=' + hours + 'h'),
        api('/api/v1/vulns?' + q({ minSeverity: minSev, sort: 'score', limit: 60 })),
        api('/api/v1/vulns?' + q({ exploited: '1', sort: 'recent', limit: 30 })),
        api('/api/v1/sources'),
        // Same data as the Perimeter page cards: asset details, counts over
        // perimeterWindow and the top vulnerabilities of each asset.
        wantPerim ? Promise.all([
          api('/api/v1/assets'),
          api('/api/v1/stats?window=' + pw),
          api('/api/v1/vulns?' + new URLSearchParams({ matched: '1', since: pw, sort: 'score', limit: 300 })),
        ]) : null,
      ]);
    } catch (e) { $('#app').innerHTML = `<div class="empty">${esc(e.message)}</div>`; return; }
    const ui = S.ui.ui;
    const item = (v) => {
      const fresh = Date.now() - new Date(v.signalAt > v.firstSeen ? v.signalAt : v.firstSeen) < 3600e3;
      return `<div class="wi c-${esc(v.severity)} ${fresh ? 'fresh' : ''}"><span class="s"></span><div class="x"><b>${esc(v.id)}</b> <small>${esc(productLine(v))}</small><div>${esc(v.title)}</div></div><div class="r"><span class="sc" style="color:var(--c)">${Math.round(v.score)}</span><span class="meta"><span class="flags">${flags(v)}</span><small class="muted">${esc(ago(v.signalAt > v.firstSeen ? v.signalAt : v.firstSeen))}</small></span></div></div>`;
    };
    const W = {
      counters: () => `<div class="wc">${['critical', 'high', 'medium'].map((s) => `<div class="c-${s}"><b style="color:var(--c)">${stats.bySeverity[s]}</b><span>${esc(t(s))}</span></div>`).join('')}<div style="--c:var(--kev)"><b style="color:var(--kev)">${stats.kev}</b><span>KEV</span></div><div style="--c:var(--critical)"><b>${stats.exploited}</b><span>${esc(t('exploited'))}</span></div><div style="--c:var(--accent)"><b style="color:var(--accent)">${stats.matched}</b><span>🎯 ${esc(t('perimeter'))}</span></div></div>`,
      perimeter: () => perimeterTiles(perim),
      critical: () => `<div class="wl" data-page>${top.items.map(item).join('') || `<div class="muted">${esc(t('nothing'))}</div>`}</div>`,
      kev: () => `<div class="wl" data-page>${kev.items.map(item).join('') || '<div class="muted">—</div>'}</div>`,
      vendors: () => barsHTML(stats.topVendors, 10),
      timeline: () => timelineSVG(stats.timeline, 160),
      firstreport: () => barsHTML(stats.firstReport, 8),
      sources: () => `<div class="ws">${srcs.filter((s) => s.enabled).map((s) => `<span title="${esc(s.state.lastError || '')}"><i class="dot ${esc(s.health)}"></i>${esc(s.name)}</span>`).join('') || '<span class="muted">—</span>'}</div>`,
    };
    const now = new Date();
    const ptk = w.perimeterTicker !== false ? perimeterTicker(perim, pw) : '';
    $('#app').innerHTML = `<div class="wall-grid" style="--cols:${cols};grid-template-rows:auto ${ptk ? 'auto ' : ''}repeat(${rows}, minmax(0,1fr))">
      <div class="wall-head"><div class="brand">${ui.logo ? `<img src="${esc(safeURL(ui.logo))}" alt="">` : '<svg class="mark" viewBox="0 0 32 32"><path d="M16 3 4 8v7c0 7.2 5 12.8 12 14 7-1.2 12-6.8 12-14V8z" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linejoin="round"/><circle cx="16" cy="15" r="4.2" fill="currentColor"/></svg>'}<span><b>${esc(ui.title)}</b><small>${esc(ui.subtitle || '')}</small></span></div>
        <span class="live ${S.sse ? 'on' : ''}" id="live2"></span>
        <div style="margin-left:auto;text-align:right"><div class="clock" id="wclock">${now.toLocaleTimeString(lang, { hour: '2-digit', minute: '2-digit', timeZone: TZ })}</div><div class="date">${esc(now.toLocaleDateString(lang, { weekday: 'long', day: 'numeric', month: 'long', timeZone: TZ }))}</div></div></div>
      ${ptk}
      ${specs.filter((s) => W[s.name]).map((s) => `<section class="w" style="grid-column:span ${s.cw};grid-row:span ${s.ch}"><h3><span>${esc(t('w.' + s.name, hours))}${s.name === 'perimeter' ? ` · <span class="win">${esc(fmtWindow(pw))}</span>` : ''}</span><span class="pager"></span></h3><div class="body">${W[s.name]()}</div></section>`).join('')}
    </div>`;
    // Ticker
    let tk = $('.ticker');
    if (w.ticker && top.items.length) {
      if (!tk) { tk = document.createElement('div'); tk.className = 'ticker'; document.body.appendChild(tk); }
      const txt = top.items.slice(0, 25).map((v) => `<span class="c-${esc(v.severity)}"><b style="color:var(--c)">● ${esc(v.id)}</b> ${esc(v.title)}</span>`).join('');
      tk.innerHTML = `<div style="--dur:${Math.max(40, top.items.length * 6)}s">${txt}</div>`;
      document.body.classList.add('has-ticker');
    } else if (tk) { tk.remove(); document.body.classList.remove('has-ticker'); }
    // Pagination of long lists, rotating every rotateSeconds.
    wallTimers.forEach(clearInterval); wallTimers = [];
    requestAnimationFrame(() => {
      $$('[data-page]').forEach((list) => paginate(list, w.rotateSeconds || 15));
      $$('[data-grid]').forEach((grid) => paginateGrid(grid, w.rotateSeconds || 15));
    });
  }
  // Perimeter data shared by the widget tiles and the full-width ticker.
  function perimeterRows(perim) {
    const [assets, st, vulns] = perim;
    const byName = Object.fromEntries((st.assets || []).map((a) => [a.name, a]));
    const topBy = {};
    for (const v of vulns.items || []) {
      for (const m of v.matches || []) {
        const l = (topBy[m.asset] = topBy[m.asset] || []);
        if (l.length < 3 && !l.some((x) => x.v.id === v.id)) l.push({ v, comp: m.component });
      }
    }
    const empty = { status: 'ok', total: 0, critical: 0, high: 0, exploited: 0, maxScore: 0 };
    const rows = assets.map((a) => ({ a, s: byName[a.name] || empty, top: topBy[a.name] || [] }))
      .sort((x, y) => y.s.maxScore - x.s.maxScore || x.a.name.localeCompare(y.a.name));
    return { rows, matched: st.matched };
  }
  // Perimeter widget: impacted perimeters first, one line each with their
  // non-zero counters; perimeters with nothing to report grouped in one tile.
  // Scales from a handful of assets to a GLPI inventory of customers.
  function perimeterTiles(perim) {
    if (!perim) return '';
    if (!perim[0].length) return `<div class="muted">${esc(t('noAssets'))}</div>`;
    const { rows } = perimeterRows(perim);
    const hit = rows.filter((r) => r.s.total), clear = rows.filter((r) => !r.s.total);
    if (!hit.length) {
      return `<div class="wa-ok"><b>✓ ${esc(t('allClearN', rows.length))}</b><small>${clear.map((r) => esc(r.a.name)).join(' · ')}</small></div>`;
    }
    // Compact badges, same colors as the counters: critical, high, exploited.
    const badge = (v, color, label) => (v ? `<i style="--c:${color}" title="${esc(label)}">${v}</i>` : '');
    const tiles = hit.map(({ a, s }) => `<div class="${esc(s.status)}"><b>${esc(a.name)}</b><span class="n">${badge(s.critical, 'var(--critical)', t('critical'))}${badge(s.high, 'var(--high)', t('high'))}${!s.critical && !s.high ? badge(s.total, 'var(--low)', t('total')) : ''}${s.exploited ? `<i class="x" title="${esc(t('exploited'))}">🔥${s.exploited}</i>` : ''}</span></div>`);
    if (clear.length) tiles.push(`<div class="ok sum"><b>✓ ${clear.length} ${esc(t('allClear'))}</b><small>${clear.map((r) => esc(r.a.name)).join(', ')}</small></div>`);
    return `<div class="wa2" data-grid>${tiles.join('')}</div>`;
  }
  // Rotate pages of a grid of fixed-height tiles that does not fit.
  function paginateGrid(grid, secs) {
    const items = [...grid.children];
    if (!items.length) return;
    const body = grid.parentElement, cs = getComputedStyle(grid);
    const cols = Math.max(1, cs.gridTemplateColumns.split(' ').length);
    const gap = parseFloat(cs.rowGap) || 0, rowH = items[0].offsetHeight || 1;
    const avail = body.getBoundingClientRect().bottom - grid.getBoundingClientRect().top;
    const rows = Math.max(1, Math.floor((avail + gap) / (rowH + gap)));
    // Lay items out row by row; a full-width item (.sum) starts a row of its own.
    const pages = [];
    let page = [], row = 0, col = 0;
    for (const it of items) {
      const wide = it.classList.contains('sum');
      if (wide && col > 0) { row++; col = 0; }
      if (row >= rows) { pages.push(page); page = []; row = 0; col = 0; }
      page.push(it);
      col += wide ? cols : 1;
      if (col >= cols) { row++; col = 0; }
    }
    if (page.length) pages.push(page);
    if (pages.length < 2) return;
    const pager = grid.closest('.w')?.querySelector('.pager');
    let p = 0;
    const show = () => {
      items.forEach((i) => (i.style.display = 'none'));
      pages[p].forEach((i) => (i.style.display = ''));
      if (pager) pager.innerHTML = pages.map((_, i) => `<i class="${i === p ? 'on' : ''}"></i>`).join('');
    };
    show();
    wallTimers.push(setInterval(() => { p = (p + 1) % pages.length; show(); }, secs * 1000));
  }
  // Full-width news ticker above the widgets: what each Perimeter page card
  // shows (counters, max score, top vulns), impacted assets first.
  function perimeterTicker(perim, pw) {
    if (!perim || !perim[0].length) return '';
    const { rows, matched } = perimeterRows(perim);
    const hit = rows.filter((r) => r.s.total);
    const sum = hit.reduce((o, r) => { o.c += r.s.critical; o.h += r.s.high; o.e += r.s.exploited; o.m = Math.max(o.m, r.s.maxScore); return o; }, { c: 0, h: 0, e: 0, m: 0 });
    const sevOf = (s) => (s.status === 'alert' ? 'critical' : s.status === 'warning' ? 'high' : s.status === 'watch' ? 'low' : 'ok');
    const news = [`<span class="${hit.length ? (sum.c || sum.e ? 'c-critical' : 'c-high') : 'c-ok'}"><b style="color:var(--c)">🎯 ${hit.length}/${rows.length} ${esc(t('impactedAssets'))}</b> · ${matched} ${esc(t('vulns'))} · ${sum.c} ${esc(t('critical'))} · ${sum.h} ${esc(t('high'))} · ${sum.e} ${esc(t('exploited'))} · ${esc(t('maxScore'))} ${Math.round(sum.m)}</span>`];
    for (const { a, s, top } of hit) {
      const tops = top.map(({ v, comp }) => `<b class="c-${esc(v.severity)}" style="color:var(--c)">${esc(v.id)}</b>${v.kev ? ' KEV' : ''}${v.exploited ? ' 🔥' : ''} <small>(${esc(comp)})</small>`).join(', ');
      news.push(`<span class="c-${sevOf(s)}"><b style="color:var(--c)">● ${esc(a.name)}</b>${a.criticality ? ` <small>[${esc(a.criticality)}]</small>` : ''} ${s.total} ${esc(t('total'))} · ${s.critical} ${esc(t('critical'))} · ${s.high} ${esc(t('high'))} · ${s.exploited} ${esc(t('exploited'))} · ${esc(t('maxScore'))} ${Math.round(s.maxScore)}${tops ? ' — ' + tops : ''}</span>`);
    }
    const clear = rows.filter((r) => !r.s.total).map((r) => esc(r.a.name));
    if (clear.length) news.push(`<span class="c-ok"><b style="color:var(--c)">✓ ${esc(t('allClear'))}</b> ${clear.join(', ')}</span>`);
    const len = news.join('').replace(/<[^>]+>/g, '').length;
    return `<div class="wtk"><span class="lbl">🎯 ${esc(t('perimeter'))} · <span class="win">${esc(fmtWindow(pw))}</span></span><div class="run"><div style="--dur:${Math.max(30, Math.round(len / 9))}s">${news.join('')}</div></div></div>`;
  }
  function paginate(list, secs) {
    const body = list.parentElement, items = [...list.children];
    if (!items.length) return;
    // Room left below whatever sits above the list (e.g. the perimeter banner).
    const avail = body.getBoundingClientRect().bottom - list.getBoundingClientRect().top;
    const pages = [];
    let cur = [], h = 0;
    for (const it of items) {
      const ih = it.offsetHeight + 8;
      if (h + ih > avail && cur.length) { pages.push(cur); cur = []; h = 0; }
      cur.push(it); h += ih;
    }
    if (cur.length) pages.push(cur);
    const pager = list.closest('.w')?.querySelector('.pager');
    let p = 0;
    const show = () => {
      items.forEach((i) => (i.style.display = 'none'));
      pages[p].forEach((i) => (i.style.display = ''));
      if (pager) pager.innerHTML = pages.length > 1 ? pages.map((_, i) => `<i class="${i === p ? 'on' : ''}"></i>`).join('') : '';
    };
    show();
    if (pages.length > 1) wallTimers.push(setInterval(() => { p = (p + 1) % pages.length; show(); }, secs * 1000));
  }
  function flash(u) {
    const v = u.vuln, w = S.ui.ui.wall;
    if (!S.wall || !w.flashOnNew || !v) return;
    const important = v.severity === 'critical' || v.kev || (v.matches || []).length || (u.kind === 'escalated' && v.exploited);
    if (!important) return;
    const el = $('#flash');
    el.innerHTML = `<div class="k">${esc(u.kind === 'escalated' ? t('escalated') : t('newAlert'))}</div><div class="i">${esc(v.id)}</div><div class="tt">${esc(v.title)}</div>${(v.matches || []).length ? `<div class="as">🎯 ${esc(t('impacts'))} ${v.matches.map((m) => esc(m.asset)).join(', ')}</div>` : ''}<div class="flags">${sevTag(v.severity)} ${v.kev ? '<span class="tag kev">KEV</span>' : ''}</div>`;
    el.hidden = false;
    if (S.ui.ui.sound) beep();
    clearTimeout(flash.h); flash.h = setTimeout(() => (el.hidden = true), 12000);
  }
  function beep() {
    try {
      const ctx = new (window.AudioContext || window.webkitAudioContext)();
      [0, 0.25, 0.5].forEach((d) => { const o = ctx.createOscillator(), g = ctx.createGain(); o.frequency.value = 880; o.connect(g); g.connect(ctx.destination); g.gain.setValueAtTime(0.2, ctx.currentTime + d); g.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + d + 0.2); o.start(ctx.currentTime + d); o.stop(ctx.currentTime + d + 0.2); });
    } catch (_) { /* audio blocked */ }
  }

  // ------------------------------------------------------------------ live
  const refreshSoon = debounce(() => {
    if (S.wall) renderWall();
    else if (S.route === 'list') { loadList(); loadStats(); }
  }, 2500);
  function connect() {
    const es = new EventSource('/api/v1/stream');
    const setLive = (on) => { S.sse = on; for (const id of ['#live', '#live2']) { const el = $(id); if (el) { el.classList.toggle('on', on); el.title = on ? t('live') : t('offline'); } } };
    es.addEventListener('hello', () => setLive(true));
    es.onerror = () => setLive(false);
    for (const kind of ['new', 'escalated']) es.addEventListener(kind, (e) => { const u = JSON.parse(e.data); flash(u); refreshSoon(); });
    es.addEventListener('ack', refreshSoon);
    es.addEventListener('reload', () => setTimeout(boot, 1000));
    es.addEventListener('source', (e) => { const d = JSON.parse(e.data); if (S.route === 'sources' && !d.running) renderSources(); });
  }

  // ------------------------------------------------------------------ router
  function setNav(route) {
    S.route = route;
    $$('.nav a').forEach((a) => a.classList.toggle('on', a.dataset.route === route));
  }
  function route() {
    const h = location.hash || '#/';
    if (h.startsWith('#/vuln/')) {
      if (!S.route) renderBoard();
      return openVuln(decodeURIComponent(h.slice(7)));
    }
    closeDrawer();
    S.lastRoute = h;
    if (S.wall) return renderWall();
    document.body.classList.remove('wall');
    if (h.startsWith('#/sources')) return renderSources();
    if (h.startsWith('#/assets')) return renderAssets();
    return renderBoard();
  }

  async function boot() {
    let cfg;
    try { cfg = await api('/api/v1/ui'); } catch (e) {
      if (/token/i.test(e.message)) {
        const tok = prompt('Vigie access token');
        if (tok) location.href = location.pathname + '?token=' + encodeURIComponent(tok);
      }
      $('#app').innerHTML = `<div class="empty">${esc(e.message)}</div>`;
      return;
    }
    S.ui = cfg; S.admin = cfg.admin;
    const ui = cfg.ui;
    lang = ui.language && ui.language !== 'auto' ? ui.language : ((navigator.language || 'en').slice(0, 2));
    if (!I18N[lang]) lang = 'en';
    document.documentElement.lang = lang;
    rtf = new Intl.RelativeTimeFormat(lang, { numeric: 'auto' });
    TZ = ui.timezone || undefined;
    document.documentElement.dataset.theme = new URLSearchParams(location.search).get('theme') || ui.theme || 'dark';
    document.title = ui.title || 'Vigie';
    $('#title').textContent = ui.title || 'Vigie';
    $('#subtitle').textContent = ui.subtitle || '';
    if (ui.logo) { const l = $('#logo'); l.src = safeURL(ui.logo); l.hidden = false; $('.brand .mark').style.display = 'none'; }
    $$('[data-i18n]').forEach((el) => (el.textContent = t(el.dataset.i18n)));
    $$('.nav a.ext').forEach((a) => a.remove());
    for (const l of ui.links || []) {
      const a = document.createElement('a');
      a.className = 'ext'; a.href = safeURL(l.url); a.target = '_blank'; a.rel = 'noopener noreferrer'; a.textContent = l.name + ' ↗';
      $('.nav').appendChild(a);
    }
    $('#q').placeholder = t('search');
    if (ui.wall && ui.wall.columns) S.cols = ui.wall.columns;
    api('/api/v1/sources').then((s) => (S.sources = s)).catch(() => {});
    route();
  }

  // ------------------------------------------------------------------ global events
  window.addEventListener('hashchange', route);
  $('#scrim').onclick = closeDrawer;
  $('#q').addEventListener('input', debounce(() => { if (S.route !== 'list') location.hash = '#/'; else loadList(); }, 250));
  document.addEventListener('keydown', (e) => {
    if (e.target.matches('input, textarea, select')) { if (e.key === 'Escape') e.target.blur(); return; }
    if (e.key === '/') { e.preventDefault(); $('#q').focus(); }
    else if (e.key === 'Escape') closeDrawer();
    else if (e.key === 'w') location.href = S.wall ? '/' : '/wall';
    else if (e.key === 'r') refreshSoon();
    else if (e.key === 'f' && S.wall) document.documentElement.requestFullscreen?.();
  });
  setInterval(() => {
    const now = new Date();
    const c = $('#clock'); if (c) c.textContent = now.toLocaleTimeString(lang, { hour: '2-digit', minute: '2-digit', timeZone: TZ });
    const wc = $('#wclock'); if (wc) wc.textContent = now.toLocaleTimeString(lang, { hour: '2-digit', minute: '2-digit', timeZone: TZ });
  }, 1000);
  // Wall screens refresh their data every minute even without events, and
  // reload the page every 6 hours to pick up new versions.
  setInterval(() => { if (S.wall) renderWall(); else if (S.route === 'list') loadStats(); }, 60000);
  if (S.wall) setTimeout(() => location.reload(), 6 * 3600e3);
  boot().then(connect);
})();
