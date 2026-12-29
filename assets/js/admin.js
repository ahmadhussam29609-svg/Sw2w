/* Admin SW2W: indeks ketersediaan manual (tiada kedai) */
(() => {
  'use strict';
  const OLD_KEY = 'spystore_admin_key'; // versi lama menyimpan kunci di sini: dibuang semasa dimuat
  const $ = s => document.querySelector(s);
  const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  let tt;
  function toast(m) { const t = $('#toast'); t.textContent = m; t.hidden = false; clearTimeout(tt); tt = setTimeout(() => { t.hidden = true; }, 3000); }

  async function api(url, opts = {}) {
    const r = await fetch(url, { ...opts, headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) } });
    const j = await r.json().catch(() => ({}));
    if (r.status === 401) { show('login'); throw new Error(opts.headers ? 'Wrong admin key.' : 'Your session has ended. Sign in again.'); }
    if (!r.ok) { const err = new Error(j.error || `Error ${r.status}`); err.errors = j.errors; throw err; }
    return j;
  }

  function show(view) {
    $('#loginView').hidden = view !== 'login';
    $('#availabilityView').hidden = view !== 'availability';
    $('#adminNav').hidden = view === 'login';
    $('#logoutBtn').hidden = view === 'login';
  }

  async function logout() {
    try { await api('/api/admin-session', { method: 'DELETE' }); show('login'); }
    catch (err) { toast(`Could not log out: ${err.message}`); }
  }

  /* Ketersediaan manual (/api/availability) */
  let avail = { platforms: [], entries: [], picked: null, hits: [] };
  const fmtDay = ms => (ms ? new Date(ms).toISOString().slice(0, 10) : '');
  function pick(p) {
    avail.picked = p;
    $('#availPicked').textContent = p ? `Selected: ${p.title}${p.year ? ` (${p.year})` : ''} · ${p.key}` : 'No title selected.';
    document.querySelectorAll('.avail-hit').forEach(b => b.setAttribute('aria-selected', String(b.dataset.key === (p && p.key))));
  }
  async function availSearch(q) {
    q = String(q || '').trim();
    if (!q) return;
    $('#availResults').innerHTML = '<div class="muted">Searching…</div>';
    try {
      const r = await fetch(`/api/search-title?q=${encodeURIComponent(q)}`);
      const j = await r.json().catch(() => ({}));
      avail.hits = (j.items || []).map(x => ({ key: x.id, title: x.title, year: x.year, poster: x.poster, apps: (x.availableApps || []).map(a => a.label).join(', ') }));
    } catch (e) { avail.hits = []; }
    $('#availResults').innerHTML = avail.hits.length ? avail.hits.map(h => `<button type="button" class="avail-hit" role="option" data-key="${esc(h.key)}" aria-selected="false">
        ${h.poster ? `<img src="${esc(h.poster)}" alt="">` : '<span class="ph"></span>'}
        <span><strong>${esc(h.title)}</strong>${h.year ? ` (${esc(h.year)})` : ''}<br><span class="muted">${esc(h.key)} · ${esc(h.apps || 'no platform')}</span></span></button>`).join('')
      : '<div class="muted">No titles found.</div>';
    if (avail.picked) pick(avail.hits.find(h => h.key === avail.picked.key) || avail.picked);
  }
  function renderAvail() {
    const sel = $('#availPlatform');
    if (!sel.options.length) sel.innerHTML = avail.platforms.map(p => `<option value="${esc(p.id)}">${esc(p.label)}${p.local ? ' (local)' : ''}</option>`).join('');
    const label = id => (avail.platforms.find(p => p.id === id) || { label: id }).label;
    $('#availList').innerHTML = avail.entries.length ? avail.entries.map(e => `<div class="card avail-entry${e.expired ? ' expired' : ''}">
        <div><strong>${esc(e.title || `${e.type}-${e.tmdbId}`)}</strong> <span class="muted">${esc(e.type)}-${esc(e.tmdbId)}</span><br>
          <span class="avail-tag${e.action === 'remove' ? ' remove' : ''}">${e.action === 'remove' ? 'Buang' : 'Tambah'}</span> ${esc(label(e.platformId))}
          ${e.url ? ` · <a href="${esc(e.url)}" target="_blank" rel="noopener">link</a>` : ''}${e.note ? ` · ${esc(e.note)}` : ''}
          <br><span class="muted">Added ${esc(fmtDay(e.addedAt))} · ${e.expired ? 'expired' : 'expires'} ${esc(fmtDay(e.expiresAt))}</span></div>
        <button type="button" class="btn btn-ghost btn-sm" data-avail-del="${esc(e.id)}">Delete</button></div>`).join('')
      : '<div class="state">No manual entries yet.</div>';
  }
  async function loadAvail() {
    const j = await api('/api/availability');
    avail.platforms = j.platforms || [];
    avail.entries = j.entries || [];
    renderAvail();
  }
  // admin.html#availability?key=tv-249110&title=Khunsa (pautan dari laporan Telegram): tajuk dipilih terus.
  function availFromHash() {
    const qs = new URLSearchParams(location.hash.split('?')[1] || '');
    const key = qs.get('key'); const title = qs.get('title') || '';
    if (title) { $('#availQuery').value = title; }
    if (key && /^(movie|tv)-\d+$/.test(key)) pick({ key, title: title || key });
    if (title) availSearch(title);
  }
  async function saveAvail(e) {
    e.preventDefault();
    if (!avail.picked) return toast('Pick a title first.');
    const [type, id] = avail.picked.key.split('-');
    try {
      await api('/api/availability', { method: 'POST', body: JSON.stringify({
        type, tmdbId: Number(id), title: avail.picked.title, platformId: $('#availPlatform').value,
        action: $('#availAction').value, url: $('#availUrl').value.trim(), note: $('#availNote').value.trim()
      }) });
      $('#availUrl').value = ''; $('#availNote').value = '';
      toast('Entry saved.');
      await loadAvail();
    } catch (err) { toast(err.message); }
  }

  // Kuki sesi tidak boleh dibaca oleh skrip, jadi pelayan yang menentukan sama ada sesi masih sah.
  let signedIn = false;
  async function route() {
    try { await loadAvail(); signedIn = true; show('availability'); availFromHash(); }
    catch (e) { if (signedIn || !/session/.test(e.message)) toast(e.message); }
  }

  // Salinan sandaran entri manual sebagai fail JSON.
  function backup() {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([JSON.stringify({ savedAt: new Date().toISOString(), entries: avail.entries }, null, 2)], { type: 'application/json' }));
    a.download = `sw2w-availability-${fmtDay(Date.now())}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 10000);
  }

  $('#loginForm').addEventListener('submit', async e => {
    e.preventDefault();
    try { await api('/api/admin-session', { method: 'POST', headers: { 'x-admin-key': $('#adminKey').value.trim() } }); $('#adminKey').value = ''; route(); }
    catch (err) { toast(err.message); }
  });
  $('#logoutBtn').addEventListener('click', logout);
  $('#availBackup').addEventListener('click', backup);
  $('#availForm').addEventListener('submit', saveAvail);
  $('#availSearchBtn').addEventListener('click', () => availSearch($('#availQuery').value));
  $('#availQuery').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); availSearch($('#availQuery').value); } });
  $('#availResults').addEventListener('click', e => { const b = e.target.closest('.avail-hit'); if (b) pick(avail.hits.find(h => h.key === b.dataset.key)); });
  $('#availList').addEventListener('click', async e => {
    const b = e.target.closest('[data-avail-del]');
    if (!b || !confirm('Delete this entry?')) return;
    try { await api(`/api/availability?id=${encodeURIComponent(b.dataset.availDel)}`, { method: 'DELETE' }); toast('Entry deleted.'); await loadAvail(); }
    catch (err) { toast(err.message); }
  });
  try { sessionStorage.removeItem(OLD_KEY); } catch { /* abaikan */ }
  window.addEventListener('hashchange', route);
  route();
})();
