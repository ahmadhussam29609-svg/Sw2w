// Ujian keselamatan: akses admin, sesi, had cubaan, laporan awam dan kerja berjadual. Semua data palsu.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { memdb } = require('./helpers/memdb');

const state = { db: memdb() };
const fbPath = path.join(__dirname, '../api/_lib/firebase.js');
require.cache[fbPath] = { id: fbPath, filename: fbPath, loaded: true, exports: { getDb: () => state.db } };
const KEY = 'admin-key-for-tests-0123456789';
process.env.ADMIN_API_KEY = KEY;
process.env.TMDB_API_KEY = 'test';
delete process.env.CRON_SECRET;
global.fetch = async () => ({ ok: true, status: 200, json: async () => ({ ok: true }) });

const availability = require('../api/availability');
const report = require('../api/report');
const ENTRY = { type: 'tv', tmdbId: 1, platformId: 'netflix', action: 'add' };
const fresh = () => { state.db = memdb(); return state.db; };

async function call(handler, { method = 'GET', ip = '192.0.2.1', headers = {}, query = {}, body } = {}) {
  const r = { statusCode: 200, headers: {}, body: null };
  r.setHeader = (k, v) => { r.headers[k.toLowerCase()] = v; };
  r.status = c => { r.statusCode = c; return r; };
  r.json = r.send = b => { r.body = b; return r; };
  await handler({ method, query, body, headers: { host: 'sw2w.test', 'x-real-ip': ip, ...headers } }, r);
  return r;
}
const codes = rs => rs.map(r => r.statusCode);
const count = (rs, c) => codes(rs).filter(x => x === c).length;
const login = (o = {}) => call(require('../api/admin-session'), { method: 'POST', ...o, headers: { 'x-admin-key': KEY, ...(o.headers || {}) } });
const cookieFrom = r => r.headers['set-cookie'].split(';')[0];

test('akses: pelawat dan kunci salah ditolak untuk setiap tindakan admin, admin diterima', async () => {
  for (const [method, extra, ok] of [['GET', {}, 200], ['POST', { body: ENTRY }, 201], ['DELETE', { query: { id: 'x' } }, 200]]) {
    fresh();
    assert.equal((await call(availability, { method, ...extra })).statusCode, 401, `${method} pelawat`);
    assert.equal((await call(availability, { method, ...extra, headers: { 'x-admin-key': 'salah' } })).statusCode, 401, `${method} kunci salah`);
    assert.equal(state.db.store.size && [...state.db.store.keys()].filter(k => !k.startsWith('spystore_ratelimit/')).length, 0, 'tiada data ditulis');
    assert.equal((await call(availability, { method, ...extra, headers: { 'x-admin-key': KEY } })).statusCode, ok, `${method} admin`);
  }
});

test('teka kunci: 60 cubaan serentak, hanya 10 diperiksa', async () => {
  fresh();
  const rs = await Promise.all(Array.from({ length: 60 }, (_, i) => call(availability, { ip: '192.0.2.10', headers: { 'x-admin-key': `teka-${i}` } })));
  assert.equal(count(rs, 401), 10);
  assert.equal(count(rs, 429), 50);
});

test('teka kunci: Firestore gagal, had memori masih berfungsi', async () => {
  state.db = { collection: () => ({ doc: () => ({}) }), runTransaction: async () => { throw new Error('palsu'); } };
  const rs = await Promise.all(Array.from({ length: 30 }, () => call(availability, { ip: '192.0.2.11', headers: { 'x-admin-key': 'teka' } })));
  assert.equal(count(rs, 401), 10);
});

test('teka kunci: menukar alamat dalam rangkaian IPv6 /64 yang sama tidak melepasi had', async () => {
  fresh();
  const rs = [];
  for (let i = 1; i <= 30; i++) rs.push(await call(availability, { ip: `2001:db8:1:1::${i.toString(16)}`, headers: { 'x-admin-key': 'teka' } }));
  assert.equal(count(rs, 429), 20);
  assert.equal((await call(availability, { ip: '2001:db8:1:2::1', headers: { 'x-admin-key': 'teka' } })).statusCode, 401, 'rangkaian lain tidak terjejas');
});

test('kunci betul berkali-kali tidak mengunci admin', async () => {
  fresh();
  const rs = [];
  for (let i = 0; i < 25; i++) rs.push(await call(availability, { ip: '192.0.2.12', headers: { 'x-admin-key': KEY } }));
  assert.equal(count(rs, 200), 25);
});

test('sesi: kunci salah tiada kuki; kuki HttpOnly, Secure, SameSite=Strict, 8 jam; membuka akses tanpa kunci', async () => {
  fresh();
  const bad = await login({ headers: { 'x-admin-key': 'salah' } });
  assert.equal(bad.statusCode, 401);
  assert.equal(bad.headers['set-cookie'], undefined);
  const ok = await login();
  const c = ok.headers['set-cookie'];
  for (const part of ['__Host-', 'HttpOnly', 'Secure', 'SameSite=Strict', 'Path=/', 'Max-Age=28800']) assert.ok(c.includes(part), part);
  assert.ok(!c.includes(KEY));
  assert.equal((await call(availability, { headers: { cookie: `lain=1; ${cookieFrom(ok)}` } })).statusCode, 200);
  const out = await call(require('../api/admin-session'), { method: 'DELETE' });
  assert.match(out.headers['set-cookie'], /Max-Age=0/);
});

test('sesi: tamat, diubah atau ditandatangani dengan kunci lama ditolak', async () => {
  fresh();
  const { newSession, COOKIE } = require('../api/_lib/auth');
  const now = Date.now();
  const at = async token => (await call(availability, { headers: { cookie: `${COOKIE}=${token}` } })).statusCode;
  assert.equal(await at(newSession(now - 7 * 3600e3)), 200);
  assert.equal(await at(newSession(now - 8 * 3600e3 - 1000)), 401, 'tamat');
  const [exp, id, sig] = newSession(now).split('.');
  assert.equal(await at(`${Number(exp) + 1}.${id}.${sig}`), 401, 'masa diubah');
  assert.equal(await at(`${exp}.${id}.${'A'.repeat(43)}`), 401, 'tandatangan palsu');
  const old = newSession(now);
  process.env.ADMIN_API_KEY = 'kunci-baharu-untuk-ujian-9876543210';
  try { assert.equal(await at(old), 401, 'kunci ditukar'); } finally { process.env.ADMIN_API_KEY = KEY; }
  delete process.env.ADMIN_API_KEY;
  try { assert.equal(await at(old), 401, 'tiada kunci di pelayan'); } finally { process.env.ADMIN_API_KEY = KEY; }
});

test('CSRF: laman lain tidak boleh mengubah data walaupun ada sesi', async () => {
  fresh();
  const cookie = cookieFrom(await login());
  const post = h => call(availability, { method: 'POST', body: ENTRY, headers: { cookie, ...h } });
  assert.equal((await post({ origin: 'https://jahat.example' })).statusCode, 403);
  assert.equal((await post({ origin: 'null' })).statusCode, 403);
  assert.equal((await post({ 'sec-fetch-site': 'same-site' })).statusCode, 403);
  assert.equal((await post({ origin: 'https://sw2w.test', 'sec-fetch-site': 'same-origin' })).statusCode, 201);
  assert.equal((await login({ headers: { origin: 'https://jahat.example' } })).statusCode, 403);
});

test('log admin: tambah dan padam direkod, entri yang dipadam boleh dipulihkan', async () => {
  fresh();
  const headers = { 'x-admin-key': KEY };
  const { id } = (await call(availability, { method: 'POST', body: ENTRY, headers })).body;
  await call(availability, { method: 'DELETE', query: { id }, headers });
  await call(availability, { method: 'DELETE', query: { id: 'tiada' }, headers });
  const log = (await state.db.collection('spystore_admin_log').get()).docs.map(d => d.data());
  assert.deepEqual(log.map(l => [l.action, l.id, l.entry.platformId]), [['add', id, 'netflix'], ['delete', id, 'netflix']]);
  assert.ok(!JSON.stringify(log).includes(KEY));
});

const json = { 'content-type': 'application/json' };
test('laporan: 200 alamat berbeza, had keseluruhan 30 sejam', async t => {
  fresh();
  process.env.TELEGRAM_BOT_TOKEN = 't'; process.env.TELEGRAM_CHAT_ID = 'c';
  t.after(() => { delete process.env.TELEGRAM_BOT_TOKEN; delete process.env.TELEGRAM_CHAT_ID; });
  const rs = await Promise.all(Array.from({ length: 200 }, (_, i) => call(report, { method: 'POST', ip: `198.51.100.${i}`, headers: json, body: { title: 'X' } })));
  assert.equal(count(rs, 200), 30);
  assert.equal(count(rs, 429), 170);
});

test('laporan: laman lain dan bukan JSON ditolak; teks pelawat tidak menjadi pautan Telegram', async () => {
  fresh();
  const send = headers => call(report, { method: 'POST', headers, body: '{"title":"X"}' });
  assert.equal((await send({ 'content-type': 'text/plain' })).statusCode, 415);
  assert.equal((await send({ ...json, origin: 'https://jahat.example' })).statusCode, 403);
  const txt = report._test.reportText({ title: 'https://jahat.example/a', tmdbKey: '', note: 'log masuk https://jahat.example/b </code><a href="x">' });
  assert.match(txt, /<code>https:\/\/jahat\.example\/a<\/code>/);
  assert.match(txt, /<code>log masuk https:\/\/jahat\.example\/b &lt;\/code&gt;&lt;a href=/);
});

test('kerja berjadual: dengan CRON_SECRET hanya Vercel diterima; tanpanya panggilan awam dihadkan', async t => {
  const { allowJob } = require('../api/_lib/schedule');
  const job = (headers, ip) => call(async (q, r) => { if (await allowJob(q, r, 'ujian', { db: state.db, perHour: 6 })) r.status(200).json({}); }, { headers, ip });
  fresh();
  const rs = [];
  for (let i = 0; i < 9; i++) rs.push(await job({}, `203.0.113.${i}`));
  assert.deepEqual([count(rs, 200), count(rs, 429)], [6, 3]);
  process.env.CRON_SECRET = 'rahsia-jadual-palsu-123';
  t.after(() => { delete process.env.CRON_SECRET; });
  assert.equal((await job({})).statusCode, 401);
  assert.equal((await job({ authorization: 'Bearer salah' })).statusCode, 401);
  assert.equal((await job({ authorization: 'Bearer rahsia-jadual-palsu-123' })).statusCode, 200);
  for (const f of ['warm', 'viu-sync']) assert.equal((await call(require(`../api/${f}`))).statusCode, 401, f);
});

test('halaman awam: banjir dari satu alamat disekat, alamat lain tidak terjejas', async () => {
  const { crowded } = require('../api/_lib/ratelimit');
  const page = ip => call(async (q, r) => { if (!(await crowded(q, r, 'ujian', 60))) r.status(200).json({}); }, { ip });
  // Minit boleh bertukar di tengah ujian: hentikan jam.
  const real = Date.now; const at = real(); Date.now = () => at;
  try {
    const rs = [];
    for (let i = 0; i < 70; i++) rs.push(await page('192.0.2.77'));
    assert.equal(count(rs, 429), 10);
    assert.equal(rs[69].headers['cache-control'], 'no-store');
    assert.equal((await page('192.0.2.78')).statusCode, 200);
  } finally { Date.now = real; }
  for (const f of ['home', 'trending', 'sitemap']) assert.match(fs.readFileSync(path.join(__dirname, `../api/${f}.js`), 'utf8'), /await crowded\(/, f);
});

test('privasi: IP disimpan dengan cincangan berkunci, bukan SHA-256 biasa', async () => {
  fresh();
  await call(availability, { ip: '192.0.2.99', headers: { 'x-admin-key': 'salah' } });
  const plain = require('crypto').createHash('sha256').update('192.0.2.99').digest('hex').slice(0, 32);
  const keys = [...state.db.store.keys()];
  assert.equal(keys.length, 1);
  assert.ok(!keys[0].includes(plain) && !keys[0].includes('192.0.2'));
});

test('kunci admin tidak disimpan dalam pelayar; GitHub Actions dikunci pada commit', () => {
  const js = fs.readFileSync(path.join(__dirname, '../assets/js/admin.js'), 'utf8');
  assert.ok(!/(session|local)Storage\.setItem/.test(js));
  const yml = fs.readFileSync(path.join(__dirname, '../.github/workflows/test.yml'), 'utf8');
  for (const m of yml.matchAll(/uses: (\S+)/g)) assert.match(m[1], /@[0-9a-f]{40}$/);
});
