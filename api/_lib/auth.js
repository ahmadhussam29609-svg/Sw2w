// Pengesahan admin.
// - Kunci: ADMIN_API_KEY (rentetan rawak panjang) di Vercel. Ditukar kepada sesi melalui /api/admin-session.
// - Sesi: kuki HttpOnly yang ditandatangani dan tamat dalam 8 jam, jadi kunci tidak disimpan dalam pelayar.
//   Tandatangan diterbitkan daripada ADMIN_API_KEY: menukar kunci membatalkan semua sesi serta-merta.
const crypto = require('crypto');
const { getDb } = require('./firebase');
const { hit, refund, tooMany } = require('./ratelimit');

const COOKIE = '__Host-sw2w_admin';
const SESSION_SEC = 8 * 3600;
const MIN_KEY = 16;

const adminKey = () => { const k = process.env.ADMIN_API_KEY || ''; return k.length >= MIN_KEY ? k : ''; };
function same(a, b) {
  const h = s => crypto.createHash('sha256').update(String(s)).digest();
  return crypto.timingSafeEqual(h(a), h(b));
}
function isAdminRequest(req) {
  const given = String(req.headers['x-admin-key'] || '');
  return Boolean(adminKey() && given && same(given, adminKey()));
}

const sign = msg => crypto.createHmac('sha256', adminKey()).update(`sw2w-admin-session|${msg}`).digest('base64url');
function newSession(now = Date.now()) {
  const body = `${now + SESSION_SEC * 1000}.${crypto.randomBytes(16).toString('base64url')}`;
  return `${body}.${sign(body)}`;
}
function validSession(token, now = Date.now()) {
  const m = /^(\d{13})\.([\w-]{22})\.([\w-]{43})$/.exec(token || '');
  return Boolean(adminKey() && m && Number(m[1]) > now && same(m[3], sign(`${m[1]}.${m[2]}`)));
}
function cookieOf(req) {
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === COOKIE) return part.slice(i + 1).trim();
  }
  return '';
}
const cookie = (value, maxAge) => `${COOKIE}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Strict`;

// Permintaan yang mengubah data hanya diterima daripada laman ini sendiri.
function sameOrigin(req) {
  const site = req.headers['sec-fetch-site'];
  if (site && site !== 'same-origin') return false;
  const origin = req.headers.origin;
  if (!origin) return true;
  try { return new URL(origin).host === req.headers.host; } catch (e) { return false; }
}

// 10 kunci salah dalam 15 minit dari rangkaian yang sama: disekat sehingga tempoh tamat.
const FAIL = { limit: 10, windowSec: 15 * 60 };

// Setiap percubaan dikira SEBELUM kunci diperiksa, jadi banyak percubaan serentak tidak boleh melepasi had.
async function checkKey(req, res) {
  const db = getDb();
  const rl = await hit(db, 'adminfail', req, FAIL);
  if (!rl.ok) { tooMany(res, rl.retryAfter, 'Too many wrong admin keys. Try again later.'); return false; }
  if (isAdminRequest(req)) { await refund(db, 'adminfail', req, FAIL); return true; }
  if (!adminKey()) console.error('[auth] ADMIN_API_KEY belum ditetapkan atau terlalu pendek: semua permintaan admin ditolak.');
  res.status(401).json({ error: 'Unauthorized: admin key required.' });
  return false;
}

async function requireAdmin(req, res) {
  if (!['GET', 'HEAD'].includes(req.method) && !sameOrigin(req)) { res.status(403).json({ error: 'Not allowed from another site.' }); return false; }
  if (validSession(cookieOf(req))) return true;
  if (req.headers['x-admin-key']) return checkKey(req, res);
  res.status(401).json({ error: 'Unauthorized: sign in again.' });
  return false;
}

module.exports = { isAdminRequest, requireAdmin, checkKey, sameOrigin, newSession, validSession, cookie, COOKIE, SESSION_SEC };
