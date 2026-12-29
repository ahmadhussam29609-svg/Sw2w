// Had kadar ringkas untuk endpoint awam.
// Kiraan disimpan dalam Firestore (dikongsi antara semua instance Vercel) dengan sandaran memori.
// IP tidak disimpan: hanya cincangan HMAC-SHA-256 berkunci yang dipotong. Tanpa kunci, semua alamat IPv4 boleh
// dicuba satu demi satu untuk mencari IP asal. Kunci diterbitkan daripada kelayakan Firebase (tiada env baharu).
// Satu dokumen sahaja bagi setiap pelawat untuk setiap jenis had (digunakan semula; kiraan
// diset semula apabila tetingkap masa baharu bermula). Dokumen pelawat yang tidak kembali
// dipadam sendiri oleh pembersihan berkala di bawah, jadi dasar TTL Firestore tidak diperlukan.
const crypto = require('crypto');
const net = require('net');

const COLLECTION = 'spystore_ratelimit';
const memory = new Map();
const CLEANUP_CHANCE = 0.02; // ~1 dalam 50 permintaan menjalankan pembersihan
const CLEANUP_BATCH = 100;
const MEMORY_MAX = 5000; // had saiz kiraan memori, supaya banjir alamat tidak memenuhkan ingatan

// Padam dokumen yang sudah tamat (expireAt telah lepas). Kecil dan jarang; ralat diabaikan.
async function cleanup(db, now) {
  try {
    const snap = await db.collection(COLLECTION).where('expireAt', '<', new Date(now)).limit(CLEANUP_BATCH).get();
    if (snap.empty) return 0;
    const batch = db.batch();
    snap.forEach(d => batch.delete(d.ref));
    await batch.commit();
    return snap.size;
  } catch (e) {
    console.error('[ratelimit] cleanup', e.message);
    return 0;
  }
}

function clientIp(req) {
  const h = req.headers || {};
  const real = String(h['x-real-ip'] || '').trim();
  const fwd = String(h['x-forwarded-for'] || '').split(',')[0].trim();
  return networkOf(real || fwd || (req.socket && req.socket.remoteAddress) || 'unknown');
}

// Satu pelanggan IPv6 mengawal seluruh /64 (bilion alamat), jadi had dikira bagi setiap /64. IPv4 kekal penuh.
function networkOf(ip) {
  if (net.isIPv6(ip) === false) return ip;
  const plain = ip.split('%')[0].toLowerCase();
  const v4 = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(plain);
  if (v4) return v4[1];
  const [head, tail] = plain.split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const groups = tail === undefined ? left : [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right];
  return `${groups.slice(0, 4).map(g => g.replace(/^0+(?=.)/, '')).join(':')}::/64`;
}

const hashKey = s => crypto.createHmac('sha256', `sw2w-ratelimit|${process.env.FIREBASE_SERVICE_ACCOUNT_JSON || ''}`)
  .update(String(s)).digest('hex').slice(0, 32);

function memoryHit(id, limit, windowMs, now, count) {
  if (memory.size >= MEMORY_MAX) {
    for (const [k, v] of memory) if (v.reset <= now) memory.delete(k);
    if (memory.size >= MEMORY_MAX) memory.delete(memory.keys().next().value);
  }
  const windowStart = Math.floor(now / windowMs) * windowMs;
  const old = memory.get(id);
  const cur = old && old.reset > now ? old : { n: 0, reset: windowStart + windowMs };
  if (count) cur.n += 1;
  memory.set(id, cur);
  return cur.n;
}

// Semak (dan kira, jika count=true) satu permintaan. Pulangkan { ok, retryAfter }.
// global=true: satu kiraan untuk semua pelawat (had keseluruhan).
// Gagal terbuka: jika Firestore bermasalah, guna kiraan memori instance ini.
async function hit(db, bucket, req, { limit, windowSec, count = true, global = false }) {
  const now = Date.now();
  const windowMs = windowSec * 1000;
  const windowStart = Math.floor(now / windowMs) * windowMs;
  const retryAfter = Math.max(1, Math.ceil((windowStart + windowMs - now) / 1000));
  const id = `${bucket}_${global ? 'all' : hashKey(clientIp(req))}`;
  let n;
  if (db) {
    try {
      const ref = db.collection(COLLECTION).doc(id);
      n = await db.runTransaction(async tx => {
        const snap = await tx.get(ref);
        const d = snap.exists ? snap.data() : null;
        // Tetingkap lama → mula semula dari 0 (dokumen yang sama digunakan semula).
        const cur = d && d.windowStart === windowStart ? (d.n || 0) : 0;
        if (!count) return cur;
        tx.set(ref, { n: cur + 1, bucket, windowStart, expireAt: new Date(windowStart + windowMs) });
        return cur + 1;
      });
    } catch (e) {
      console.error('[ratelimit]', bucket, e.message);
      n = undefined;
    }
    if (n !== undefined && count && Math.random() < CLEANUP_CHANCE) await cleanup(db, now);
  }
  if (n === undefined) n = memoryHit(id, limit, windowMs, now, count);
  // count=true: permintaan ke-(limit+1) ditolak. count=false: tolak jika sudah mencapai had.
  return { ok: count ? n <= limit : n < limit, retryAfter };
}

// Pulangkan satu kiraan (contohnya kunci admin betul), supaya penggunaan sah tidak menghabiskan had.
async function refund(db, bucket, req, { windowSec }) {
  const windowMs = windowSec * 1000;
  const windowStart = Math.floor(Date.now() / windowMs) * windowMs;
  const id = `${bucket}_${hashKey(clientIp(req))}`;
  const mem = memory.get(id);
  if (mem && mem.n > 0) mem.n -= 1;
  if (!db) return;
  try {
    const ref = db.collection(COLLECTION).doc(id);
    await db.runTransaction(async tx => {
      const snap = await tx.get(ref);
      const d = snap.exists ? snap.data() : null;
      if (d && d.windowStart === windowStart && d.n > 0) tx.set(ref, { ...d, expireAt: new Date(windowStart + windowMs), n: d.n - 1 });
    });
  } catch (e) { console.error('[ratelimit] refund', bucket, e.message); }
}

// Had ringan untuk halaman awam yang dilayan dari cache: memori instance sahaja, kerana kiraan Firestore
// akan menggunakan lebih banyak kuota daripada bacaan yang dilindungi. true jika permintaan sudah ditolak.
async function crowded(req, res, bucket, limit = 60, windowSec = 60) {
  const rl = await hit(null, bucket, req, { limit, windowSec });
  if (rl.ok) return false;
  res.setHeader('Cache-Control', 'no-store');
  tooMany(res, rl.retryAfter);
  return true;
}

function tooMany(res, retryAfter, message) {
  res.setHeader('Retry-After', String(retryAfter));
  return res.status(429).json({ error: message || 'Too many requests. Please try again later.' });
}

module.exports = { hit, refund, crowded, tooMany, clientIp, cleanup };
