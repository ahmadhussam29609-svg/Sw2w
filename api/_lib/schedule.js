// Kerja berjadual (/api/warm, /api/viu-sync). Vercel menghantar "Authorization: Bearer <CRON_SECRET>" jika env itu ditetapkan.
// Selagi CRON_SECRET belum ditetapkan, panggilan awam masih diterima (supaya jadual tidak terhenti) tetapi dihadkan.
const crypto = require('crypto');
const { hit, tooMany } = require('./ratelimit');

const h = s => crypto.createHash('sha256').update(String(s)).digest();

// true jika boleh diteruskan; jika tidak, jawapan sudah dihantar.
async function allowJob(req, res, name, { db = null, perHour = 6 } = {}) {
  const secret = process.env.CRON_SECRET || '';
  if (secret) {
    if (crypto.timingSafeEqual(h(req.headers.authorization || ''), h(`Bearer ${secret}`))) return true;
    res.status(401).json({ ok: false, error: 'Unauthorized' });
    return false;
  }
  const opt = { limit: perHour, windowSec: 3600, global: true };
  let rl = await hit(null, `job-${name}`, req, opt); // memori dahulu: banjir tidak menyentuh Firestore
  if (rl.ok && db) rl = await hit(db, `job-${name}`, req, opt);
  if (rl.ok) return true;
  tooMany(res, rl.retryAfter);
  return false;
}
module.exports = { allowJob };
