// /api/admin-session: tukar kunci admin (header x-admin-key) kepada kuki sesi 8 jam.
// POST: log masuk. DELETE: log keluar.
const { checkKey, sameOrigin, newSession, cookie, SESSION_SEC } = require('./_lib/auth');

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (!['POST', 'DELETE'].includes(req.method)) { res.setHeader('Allow', 'POST, DELETE'); return res.status(405).json({ error: 'Method not allowed' }); }
  if (!sameOrigin(req)) return res.status(403).json({ error: 'Not allowed from another site.' });
  if (req.method === 'DELETE') { res.setHeader('Set-Cookie', cookie('', 0)); return res.status(200).json({ ok: true }); }
  if (!(await checkKey(req, res))) return;
  res.setHeader('Set-Cookie', cookie(newSession(), SESSION_SEC));
  return res.status(200).json({ ok: true });
};
