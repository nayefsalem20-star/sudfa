// Sudfa — random messaging server. Node.js stdlib only (no npm deps).
// Run: SUPER_ADMIN_PASSWORD='...' node server.js   (see README.md)
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = process.env.PORT || 8080;
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'data', 'sudfa.db');
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new DatabaseSync(DB_PATH);
db.exec(`
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, email TEXT UNIQUE,
  pass_hash TEXT, salt TEXT, google_id TEXT UNIQUE, country TEXT DEFAULT '',
  role TEXT DEFAULT 'user', banned INTEGER DEFAULT 0, created_at INTEGER);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER, expires INTEGER);
CREATE TABLE IF NOT EXISTS queue(user_id INTEGER PRIMARY KEY, since INTEGER);
CREATE TABLE IF NOT EXISTS conversations(
  id INTEGER PRIMARY KEY, user_a INTEGER, user_b INTEGER,
  status TEXT DEFAULT 'active', created_at INTEGER);
CREATE TABLE IF NOT EXISTS messages(
  id INTEGER PRIMARY KEY, conv_id INTEGER, sender_id INTEGER, body TEXT, created_at INTEGER);
CREATE TABLE IF NOT EXISTS reports(
  id INTEGER PRIMARY KEY, reporter_id INTEGER, reported_id INTEGER, conv_id INTEGER,
  reason TEXT, status TEXT DEFAULT 'open', created_at INTEGER);
CREATE TABLE IF NOT EXISTS blocks(blocker_id INTEGER, blocked_id INTEGER, PRIMARY KEY(blocker_id,blocked_id));
CREATE TABLE IF NOT EXISTS audit_logs(
  id INTEGER PRIMARY KEY, actor_id INTEGER, action TEXT, detail TEXT, created_at INTEGER);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS ads(
  id INTEGER PRIMARY KEY, name TEXT, code TEXT, placement TEXT, enabled INTEGER DEFAULT 1);
`);

// ---------- RBAC ----------
const PERMISSIONS = {
  super_admin: ['*'],
  admin: ['users.view','users.ban','reports.manage','content.manage','ads.manage',
          'notifications.send','stats.view','settings.manage','audit.view'],
  moderator: ['users.view','reports.manage','stats.view'],
  user: []
};
const hasPerm = (user, perm) =>
  !!user && (PERMISSIONS[user.role] || []).some(p => p === '*' || p === perm);

// ---------- helpers ----------
const now = () => Date.now();
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  return { salt, hash: crypto.scryptSync(pw, salt, 64).toString('hex') };
}
function verifyPassword(pw, salt, hash) {
  if (!salt || !hash) return false;
  const h = crypto.scryptSync(pw, salt, 64);
  return crypto.timingSafeEqual(h, Buffer.from(hash, 'hex'));
}
const getSetting = (k, d='') => {
  const r = db.prepare('SELECT value FROM settings WHERE key=?').get(k);
  return r ? r.value : d;
};
const setSetting = (k, v) =>
  db.prepare('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=?')
    .run(k, String(v), String(v));
function audit(actorId, action, detail='') {
  db.prepare('INSERT INTO audit_logs(actor_id,action,detail,created_at) VALUES(?,?,?,?)')
    .run(actorId || null, action, String(detail).slice(0, 500), now());
}
function publicUser(u) {
  return u && { id: u.id, username: u.username, country: u.country, role: u.role };
}
function createSession(res, userId) {
  const token = crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO sessions(token_hash,user_id,expires) VALUES(?,?,?)')
    .run(sha(token), userId, now() + 30 * 24 * 3600 * 1000);
  res.setHeader('Set-Cookie',
    `sudfa_session=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${30*24*3600}`);
}
function currentUser(req) {
  const m = (req.headers.cookie || '').match(/sudfa_session=([a-f0-9]+)/);
  if (!m) return null;
  const s = db.prepare('SELECT * FROM sessions WHERE token_hash=? AND expires>?').get(sha(m[1]), now());
  if (!s) return null;
  return db.prepare('SELECT * FROM users WHERE id=?').get(s.user_id) || null;
}

// ---------- Super Admin bootstrap (env only, never hardcoded) ----------
(function bootstrapSuperAdmin() {
  const username = process.env.SUPER_ADMIN_USERNAME || 'N1';
  const password = process.env.SUPER_ADMIN_PASSWORD;
  const existing = db.prepare('SELECT * FROM users WHERE username=?').get(username);
  if (existing) {
    if (existing.role !== 'super_admin')
      db.prepare("UPDATE users SET role='super_admin' WHERE id=?").run(existing.id);
    return;
  }
  if (!password) {
    console.warn(`[sudfa] No SUPER_ADMIN_PASSWORD env set — Super Admin "${username}" not created yet.`);
    return;
  }
  const { salt, hash } = hashPassword(password);
  const info = db.prepare(
    "INSERT INTO users(username,pass_hash,salt,country,role,created_at) VALUES(?,?,?,'','super_admin',?)")
    .run(username, hash, salt, now());
  audit(Number(info.lastInsertRowid), 'super_admin.bootstrap', username);
  console.log(`[sudfa] Super Admin "${username}" created from environment variables.`);
})();

// ---------- HTTP plumbing ----------
function sendJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(body);
}
function readBody(req) {
  return new Promise(resolve => {
    let data = '';
    req.on('data', c => { data += c; if (data.length > 1e6) req.destroy(); });
    req.on('end', () => { try { resolve(JSON.parse(data || '{}')); } catch { resolve({}); } });
  });
}
const COUNTRIES = ['السعودية','اليمن','مصر','الإمارات','الكويت','قطر','الأردن','المغرب','الجزائر','تونس','العراق','سوريا','لبنان','فلسطين','عُمان','البحرين','ليبيا','السودان','أخرى'];

async function handle(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  const method = req.method;
  const user = currentUser(req);

  // static frontend
  if (method === 'GET' && (p === '/' || p === '/index.html')) {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(fs.readFileSync(path.join(__dirname, 'public', 'index.html')));
  }
  if (p === '/api/health') return sendJson(res, 200, { ok: true, app: 'sudfa' });
  if (p === '/api/config') return sendJson(res, 200, {
    siteName: getSetting('site_name', 'صدفة'),
    announcement: getSetting('announcement', ''),
    maintenance: getSetting('maintenance', '0') === '1',
    googleEnabled: !!(process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET),
    countries: COUNTRIES,
    ads: db.prepare('SELECT id,name,placement,code FROM ads WHERE enabled=1').all()
  });

  // maintenance gate (admins pass)
  if (getSetting('maintenance', '0') === '1' && !hasPerm(user, 'settings.manage')
      && p.startsWith('/api/') && p !== '/api/login' && p !== '/api/me')
    return sendJson(res, 503, { error: 'الموقع في وضع الصيانة حالياً' });

  // ----- Google OAuth (ready; activates when env keys exist) -----
  if (p === '/auth/google') {
    if (!process.env.GOOGLE_CLIENT_ID)
      return sendJson(res, 501, { error: 'تسجيل Google غير مفعّل بعد: يحتاج GOOGLE_CLIENT_ID و GOOGLE_CLIENT_SECRET من Google Cloud عند النشر' });
    const redirect = process.env.GOOGLE_REDIRECT_URI || `http://localhost:${PORT}/auth/google/callback`;
    const u = 'https://accounts.google.com/o/oauth2/v2/auth?' + new URLSearchParams({
      client_id: process.env.GOOGLE_CLIENT_ID, redirect_uri: redirect,
      response_type: 'code', scope: 'openid email profile' });
    res.writeHead(302, { Location: u }); return res.end();
  }
  if (p === '/auth/google/callback') {
    if (!process.env.GOOGLE_CLIENT_ID || !process.env.GOOGLE_CLIENT_SECRET)
      return sendJson(res, 501, { error: 'Google OAuth غير مهيأ' });
    const code = url.searchParams.get('code');
    const redirect = process.env.GOOGLE_REDIRECT_URI || `http://localhost:${PORT}/auth/google/callback`;
    const tok = await (await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ code, client_id: process.env.GOOGLE_CLIENT_ID,
        client_secret: process.env.GOOGLE_CLIENT_SECRET, redirect_uri: redirect,
        grant_type: 'authorization_code' }) })).json();
    if (!tok.access_token) return sendJson(res, 400, { error: 'فشل تسجيل Google' });
    const profile = await (await fetch('https://openidconnect.googleapis.com/v1/userinfo',
      { headers: { Authorization: 'Bearer ' + tok.access_token } })).json();
    let u = db.prepare('SELECT * FROM users WHERE google_id=? OR email=?').get(profile.sub, profile.email);
    if (!u) {
      const base = (profile.email || 'user').split('@')[0].replace(/[^a-zA-Z0-9_]/g, '') || 'user';
      let name = base, i = 1;
      while (db.prepare('SELECT id FROM users WHERE username=?').get(name)) name = base + (++i);
      const info = db.prepare(
        "INSERT INTO users(username,email,google_id,country,role,created_at) VALUES(?,?,?,'','user',?)")
        .run(name, profile.email, profile.sub, now());
      u = db.prepare('SELECT * FROM users WHERE id=?').get(Number(info.lastInsertRowid));
      audit(u.id, 'user.register.google', name);
    }
    if (u.banned) return sendJson(res, 403, { error: 'الحساب محظور' });
    createSession(res, u.id);
    res.writeHead(302, { Location: '/' }); return res.end();
  }

  // ----- Auth -----
  if (p === '/api/register' && method === 'POST') {
    const b = await readBody(req);
    const username = String(b.username || '').trim();
    const password = String(b.password || '');
    const country = COUNTRIES.includes(b.country) ? b.country : '';
    if (username.length < 3 || password.length < 6)
      return sendJson(res, 400, { error: 'اسم المستخدم ٣ أحرف على الأقل وكلمة المرور ٦ على الأقل' });
    if (db.prepare('SELECT id FROM users WHERE username=?').get(username))
      return sendJson(res, 409, { error: 'اسم المستخدم مستخدم' });
    const { salt, hash } = hashPassword(password);
    const info = db.prepare(
      "INSERT INTO users(username,email,pass_hash,salt,country,role,created_at) VALUES(?,?,?,?,?,'user',?)")
      .run(username, b.email || null, hash, salt, country, now());
    const u = db.prepare('SELECT * FROM users WHERE id=?').get(Number(info.lastInsertRowid));
    audit(u.id, 'user.register', username);
    createSession(res, u.id);
    return sendJson(res, 201, { user: publicUser(u) });
  }
  if (p === '/api/login' && method === 'POST') {
    const b = await readBody(req);
    const u = db.prepare('SELECT * FROM users WHERE username=?').get(String(b.username || '').trim());
    if (!u || !verifyPassword(String(b.password || ''), u.salt, u.pass_hash))
      return sendJson(res, 401, { error: 'بيانات الدخول غير صحيحة' });
    if (u.banned) return sendJson(res, 403, { error: 'الحساب محظور' });
    audit(u.id, 'user.login', u.username);
    createSession(res, u.id);
    return sendJson(res, 200, { user: publicUser(u) });
  }
  if (p === '/api/logout' && method === 'POST') {
    const m = (req.headers.cookie || '').match(/sudfa_session=([a-f0-9]+)/);
    if (m) db.prepare('DELETE FROM sessions WHERE token_hash=?').run(sha(m[1]));
    res.setHeader('Set-Cookie', 'sudfa_session=; HttpOnly; Path=/; Max-Age=0');
    return sendJson(res, 200, { ok: true });
  }
  if (p === '/api/me') return sendJson(res, 200, { user: publicUser(user) });

  // everything below needs login
  if (!user) return sendJson(res, 401, { error: 'سجّل الدخول أولاً' });
  if (user.banned) return sendJson(res, 403, { error: 'الحساب محظور' });

  // ----- Random matching -----
  if (p === '/api/match' && method === 'POST') {
    // already in an active conversation?
    const active = db.prepare(
      "SELECT * FROM conversations WHERE status='active' AND (user_a=? OR user_b=?) ORDER BY id DESC")
      .get(user.id, user.id);
    if (active) return sendJson(res, 200, { matched: true, conversation: convView(active, user) });
    const waiting = db.prepare(`
      SELECT q.user_id FROM queue q JOIN users u ON u.id=q.user_id
      WHERE q.user_id<>? AND u.banned=0
        AND q.user_id NOT IN (SELECT blocked_id FROM blocks WHERE blocker_id=?)
        AND q.user_id NOT IN (SELECT blocker_id FROM blocks WHERE blocked_id=?)
      ORDER BY q.since ASC LIMIT 1`).get(user.id, user.id, user.id);
    if (waiting) {
      db.prepare('DELETE FROM queue WHERE user_id IN (?,?)').run(user.id, waiting.user_id);
      const info = db.prepare(
        "INSERT INTO conversations(user_a,user_b,status,created_at) VALUES(?,?,'active',?)")
        .run(waiting.user_id, user.id, now());
      const conv = db.prepare('SELECT * FROM conversations WHERE id=?').get(Number(info.lastInsertRowid));
      return sendJson(res, 200, { matched: true, conversation: convView(conv, user) });
    }
    db.prepare('INSERT INTO queue(user_id,since) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET since=?')
      .run(user.id, now(), now());
    return sendJson(res, 200, { matched: false, waiting: true });
  }
  if (p === '/api/match/status') {
    const active = db.prepare(
      "SELECT * FROM conversations WHERE status='active' AND (user_a=? OR user_b=?) ORDER BY id DESC")
      .get(user.id, user.id);
    if (active) return sendJson(res, 200, { matched: true, conversation: convView(active, user) });
    const q = db.prepare('SELECT * FROM queue WHERE user_id=?').get(user.id);
    return sendJson(res, 200, { matched: false, waiting: !!q });
  }
  if (p === '/api/match/cancel' && method === 'POST') {
    db.prepare('DELETE FROM queue WHERE user_id=?').run(user.id);
    return sendJson(res, 200, { ok: true });
  }
  function convView(c, me) {
    const otherId = c.user_a === me.id ? c.user_b : c.user_a;
    const other = db.prepare('SELECT * FROM users WHERE id=?').get(otherId);
    return { id: c.id, status: c.status, created_at: c.created_at,
             other: { id: other.id, username: other.username, country: other.country } };
  }

  // ----- Conversations & messages (persisted forever) -----
  if (p === '/api/conversations') {
    const rows = db.prepare(
      'SELECT * FROM conversations WHERE user_a=? OR user_b=? ORDER BY id DESC').all(user.id, user.id);
    return sendJson(res, 200, { conversations: rows.map(c => ({
      ...convView(c, user),
      last: db.prepare('SELECT body,created_at FROM messages WHERE conv_id=? ORDER BY id DESC LIMIT 1').get(c.id) || null
    })) });
  }
  const convMatch = p.match(/^\/api\/conversations\/(\d+)(\/messages|\/end|\/report|\/block)?$/);
  if (convMatch) {
    const conv = db.prepare('SELECT * FROM conversations WHERE id=?').get(Number(convMatch[1]));
    if (!conv || (conv.user_a !== user.id && conv.user_b !== user.id))
      return sendJson(res, 404, { error: 'المحادثة غير موجودة' });
    const action = convMatch[2] || '';
    if (action === '/messages' && method === 'GET') {
      const since = Number(url.searchParams.get('since') || 0);
      const msgs = db.prepare(
        'SELECT id,sender_id,body,created_at FROM messages WHERE conv_id=? AND id>? ORDER BY id ASC')
        .all(conv.id, since);
      return sendJson(res, 200, { messages: msgs, status: conv.status });
    }
    if (action === '/messages' && method === 'POST') {
      if (conv.status !== 'active') return sendJson(res, 400, { error: 'المحادثة منتهية' });
      const b = await readBody(req);
      const body = String(b.body || '').trim().slice(0, 2000);
      if (!body) return sendJson(res, 400, { error: 'رسالة فارغة' });
      const info = db.prepare(
        'INSERT INTO messages(conv_id,sender_id,body,created_at) VALUES(?,?,?,?)')
        .run(conv.id, user.id, body, now());
      return sendJson(res, 201, { message: { id: Number(info.lastInsertRowid),
        sender_id: user.id, body, created_at: now() } });
    }
    if (action === '/end' && method === 'POST') {
      db.prepare("UPDATE conversations SET status='ended' WHERE id=?").run(conv.id);
      return sendJson(res, 200, { ok: true });
    }
    if (action === '/report' && method === 'POST') {
      const b = await readBody(req);
      const otherId = conv.user_a === user.id ? conv.user_b : conv.user_a;
      db.prepare('INSERT INTO reports(reporter_id,reported_id,conv_id,reason,created_at) VALUES(?,?,?,?,?)')
        .run(user.id, otherId, conv.id, String(b.reason || '').slice(0, 300), now());
      audit(user.id, 'report.create', `conv=${conv.id}`);
      return sendJson(res, 201, { ok: true });
    }
    if (action === '/block' && method === 'POST') {
      const otherId = conv.user_a === user.id ? conv.user_b : conv.user_a;
      db.prepare('INSERT OR IGNORE INTO blocks(blocker_id,blocked_id) VALUES(?,?)').run(user.id, otherId);
      db.prepare("UPDATE conversations SET status='ended' WHERE id=?").run(conv.id);
      audit(user.id, 'user.block', `blocked=${otherId}`);
      return sendJson(res, 200, { ok: true });
    }
  }

  // ----- Admin (RBAC enforced server-side) -----
  if (p.startsWith('/api/admin/')) {
    const need = perm => {
      if (!hasPerm(user, perm)) { const e = new Error('صلاحية غير كافية'); e.status = 403; throw e; }
      return true;
    };
    if (p === '/api/admin/stats' && need('stats.view')) {
      const one = q => db.prepare(q).get().c;
      return sendJson(res, 200, {
        users: one('SELECT COUNT(*) c FROM users'),
        conversations: one('SELECT COUNT(*) c FROM conversations'),
        messages: one('SELECT COUNT(*) c FROM messages'),
        openReports: one("SELECT COUNT(*) c FROM reports WHERE status='open'"),
        waiting: one('SELECT COUNT(*) c FROM queue'),
        maintenance: getSetting('maintenance', '0') === '1'
      });
    }
    if (p === '/api/admin/users' && need('users.view')) {
      const rows = db.prepare(
        'SELECT id,username,email,country,role,banned,created_at FROM users ORDER BY id DESC LIMIT 200').all();
      return sendJson(res, 200, { users: rows });
    }
    const userAction = p.match(/^\/api\/admin\/users\/(\d+)\/(ban|unban|role|delete)$/);
    if (userAction && method === 'POST') {
      const target = db.prepare('SELECT * FROM users WHERE id=?').get(Number(userAction[1]));
      if (!target) return sendJson(res, 404, { error: 'المستخدم غير موجود' });
      // Super Admin protection: nobody can ban/delete/demote a super_admin
      if (target.role === 'super_admin')
        return sendJson(res, 403, { error: 'حساب Super Admin محمي من التعديل والحذف وسحب الصلاحيات' });
      const act = userAction[2];
      if ((act === 'ban' || act === 'unban') && need('users.ban')) {
        db.prepare('UPDATE users SET banned=? WHERE id=?').run(act === 'ban' ? 1 : 0, target.id);
        audit(user.id, `admin.user.${act}`, target.username);
        return sendJson(res, 200, { ok: true });
      }
      if (act === 'role') {
        if (user.role !== 'super_admin') return sendJson(res, 403, { error: 'تغيير الأدوار للسوبر أدمن فقط' });
        const b = await readBody(req);
        if (!['admin', 'moderator', 'user'].includes(b.role))
          return sendJson(res, 400, { error: 'دور غير صالح' });
        db.prepare('UPDATE users SET role=? WHERE id=?').run(b.role, target.id);
        audit(user.id, 'admin.user.role', `${target.username} -> ${b.role}`);
        return sendJson(res, 200, { ok: true });
      }
      if (act === 'delete') {
        if (user.role !== 'super_admin') return sendJson(res, 403, { error: 'الحذف للسوبر أدمن فقط' });
        db.prepare('DELETE FROM sessions WHERE user_id=?').run(target.id);
        db.prepare('DELETE FROM queue WHERE user_id=?').run(target.id);
        db.prepare('DELETE FROM users WHERE id=?').run(target.id);
        audit(user.id, 'admin.user.delete', target.username);
        return sendJson(res, 200, { ok: true });
      }
      return; // need() already responded
    }
    if (p === '/api/admin/reports' && need('reports.manage')) {
      const rows = db.prepare(`SELECT r.*, a.username reporter, b.username reported
        FROM reports r LEFT JOIN users a ON a.id=r.reporter_id
        LEFT JOIN users b ON b.id=r.reported_id ORDER BY r.id DESC LIMIT 100`).all();
      return sendJson(res, 200, { reports: rows });
    }
    const repAction = p.match(/^\/api\/admin\/reports\/(\d+)\/resolve$/);
    if (repAction && method === 'POST' && need('reports.manage')) {
      db.prepare("UPDATE reports SET status='resolved' WHERE id=?").run(Number(repAction[1]));
      audit(user.id, 'admin.report.resolve', repAction[1]);
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/settings' && method === 'POST' && need('settings.manage')) {
      const b = await readBody(req);
      for (const k of ['site_name', 'announcement', 'maintenance'])
        if (b[k] !== undefined) setSetting(k, b[k]);
      audit(user.id, 'admin.settings', JSON.stringify(b).slice(0, 200));
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/ads' && method === 'GET' && need('ads.manage'))
      return sendJson(res, 200, { ads: db.prepare('SELECT * FROM ads ORDER BY id DESC').all() });
    if (p === '/api/admin/ads' && method === 'POST' && need('ads.manage')) {
      const b = await readBody(req);
      const info = db.prepare('INSERT INTO ads(name,code,placement,enabled) VALUES(?,?,?,?)')
        .run(String(b.name || 'AdSense'), String(b.code || ''), String(b.placement || 'home'),
             b.enabled === false ? 0 : 1);
      audit(user.id, 'admin.ads.create', String(b.name || ''));
      return sendJson(res, 201, { id: Number(info.lastInsertRowid) });
    }
    const adAction = p.match(/^\/api\/admin\/ads\/(\d+)\/(toggle|delete)$/);
    if (adAction && method === 'POST' && need('ads.manage')) {
      if (adAction[2] === 'toggle')
        db.prepare('UPDATE ads SET enabled=1-enabled WHERE id=?').run(Number(adAction[1]));
      else db.prepare('DELETE FROM ads WHERE id=?').run(Number(adAction[1]));
      audit(user.id, `admin.ads.${adAction[2]}`, adAction[1]);
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/audit' && need('audit.view')) {
      const rows = db.prepare(`SELECT l.*, u.username actor FROM audit_logs l
        LEFT JOIN users u ON u.id=l.actor_id ORDER BY l.id DESC LIMIT 200`).all();
      return sendJson(res, 200, { logs: rows });
    }
    if (p === '/api/admin/backup') {
      if (user.role !== 'super_admin') return sendJson(res, 403, { error: 'النسخ الاحتياطي للسوبر أدمن فقط' });
      audit(user.id, 'admin.backup.download', '');
      db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
      res.writeHead(200, { 'Content-Type': 'application/octet-stream',
        'Content-Disposition': 'attachment; filename="sudfa-backup.db"' });
      return res.end(fs.readFileSync(DB_PATH));
    }
    return sendJson(res, 404, { error: 'غير موجود' });
  }

  return sendJson(res, 404, { error: 'غير موجود' });
}

http.createServer((req, res) => {
  handle(req, res).catch(e => {
    if (res.headersSent) return;
    if (e.status) return sendJson(res, e.status, { error: e.message });
    console.error(e); sendJson(res, 500, { error: 'خطأ في الخادم' });
  });
}).listen(PORT, () => console.log(`[sudfa] listening on http://localhost:${PORT}`));
