// Sudfa — random messaging server.
// Storage: PostgreSQL when DATABASE_URL is set (recommended for production),
// otherwise local SQLite (node:sqlite) with a loud persistence warning.
// Run: SUPER_ADMIN_PASSWORD='...' node server.js   (see README.md)
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');

const PORT = Number(process.env.PORT || 8080);
const IS_PROD = process.env.NODE_ENV === 'production';
const DATABASE_URL = process.env.DATABASE_URL || '';
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'data', 'sudfa.db');
const QUEUE_TTL_MS = 60 * 1000;          // waiting entries expire (C7)
const STALE_ACTIVE_MS = 24 * 3600 * 1000; // auto-end abandoned active chats (C7)
const SESSION_MS = 14 * 24 * 3600 * 1000;
const RETENTION_DAYS = Number(process.env.RETENTION_DAYS || 0); // 0 = keep forever

// ---------------------------------------------------------------- DB layer
let pgPool = null, sqlite = null;
const isPG = !!DATABASE_URL;
if (isPG) {
  let pg;
  try { pg = require('pg'); }
  catch { console.error('[sudfa] DATABASE_URL set but "pg" package missing. Run: npm install'); process.exit(1); }
  pg.types.setTypeParser(20, v => parseInt(v, 10)); // int8 -> number
  const needSsl = /sslmode=require/.test(DATABASE_URL) || process.env.DATABASE_SSL === '1';
  pgPool = new pg.Pool({ connectionString: DATABASE_URL, max: 5,
    ssl: needSsl ? { rejectUnauthorized: process.env.DATABASE_SSL_VERIFY === '1' } : undefined });
} else {
  const { DatabaseSync } = require('node:sqlite');
  fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
  sqlite = new DatabaseSync(DB_PATH);
  sqlite.exec('PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;');
  console.warn('[sudfa] WARNING: using local SQLite at ' + DB_PATH +
    '. On ephemeral hosts (e.g. Render free) data WILL be lost on redeploy/restart.' +
    ' Set DATABASE_URL to a managed PostgreSQL for persistence.');
}
const toPg = sql => { let i = 0; return sql.replace(/\?/g, () => '$' + (++i)); };
async function q(sql, params = []) {           // returns rows array
  if (isPG) return (await pgPool.query(toPg(sql), params)).rows;
  return sqlite.prepare(sql).all(...params);
}
async function one(sql, params = []) { return (await q(sql, params))[0] || null; }
async function run(sql, params = []) {         // returns {lastInsertRowid, changes}
  if (isPG) {
    let s = toPg(sql);
    const insertId = /^\s*INSERT INTO (users|conversations|messages|reports|ads|audit_logs)\b/i.test(sql)
      && !/RETURNING/i.test(sql);
    if (insertId) s += ' RETURNING id';
    const r = await pgPool.query(s, params);
    return { lastInsertRowid: r.rows[0] ? r.rows[0].id : null, changes: r.rowCount };
  }
  const r = sqlite.prepare(sql).run(...params);
  return { lastInsertRowid: Number(r.lastInsertRowid), changes: Number(r.changes) };
}
async function exec(sql) { if (isPG) await pgPool.query(sql); else sqlite.exec(sql); }

async function initDb() {
  const ID = isPG ? 'SERIAL PRIMARY KEY' : 'INTEGER PRIMARY KEY';
  const BIG = isPG ? 'BIGINT' : 'INTEGER';
  await exec(`
  CREATE TABLE IF NOT EXISTS users(
    id ${ID}, username TEXT UNIQUE NOT NULL, email TEXT UNIQUE,
    pass_hash TEXT, salt TEXT, country TEXT DEFAULT '',
    role TEXT DEFAULT 'user' CHECK(role IN ('super_admin','admin','moderator','user')),
    banned INTEGER DEFAULT 0, created_at ${BIG}, last_seen ${BIG} DEFAULT 0);
  CREATE TABLE IF NOT EXISTS sessions(
    token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires ${BIG} NOT NULL);
  CREATE TABLE IF NOT EXISTS queue(
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    since ${BIG} NOT NULL, last_seen ${BIG} NOT NULL DEFAULT 0);
  CREATE TABLE IF NOT EXISTS conversations(
    id ${ID}, user_a INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    user_b INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    status TEXT DEFAULT 'active' CHECK(status IN ('active','ended')),
    created_at ${BIG}, last_activity ${BIG} DEFAULT 0);
  CREATE TABLE IF NOT EXISTS messages(
    id ${ID}, conv_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    body TEXT NOT NULL, created_at ${BIG});
  CREATE TABLE IF NOT EXISTS reports(
    id ${ID}, reporter_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    reported_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    conv_id INTEGER REFERENCES conversations(id) ON DELETE SET NULL,
    reason TEXT, status TEXT DEFAULT 'open' CHECK(status IN ('open','resolved')),
    created_at ${BIG});
  CREATE TABLE IF NOT EXISTS blocks(
    blocker_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    blocked_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY(blocker_id,blocked_id));
  CREATE TABLE IF NOT EXISTS audit_logs(
    id ${ID}, actor_id INTEGER, action TEXT, detail TEXT, created_at ${BIG});
  CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
  CREATE TABLE IF NOT EXISTS ads(
    id ${ID}, name TEXT, code TEXT, placement TEXT, enabled INTEGER DEFAULT 1,
    publisher_id TEXT DEFAULT '', slot_id TEXT DEFAULT '');
  CREATE TABLE IF NOT EXISTS conv_reads(
    conv_id INTEGER NOT NULL, user_id INTEGER NOT NULL, last_read_id INTEGER DEFAULT 0,
    typing_until ${BIG} DEFAULT 0, PRIMARY KEY(conv_id,user_id));
  CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
  CREATE INDEX IF NOT EXISTS idx_conv_a ON conversations(user_a,status);
  CREATE INDEX IF NOT EXISTS idx_conv_b ON conversations(user_b,status);
  CREATE INDEX IF NOT EXISTS idx_msg_conv ON messages(conv_id,id);
  CREATE INDEX IF NOT EXISTS idx_reports_status ON reports(status,id);
  CREATE INDEX IF NOT EXISTS idx_audit_id ON audit_logs(id);
  CREATE INDEX IF NOT EXISTS idx_users_lower ON users(LOWER(username));
  `);
  // migrations for pre-existing SQLite/PG databases (additive only)
  const cols = async t => isPG
    ? (await q('SELECT column_name AS n FROM information_schema.columns WHERE table_name=?', [t])).map(r => r.n)
    : sqlite.prepare(`PRAGMA table_info(${t})`).all().map(r => r.name);
  const addCol = async (t, c, def) => { if (!(await cols(t)).includes(c)) await exec(`ALTER TABLE ${t} ADD COLUMN ${c} ${def}`); };
  await addCol('users', 'last_seen', `${BIG} DEFAULT 0`);
  await addCol('queue', 'last_seen', `${BIG} DEFAULT 0`);
  await addCol('conversations', 'last_activity', `${BIG} DEFAULT 0`);
  await addCol('ads', 'publisher_id', `TEXT DEFAULT ''`);
  await addCol('ads', 'slot_id', `TEXT DEFAULT ''`);
  await exec(`UPDATE conversations SET last_activity=created_at WHERE last_activity=0 OR last_activity IS NULL`);
  await exec(`UPDATE queue SET last_seen=since WHERE last_seen=0 OR last_seen IS NULL`);
  // settings cache
  for (const r of await q('SELECT key,value FROM settings')) settingsCache[r.key] = r.value;
  if (RETENTION_DAYS > 0) { // C8: optional retention purge of old ended chats
    const cutoff = Date.now() - RETENTION_DAYS * 86400e3;
    await run(`DELETE FROM messages WHERE conv_id IN
      (SELECT id FROM conversations WHERE status='ended' AND last_activity<?)`, [cutoff]);
    await run(`DELETE FROM conversations WHERE status='ended' AND last_activity<?`, [cutoff]);
  }
}

// ---------------------------------------------------------------- RBAC
// M14: only permissions that are actually implemented are listed.
const PERMISSIONS = {
  super_admin: ['*'],
  admin: ['users.view','users.ban','reports.manage','ads.manage','stats.view','settings.manage','audit.view'],
  moderator: ['users.view','reports.manage','stats.view'],
  user: []
};
const hasPerm = (user, perm) =>
  !!user && (PERMISSIONS[user.role] || []).some(p => p === '*' || p === perm);
const permList = user => user ? (user.role === 'super_admin'
  ? ['users.view','users.ban','users.role','users.delete','reports.manage','ads.manage',
     'stats.view','settings.manage','audit.view','backup']
  : PERMISSIONS[user.role] || []) : [];

// ---------------------------------------------------------------- helpers
const now = () => Date.now();
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const settingsCache = {};
const getSetting = (k, d = '') => settingsCache[k] !== undefined ? settingsCache[k] : d;
async function setSetting(k, v) {
  settingsCache[k] = String(v);
  await run('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=?',
    [k, String(v), String(v)]);
}
async function audit(actorId, action, detail = '') {
  try { await run('INSERT INTO audit_logs(actor_id,action,detail,created_at) VALUES(?,?,?,?)',
    [actorId || null, action, String(detail).slice(0, 300), now()]); } catch {}
}
const publicUser = u => u && ({ id: u.id, username: u.username, country: u.country,
  role: u.role, banned: !!u.banned, permissions: permList(u) });

// async scrypt with bounded concurrency (C3: no event-loop freeze)
let scryptActive = 0; const scryptWaiters = [];
function scryptAsync(pw, salt) {
  return new Promise((resolve, reject) => {
    const go = () => { scryptActive++;
      crypto.scrypt(pw, salt, 64, (e, h) => { scryptActive--;
        const n = scryptWaiters.shift(); if (n) n();
        e ? reject(e) : resolve(h); }); };
    if (scryptActive < 4) go(); else scryptWaiters.push(go);
  });
}
async function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  return { salt, hash: (await scryptAsync(pw, salt)).toString('hex') };
}
const DUMMY_SALT = '0'.repeat(32), DUMMY_HASH = '0'.repeat(128);
async function verifyPassword(pw, salt, hash) { // M3: constant work even if user missing
  const h = await scryptAsync(pw, salt || DUMMY_SALT);
  const expected = Buffer.from(hash || DUMMY_HASH, 'hex');
  return !!hash && expected.length === h.length && crypto.timingSafeEqual(h, expected);
}

// rate limiting (C3): in-memory sliding buckets
const buckets = new Map();
function rateLimit(key, limit, windowMs) {
  const t = now(); let b = buckets.get(key);
  if (!b || t - b.start > windowMs) { b = { start: t, count: 0 }; buckets.set(key, b); }
  b.count++;
  return b.count <= limit;
}
setInterval(() => { const t = now();
  for (const [k, b] of buckets) if (t - b.start > 3600e3) buckets.delete(k);
}, 600e3).unref();
const clientIp = req => String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '')
  .split(',')[0].trim();
const ipTag = req => sha(clientIp(req)).slice(0, 12); // hashed IP for audit (M13)

const isSecureReq = req => IS_PROD || process.env.COOKIE_SECURE === '1' ||
  req.headers['x-forwarded-proto'] === 'https';
async function createSession(req, res, userId) {
  const token = crypto.randomBytes(32).toString('hex');
  await run('INSERT INTO sessions(token_hash,user_id,expires) VALUES(?,?,?)',
    [sha(token), userId, now() + SESSION_MS]);
  res.setHeader('Set-Cookie',
    `sudfa_session=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${SESSION_MS / 1000}` +
    (isSecureReq(req) ? '; Secure' : ''));
}
async function currentUser(req) {
  const m = (req.headers.cookie || '').match(/sudfa_session=([a-f0-9]+)/);
  if (!m) return null;
  const s = await one('SELECT * FROM sessions WHERE token_hash=? AND expires>?', [sha(m[1]), now()]);
  if (!s) return null;
  const u = await one('SELECT * FROM users WHERE id=?', [s.user_id]);
  if (u && now() - (u.last_seen || 0) > 60e3) // presence (m3), throttled
    run('UPDATE users SET last_seen=? WHERE id=?', [now(), u.id]).catch(() => {});
  return u;
}

// ---------------------------------------------------------------- Super Admin bootstrap (C4)
async function bootstrapSuperAdmin() {
  const username = process.env.SUPER_ADMIN_USERNAME || 'N1';
  const password = process.env.SUPER_ADMIN_PASSWORD;
  const existing = await one('SELECT * FROM users WHERE LOWER(username)=LOWER(?)', [username]);
  if (existing) {
    if (existing.role !== 'super_admin') {
      if (process.env.SUPER_ADMIN_FORCE_PROMOTE === '1') {
        await run("UPDATE users SET role='super_admin' WHERE id=?", [existing.id]);
        await audit(existing.id, 'super_admin.force_promote', username);
        console.warn('[sudfa] Existing account promoted to Super Admin via SUPER_ADMIN_FORCE_PROMOTE=1. Remove that env var now.');
      } else {
        console.warn(`[sudfa] Account "${username}" exists but is NOT super_admin; not auto-promoting. ` +
          'Set SUPER_ADMIN_FORCE_PROMOTE=1 for one boot if this is really you.');
      }
      return;
    }
    if (password && process.env.SUPER_ADMIN_ROTATE_PASSWORD === '1') {
      const { salt, hash } = await hashPassword(password);
      await run('UPDATE users SET pass_hash=?,salt=? WHERE id=?', [hash, salt, existing.id]);
      await run('DELETE FROM sessions WHERE user_id=?', [existing.id]);
      await audit(existing.id, 'super_admin.password_rotated', 'via env flag');
      console.warn('[sudfa] Super Admin password rotated from env. Remove SUPER_ADMIN_ROTATE_PASSWORD now.');
    }
    return;
  }
  if (!password) {
    console.warn(`[sudfa] No SUPER_ADMIN_PASSWORD env set — Super Admin "${username}" not created yet.`);
    return;
  }
  const { salt, hash } = await hashPassword(password);
  const info = await run(
    "INSERT INTO users(username,pass_hash,salt,country,role,created_at) VALUES(?,?,?,'أخرى','super_admin',?)",
    [username, hash, salt, now()]);
  await audit(info.lastInsertRowid, 'super_admin.bootstrap', username);
  console.log(`[sudfa] Super Admin "${username}" created from environment variables.`);
}

// ---------------------------------------------------------------- HTTP plumbing
const INDEX_HTML_EARLY = fs.readFileSync(path.join(__dirname, 'public', 'index.html'));
const _scriptMatch = INDEX_HTML_EARLY.toString('utf8').match(/<script>([\s\S]*)<\/script>/);
const SCRIPT_HASH = _scriptMatch
  ? "'sha256-" + crypto.createHash('sha256').update(_scriptMatch[1]).digest('base64') + "'"
  : "'none'";
const CSP = ["default-src 'self'", `script-src 'self' ${SCRIPT_HASH} https://pagead2.googlesyndication.com`,
  "style-src 'self' 'unsafe-inline'", "img-src 'self' data: https:",
  "frame-src https://googleads.g.doubleclick.net https://tpc.googlesyndication.com",
  "connect-src 'self' https://pagead2.googlesyndication.com",
  "object-src 'none'", "base-uri 'self'", "frame-ancestors 'none'", "form-action 'self'"].join('; ');
function securityHeaders(req, res) {
  res.setHeader('Content-Security-Policy', CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (isSecureReq(req)) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
}
function sendJson(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
}
function readBody(req, maxBytes = 64 * 1024) { // M11: size cap, invalid JSON, content-type
  return new Promise((resolve, reject) => {
    const ct = String(req.headers['content-type'] || '');
    if (ct && !ct.includes('application/json')) {
      const e = new Error('Content-Type يجب أن يكون application/json'); e.status = 415; return reject(e);
    }
    let data = '', size = 0;
    req.on('data', c => { size += c.length;
      if (size > maxBytes) { const e = new Error('الطلب كبير جداً'); e.status = 413; reject(e); req.destroy(); }
      else data += c; });
    req.on('end', () => {
      if (!data) return resolve({});
      try { resolve(JSON.parse(data)); }
      catch { const e = new Error('JSON غير صالح'); e.status = 400; reject(e); }
    });
    req.on('error', reject);
  });
}
const COUNTRIES = ['السعودية','اليمن','مصر','الإمارات','الكويت','قطر','الأردن','المغرب','الجزائر','تونس','العراق','سوريا','لبنان','فلسطين','عُمان','البحرين','ليبيا','السودان','أخرى'];
const USERNAME_RE = /^[A-Za-z0-9_.\-]{3,24}$/;               // C2
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

// static frontend cached with ETag + gzip (M10)
const INDEX_HTML = INDEX_HTML_EARLY;
const INDEX_ETAG = '"' + sha(INDEX_HTML).slice(0, 16) + '"';
const INDEX_GZ = zlib.gzipSync(INDEX_HTML);
const FAVICON = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><text y=".9em" font-size="90">✨</text></svg>');

async function convView(c, me) { // C6: null-safe for deleted partner
  const otherId = c.user_a === me.id ? c.user_b : c.user_a;
  const other = await one('SELECT id,username,country,last_seen FROM users WHERE id=?', [otherId]);
  return { id: c.id, status: c.status, created_at: c.created_at,
    other: other ? { id: other.id, username: other.username, country: other.country || 'أخرى',
                     online: now() - (other.last_seen || 0) < 90e3 }
                 : { id: otherId, username: 'مستخدم محذوف', country: 'أخرى', online: false } };
}
async function deleteUserCascade(targetId) { // C6: no orphans
  const convs = await q('SELECT id FROM conversations WHERE user_a=? OR user_b=?', [targetId, targetId]);
  for (const c of convs) {
    await run('DELETE FROM messages WHERE conv_id=?', [c.id]);
    await run('DELETE FROM conv_reads WHERE conv_id=?', [c.id]);
    await run('UPDATE reports SET conv_id=NULL WHERE conv_id=?', [c.id]);
  }
  await run('DELETE FROM conversations WHERE user_a=? OR user_b=?', [targetId, targetId]);
  await run('UPDATE reports SET reporter_id=NULL WHERE reporter_id=?', [targetId]);
  await run('UPDATE reports SET reported_id=NULL WHERE reported_id=?', [targetId]);
  await run('DELETE FROM blocks WHERE blocker_id=? OR blocked_id=?', [targetId, targetId]);
  await run('DELETE FROM sessions WHERE user_id=?', [targetId]);
  await run('DELETE FROM queue WHERE user_id=?', [targetId]);
  await run('UPDATE audit_logs SET actor_id=NULL WHERE actor_id=?', [targetId]);
  await run('DELETE FROM users WHERE id=?', [targetId]);
}

// encrypted backup helpers (C8)
function encryptBackup(plain, passphrase) {
  const salt = crypto.randomBytes(16), iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(passphrase, salt, 32);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  return JSON.stringify({ format: 'sudfa-backup-encrypted-v1',
    salt: salt.toString('base64'), iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'), data: data.toString('base64') });
}
function decryptBackup(payload, passphrase) {
  const o = JSON.parse(payload);
  if (o.format !== 'sudfa-backup-encrypted-v1') throw new Error('صيغة نسخة غير مدعومة');
  const key = crypto.scryptSync(passphrase, Buffer.from(o.salt, 'base64'), 32);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(o.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(o.tag, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(o.data, 'base64')), decipher.final()]).toString('utf8');
}

async function handle(req, res) {
  securityHeaders(req, res);
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname, method = req.method;
  const user = await currentUser(req);

  // CSRF (C5): every POST needs our custom header or a same-origin Origin
  if (method === 'POST') {
    const origin = req.headers.origin;
    const host = req.headers.host;
    const originOk = !origin || (() => { try { return new URL(origin).host === host; } catch { return false; } })();
    if (!originOk || req.headers['x-sudfa-request'] !== '1')
      return sendJson(res, 403, { error: 'طلب مرفوض (CSRF)' });
  }

  // static frontend (m1: HEAD + favicon handled, unknown paths 404 for everyone)
  if ((method === 'GET' || method === 'HEAD') && (p === '/' || p === '/index.html')) {
    if (req.headers['if-none-match'] === INDEX_ETAG) { res.writeHead(304); return res.end(); }
    const gz = String(req.headers['accept-encoding'] || '').includes('gzip');
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', ETag: INDEX_ETAG,
      'Cache-Control': 'no-cache', ...(gz ? { 'Content-Encoding': 'gzip' } : {}) });
    return res.end(method === 'HEAD' ? undefined : (gz ? INDEX_GZ : INDEX_HTML));
  }
  if (p === '/favicon.ico' || p === '/favicon.svg') {
    res.writeHead(200, { 'Content-Type': 'image/svg+xml', 'Cache-Control': 'public,max-age=86400' });
    return res.end(method === 'HEAD' ? undefined : FAVICON);
  }
  if (p === '/api/health') { // m8: real DB check
    try { await one('SELECT 1 AS ok'); }
    catch { return sendJson(res, 503, { ok: false, db: 'down' }); }
    return sendJson(res, 200, { ok: true, app: 'sudfa', db: isPG ? 'postgres' : 'sqlite',
      persistent: isPG });
  }
  if (p === '/api/config') return sendJson(res, 200, {
    siteName: getSetting('site_name', 'صدفة'),
    announcement: getSetting('announcement', ''),
    maintenance: getSetting('maintenance', '0') === '1',
    countries: COUNTRIES,
    // M6: only structured, validated AdSense units are exposed for rendering
    ads: (await q("SELECT id,name,placement,publisher_id,slot_id FROM ads WHERE enabled=1 AND publisher_id<>'' AND slot_id<>''"))
  });
  // M7: Google OAuth removed by owner decision — routes are gone (404 below)

  // maintenance gate (admins pass)
  if (getSetting('maintenance', '0') === '1' && !hasPerm(user, 'settings.manage')
      && p.startsWith('/api/') && !['/api/login','/api/me','/api/health','/api/config'].includes(p))
    return sendJson(res, 503, { error: 'الموقع في وضع الصيانة حالياً', maintenance: true });

  // ----- Auth -----
  if (p === '/api/register' && method === 'POST') {
    if (!rateLimit('register:' + clientIp(req), 20, 3600e3))
      return sendJson(res, 429, { error: 'محاولات كثيرة، حاول لاحقاً' });
    const b = await readBody(req);
    const username = String(b.username || '').trim();
    const password = String(b.password || '');
    const email = b.email ? String(b.email).trim().toLowerCase() : null;
    const country = COUNTRIES.includes(b.country) ? b.country : 'أخرى'; // m4
    if (!USERNAME_RE.test(username))
      return sendJson(res, 400, { error: 'اسم المستخدم: ٣-٢٤ حرفاً إنجليزياً أو أرقاماً أو _ . -' });
    if (password.length < 8 || password.length > 128)
      return sendJson(res, 400, { error: 'كلمة المرور ٨ أحرف على الأقل' });
    if (email && (email.length > 254 || !EMAIL_RE.test(email)))
      return sendJson(res, 400, { error: 'البريد غير صالح' });
    if (await one('SELECT id FROM users WHERE LOWER(username)=LOWER(?)', [username]))
      return sendJson(res, 409, { error: 'اسم المستخدم مستخدم' });
    if (email && await one('SELECT id FROM users WHERE LOWER(email)=?', [email]))
      return sendJson(res, 409, { error: 'البريد مستخدم' }); // M1
    const { salt, hash } = await hashPassword(password);
    let info;
    try {
      info = await run(
        "INSERT INTO users(username,email,pass_hash,salt,country,role,created_at,last_seen) VALUES(?,?,?,?,?,'user',?,?)",
        [username, email, hash, salt, country, now(), now()]);
    } catch (e) {
      if (/unique|duplicate/i.test(e.message)) return sendJson(res, 409, { error: 'اسم المستخدم أو البريد مستخدم' });
      throw e;
    }
    const u = await one('SELECT * FROM users WHERE id=?', [info.lastInsertRowid]);
    await audit(u.id, 'user.register', `${username} ip=${ipTag(req)}`);
    await createSession(req, res, u.id);
    return sendJson(res, 201, { user: publicUser(u) });
  }
  if (p === '/api/login' && method === 'POST') {
    const b = await readBody(req);
    const username = String(b.username || '').trim().slice(0, 64);
    if (!rateLimit('login:' + clientIp(req) + ':' + username.toLowerCase(), 10, 15 * 60e3) ||
        !rateLimit('login-ip:' + clientIp(req), 60, 15 * 60e3)) {
      await audit(null, 'user.login.rate_limited', `${username} ip=${ipTag(req)}`);
      return sendJson(res, 429, { error: 'محاولات دخول كثيرة، انتظر قليلاً' });
    }
    const u = await one('SELECT * FROM users WHERE LOWER(username)=LOWER(?)', [username]);
    const ok = await verifyPassword(String(b.password || '').slice(0, 128),
      u && u.salt, u && u.pass_hash);
    if (!u || !ok) {
      await audit(u ? u.id : null, 'user.login.failed', `${username} ip=${ipTag(req)}`); // M13
      return sendJson(res, 401, { error: 'بيانات الدخول غير صحيحة' });
    }
    if (u.banned) return sendJson(res, 403, { error: 'الحساب محظور', banned: true });
    await audit(u.id, 'user.login', `${u.username} ip=${ipTag(req)}`);
    await createSession(req, res, u.id);
    return sendJson(res, 200, { user: publicUser(u) });
  }
  if (p === '/api/logout' && method === 'POST') {
    const m = (req.headers.cookie || '').match(/sudfa_session=([a-f0-9]+)/);
    if (m) await run('DELETE FROM sessions WHERE token_hash=?', [sha(m[1])]);
    res.setHeader('Set-Cookie', 'sudfa_session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0' +
      (isSecureReq(req) ? '; Secure' : ''));
    return sendJson(res, 200, { ok: true });
  }
  if (p === '/api/me') return sendJson(res, 200, { user: publicUser(user) }); // M4: banned flag included

  if (!user) return sendJson(res, p.startsWith('/api/') ? 401 : 404,
    { error: p.startsWith('/api/') ? 'سجّل الدخول أولاً' : 'غير موجود' });
  if (p.startsWith('/api/') && user.banned)
    return sendJson(res, 403, { error: 'الحساب محظور', banned: true });

  // account self-service (M2/M4/C8)
  if (p === '/api/change-password' && method === 'POST') {
    const b = await readBody(req);
    if (!await verifyPassword(String(b.currentPassword || ''), user.salt, user.pass_hash))
      return sendJson(res, 401, { error: 'كلمة المرور الحالية غير صحيحة' });
    const np = String(b.newPassword || '');
    if (np.length < 8 || np.length > 128)
      return sendJson(res, 400, { error: 'كلمة المرور الجديدة ٨ أحرف على الأقل' });
    const { salt, hash } = await hashPassword(np);
    await run('UPDATE users SET pass_hash=?,salt=? WHERE id=?', [hash, salt, user.id]);
    await run('DELETE FROM sessions WHERE user_id=?', [user.id]); // logout everywhere
    await audit(user.id, 'user.password_change', '');
    await createSession(req, res, user.id);
    return sendJson(res, 200, { ok: true });
  }
  if (p === '/api/logout-all' && method === 'POST') {
    await run('DELETE FROM sessions WHERE user_id=?', [user.id]);
    await audit(user.id, 'user.logout_all', '');
    return sendJson(res, 200, { ok: true });
  }
  if (p === '/api/delete-account' && method === 'POST') {
    if (user.role === 'super_admin')
      return sendJson(res, 403, { error: 'حساب Super Admin لا يُحذف من هنا' });
    const b = await readBody(req);
    if (!await verifyPassword(String(b.password || ''), user.salt, user.pass_hash))
      return sendJson(res, 401, { error: 'كلمة المرور غير صحيحة' });
    await audit(null, 'user.delete_account', user.username);
    await deleteUserCascade(user.id);
    return sendJson(res, 200, { ok: true });
  }

  // ----- Random matching (C7) -----
  const cleanupQueue = () => run('DELETE FROM queue WHERE last_seen<?', [now() - QUEUE_TTL_MS]);
  const activeConv = () => one(
    "SELECT * FROM conversations WHERE status='active' AND (user_a=? OR user_b=?) ORDER BY id DESC",
    [user.id, user.id]);
  if (p === '/api/match' && method === 'POST') {
    if (!rateLimit('match:' + user.id, 30, 60e3))
      return sendJson(res, 429, { error: 'طلبات مطابقة كثيرة، انتظر قليلاً' });
    const b = await readBody(req).catch(() => ({}));
    await cleanupQueue();
    let active = await activeConv();
    if (active && (b.forceNew || now() - (active.last_activity || active.created_at) > STALE_ACTIVE_MS)) {
      await run("UPDATE conversations SET status='ended' WHERE id=?", [active.id]);
      await audit(user.id, 'conversation.end', `conv=${active.id} forceNew=${!!b.forceNew}`);
      active = null;
    }
    if (active) return sendJson(res, 200, { matched: true, conversation: await convView(active, user) });
    // m2: genuinely random among fresh waiters
    const waiting = await one(`
      SELECT q.user_id FROM queue q JOIN users u ON u.id=q.user_id
      WHERE q.user_id<>? AND u.banned=0 AND q.last_seen>?
        AND q.user_id NOT IN (SELECT blocked_id FROM blocks WHERE blocker_id=?)
        AND q.user_id NOT IN (SELECT blocker_id FROM blocks WHERE blocked_id=?)
      ORDER BY RANDOM() LIMIT 1`, [user.id, now() - QUEUE_TTL_MS, user.id, user.id]);
    if (waiting) {
      await run('DELETE FROM queue WHERE user_id IN (?,?)', [user.id, waiting.user_id]);
      const info = await run(
        "INSERT INTO conversations(user_a,user_b,status,created_at,last_activity) VALUES(?,?,'active',?,?)",
        [waiting.user_id, user.id, now(), now()]);
      const conv = await one('SELECT * FROM conversations WHERE id=?', [info.lastInsertRowid]);
      await audit(user.id, 'conversation.match', `conv=${conv.id}`);
      return sendJson(res, 200, { matched: true, conversation: await convView(conv, user) });
    }
    await run(`INSERT INTO queue(user_id,since,last_seen) VALUES(?,?,?)
      ON CONFLICT(user_id) DO UPDATE SET since=?,last_seen=?`,
      [user.id, now(), now(), now(), now()]);
    return sendJson(res, 200, { matched: false, waiting: true });
  }
  if (p === '/api/match/status') {
    await run('UPDATE queue SET last_seen=? WHERE user_id=?', [now(), user.id]); // heartbeat
    const active = await activeConv();
    if (active) return sendJson(res, 200, { matched: true, conversation: await convView(active, user) });
    const row = await one('SELECT * FROM queue WHERE user_id=? AND last_seen>?',
      [user.id, now() - QUEUE_TTL_MS]);
    return sendJson(res, 200, { matched: false, waiting: !!row });
  }
  if (p === '/api/match/cancel' && method === 'POST') {
    await run('DELETE FROM queue WHERE user_id=?', [user.id]);
    return sendJson(res, 200, { ok: true });
  }

  // ----- Conversations & messages -----
  if (p === '/api/conversations') {
    const limit = Math.min(100, Math.max(1, Number(url.searchParams.get('limit') || 50)));
    const offset = Math.max(0, Number(url.searchParams.get('offset') || 0));
    // M10: single query (no N+1), unread counts (m3)
    const rows = await q(`
      SELECT c.*, o.username AS other_name, o.country AS other_country, o.last_seen AS other_seen,
        (SELECT body FROM messages m WHERE m.conv_id=c.id ORDER BY m.id DESC LIMIT 1) AS last_body,
        (SELECT COUNT(*) FROM messages m WHERE m.conv_id=c.id AND m.sender_id<>?
           AND m.id > COALESCE((SELECT last_read_id FROM conv_reads r
             WHERE r.conv_id=c.id AND r.user_id=?),0)) AS unread
      FROM conversations c
      LEFT JOIN users o ON o.id = CASE WHEN c.user_a=? THEN c.user_b ELSE c.user_a END
      WHERE c.user_a=? OR c.user_b=? ORDER BY c.id DESC LIMIT ? OFFSET ?`,
      [user.id, user.id, user.id, user.id, user.id, limit, offset]);
    return sendJson(res, 200, { conversations: rows.map(c => ({
      id: c.id, status: c.status, created_at: c.created_at, unread: Number(c.unread || 0),
      other: { id: c.user_a === user.id ? c.user_b : c.user_a,
        username: c.other_name || 'مستخدم محذوف', country: c.other_country || 'أخرى',
        online: now() - (c.other_seen || 0) < 90e3 },
      last: c.last_body ? { body: c.last_body } : null })) });
  }
  const convMatch = p.match(/^\/api\/conversations\/(\d+)(\/messages|\/end|\/report|\/block|\/typing)?$/);
  if (convMatch) {
    const conv = await one('SELECT * FROM conversations WHERE id=?', [Number(convMatch[1])]);
    if (!conv || (conv.user_a !== user.id && conv.user_b !== user.id))
      return sendJson(res, 404, { error: 'المحادثة غير موجودة' });
    const action = convMatch[2] || '';
    const otherId = conv.user_a === user.id ? conv.user_b : conv.user_a;
    if (action === '/messages' && method === 'GET') {
      const since = Number(url.searchParams.get('since') || 0);
      const limit = Math.min(200, Math.max(1, Number(url.searchParams.get('limit') || 200)));
      const msgs = await q(
        'SELECT id,sender_id,body,created_at FROM messages WHERE conv_id=? AND id>? ORDER BY id ASC LIMIT ?',
        [conv.id, since, limit]);
      if (msgs.length) await run(`INSERT INTO conv_reads(conv_id,user_id,last_read_id) VALUES(?,?,?)
        ON CONFLICT(conv_id,user_id) DO UPDATE SET last_read_id=?`,
        [conv.id, user.id, msgs[msgs.length - 1].id, msgs[msgs.length - 1].id]);
      const typing = await one(
        'SELECT typing_until FROM conv_reads WHERE conv_id=? AND user_id=?', [conv.id, otherId]);
      return sendJson(res, 200, { messages: msgs, status: conv.status,
        typing: !!(typing && typing.typing_until > now()) });
    }
    if (action === '/typing' && method === 'POST') {
      await run(`INSERT INTO conv_reads(conv_id,user_id,typing_until) VALUES(?,?,?)
        ON CONFLICT(conv_id,user_id) DO UPDATE SET typing_until=?`,
        [conv.id, user.id, now() + 4000, now() + 4000]);
      return sendJson(res, 200, { ok: true });
    }
    if (action === '/messages' && method === 'POST') {
      if (conv.status !== 'active') return sendJson(res, 400, { error: 'المحادثة منتهية' });
      if (!rateLimit('msg:' + user.id, 120, 60e3))
        return sendJson(res, 429, { error: 'رسائل كثيرة بسرعة، انتظر قليلاً' });
      const blocked = await one(
        'SELECT 1 AS x FROM blocks WHERE (blocker_id=? AND blocked_id=?) OR (blocker_id=? AND blocked_id=?)',
        [user.id, otherId, otherId, user.id]);
      if (blocked) return sendJson(res, 403, { error: 'هذه المحادثة محظورة' }); // M12
      const b = await readBody(req);
      const body = String(b.body || '').trim().slice(0, 2000);
      if (!body) return sendJson(res, 400, { error: 'رسالة فارغة' });
      const info = await run(
        'INSERT INTO messages(conv_id,sender_id,body,created_at) VALUES(?,?,?,?)',
        [conv.id, user.id, body, now()]);
      await run('UPDATE conversations SET last_activity=? WHERE id=?', [now(), conv.id]);
      return sendJson(res, 201, { message: { id: info.lastInsertRowid,
        sender_id: user.id, body, created_at: now() } });
    }
    if (action === '/end' && method === 'POST') {
      await run("UPDATE conversations SET status='ended' WHERE id=?", [conv.id]);
      await audit(user.id, 'conversation.end', `conv=${conv.id}`);
      return sendJson(res, 200, { ok: true });
    }
    if (action === '/report' && method === 'POST') {
      if (!rateLimit('report:' + user.id, 10, 3600e3))
        return sendJson(res, 429, { error: 'بلاغات كثيرة، انتظر لاحقاً' });
      const dup = await one(
        "SELECT id FROM reports WHERE reporter_id=? AND conv_id=? AND status='open'",
        [user.id, conv.id]);
      if (dup) return sendJson(res, 409, { error: 'بلاغك عن هذه المحادثة قيد المراجعة' }); // M12
      const b = await readBody(req);
      await run('INSERT INTO reports(reporter_id,reported_id,conv_id,reason,created_at) VALUES(?,?,?,?,?)',
        [user.id, otherId, conv.id, String(b.reason || '').slice(0, 300), now()]);
      await audit(user.id, 'report.create', `conv=${conv.id}`);
      return sendJson(res, 201, { ok: true });
    }
    if (action === '/block' && method === 'POST') {
      await run('INSERT INTO blocks(blocker_id,blocked_id) VALUES(?,?) ON CONFLICT DO NOTHING',
        [user.id, otherId]);
      await run("UPDATE conversations SET status='ended' WHERE id=?", [conv.id]);
      await run('DELETE FROM queue WHERE user_id IN (?,?)', [user.id, otherId]); // M12
      await audit(user.id, 'user.block', `blocked=${otherId}`);
      return sendJson(res, 200, { ok: true });
    }
  }

  // ----- Admin (RBAC enforced server-side) -----
  if (p.startsWith('/api/admin/')) {
    const need = perm => hasPerm(user, perm);
    const deny = () => sendJson(res, 403, { error: 'صلاحية غير كافية' });
    const page = () => ({ limit: Math.min(200, Math.max(1, Number(url.searchParams.get('limit') || 50))),
                          offset: Math.max(0, Number(url.searchParams.get('offset') || 0)) });
    if (p === '/api/admin/stats') {
      if (!need('stats.view')) return deny();
      const one1 = async sql => Number((await one(sql)).c);
      await cleanupQueue();
      return sendJson(res, 200, {
        users: await one1('SELECT COUNT(*) c FROM users'),
        conversations: await one1('SELECT COUNT(*) c FROM conversations'),
        messages: await one1('SELECT COUNT(*) c FROM messages'),
        openReports: await one1("SELECT COUNT(*) c FROM reports WHERE status='open'"),
        waiting: await one1('SELECT COUNT(*) c FROM queue'),
        maintenance: getSetting('maintenance', '0') === '1',
        storage: isPG ? 'postgres' : 'sqlite-ephemeral-warning' });
    }
    if (p === '/api/admin/users') {
      if (!need('users.view')) return deny();
      const { limit, offset } = page();
      const search = String(url.searchParams.get('q') || '').slice(0, 64);
      const rows = await q(
        `SELECT id,username,email,country,role,banned,created_at,last_seen FROM users
         WHERE LOWER(username) LIKE LOWER(?) ORDER BY id DESC LIMIT ? OFFSET ?`,
        ['%' + search + '%', limit, offset]);
      // C8: email only for super_admin
      if (user.role !== 'super_admin') rows.forEach(r => delete r.email);
      return sendJson(res, 200, { users: rows, limit, offset });
    }
    const userAction = p.match(/^\/api\/admin\/users\/(\d+)\/(ban|unban|role|delete|reset-password)$/);
    if (userAction && method === 'POST') {
      const target = await one('SELECT * FROM users WHERE id=?', [Number(userAction[1])]);
      if (!target) return sendJson(res, 404, { error: 'المستخدم غير موجود' });
      if (target.role === 'super_admin')
        return sendJson(res, 403, { error: 'حساب Super Admin محمي من التعديل والحذف وسحب الصلاحيات' });
      const act = userAction[2];
      if (act === 'ban' || act === 'unban') {
        if (!need('users.ban')) return deny();
        await run('UPDATE users SET banned=? WHERE id=?', [act === 'ban' ? 1 : 0, target.id]);
        if (act === 'ban') { // M4: kill sessions + queue immediately
          await run('DELETE FROM sessions WHERE user_id=?', [target.id]);
          await run('DELETE FROM queue WHERE user_id=?', [target.id]);
        }
        await audit(user.id, `admin.user.${act}`, target.username);
        return sendJson(res, 200, { ok: true });
      }
      if (user.role !== 'super_admin')
        return sendJson(res, 403, { error: 'هذا الإجراء للسوبر أدمن فقط' });
      if (act === 'role') {
        const b = await readBody(req);
        if (!['admin', 'moderator', 'user'].includes(b.role))
          return sendJson(res, 400, { error: 'دور غير صالح' });
        await run('UPDATE users SET role=? WHERE id=?', [b.role, target.id]);
        await run('DELETE FROM sessions WHERE user_id=?', [target.id]); // M4
        await audit(user.id, 'admin.user.role', `${target.username} -> ${b.role}`);
        return sendJson(res, 200, { ok: true });
      }
      if (act === 'reset-password') { // M2: admin-assisted recovery (no email infra)
        const temp = crypto.randomBytes(9).toString('base64url');
        const { salt, hash } = await hashPassword(temp);
        await run('UPDATE users SET pass_hash=?,salt=? WHERE id=?', [hash, salt, target.id]);
        await run('DELETE FROM sessions WHERE user_id=?', [target.id]);
        await audit(user.id, 'admin.user.reset_password', target.username);
        return sendJson(res, 200, { ok: true, temporaryPassword: temp,
          note: 'سلّمها للمستخدم بطريقة آمنة واطلب تغييرها فوراً' });
      }
      if (act === 'delete') {
        await audit(user.id, 'admin.user.delete', target.username);
        await deleteUserCascade(target.id);
        return sendJson(res, 200, { ok: true });
      }
    }
    if (p === '/api/admin/reports') {
      if (!need('reports.manage')) return deny();
      const { limit, offset } = page();
      const rows = await q(`SELECT r.*, a.username reporter, b.username reported
        FROM reports r LEFT JOIN users a ON a.id=r.reporter_id
        LEFT JOIN users b ON b.id=r.reported_id ORDER BY r.id DESC LIMIT ? OFFSET ?`,
        [limit, offset]);
      return sendJson(res, 200, { reports: rows, limit, offset });
    }
    const repAction = p.match(/^\/api\/admin\/reports\/(\d+)\/resolve$/);
    if (repAction && method === 'POST') {
      if (!need('reports.manage')) return deny();
      await run("UPDATE reports SET status='resolved' WHERE id=?", [Number(repAction[1])]);
      await audit(user.id, 'admin.report.resolve', repAction[1]);
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/settings' && method === 'GET') { // M8: prefill
      if (!need('settings.manage')) return deny();
      return sendJson(res, 200, { site_name: getSetting('site_name', 'صدفة'),
        announcement: getSetting('announcement', ''),
        maintenance: getSetting('maintenance', '0') });
    }
    if (p === '/api/admin/settings' && method === 'POST') {
      if (!need('settings.manage')) return deny();
      const b = await readBody(req);
      if (b.site_name !== undefined)
        await setSetting('site_name', String(b.site_name).slice(0, 60) || 'صدفة');
      if (b.announcement !== undefined)
        await setSetting('announcement', String(b.announcement).slice(0, 300));
      if (b.maintenance !== undefined)
        await setSetting('maintenance', b.maintenance === '1' || b.maintenance === true ? '1' : '0');
      await audit(user.id, 'admin.settings', Object.keys(b).join(','));
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/ads' && method === 'GET') {
      if (!need('ads.manage')) return deny();
      return sendJson(res, 200, { ads: await q('SELECT * FROM ads ORDER BY id DESC') });
    }
    if (p === '/api/admin/ads' && method === 'POST') {
      if (!need('ads.manage')) return deny();
      const b = await readBody(req);
      // M6: accept structured ids, or extract them from a pasted AdSense snippet;
      // arbitrary script code is never stored/rendered.
      let publisher = String(b.publisher_id || '').trim();
      let slot = String(b.slot_id || '').trim();
      const code = String(b.code || '').slice(0, 4000);
      if (!publisher && code) publisher = (code.match(/ca-pub-\d{10,}/) || [''])[0];
      if (!slot && code) slot = (code.match(/data-ad-slot=["'](\d{6,})["']/) || [])[1] || '';
      if (!/^ca-pub-\d{10,}$/.test(publisher) || !/^\d{6,}$/.test(slot))
        return sendJson(res, 400, { error: 'أدخل Publisher ID بصيغة ca-pub-... وSlot ID رقمي، أو الصق كود AdSense الرسمي' });
      const placement = ['home', 'chat', 'top'].includes(b.placement) ? b.placement : 'home';
      const info = await run(
        'INSERT INTO ads(name,code,placement,enabled,publisher_id,slot_id) VALUES(?,?,?,?,?,?)',
        [String(b.name || 'AdSense').slice(0, 80), '', placement,
         b.enabled === false ? 0 : 1, publisher, slot]);
      await audit(user.id, 'admin.ads.create', String(b.name || ''));
      return sendJson(res, 201, { id: info.lastInsertRowid });
    }
    const adAction = p.match(/^\/api\/admin\/ads\/(\d+)\/(toggle|delete)$/);
    if (adAction && method === 'POST') {
      if (!need('ads.manage')) return deny();
      if (adAction[2] === 'toggle')
        await run('UPDATE ads SET enabled=1-enabled WHERE id=?', [Number(adAction[1])]);
      else await run('DELETE FROM ads WHERE id=?', [Number(adAction[1])]);
      await audit(user.id, `admin.ads.${adAction[2]}`, adAction[1]);
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/audit') {
      if (!need('audit.view')) return deny();
      const { limit, offset } = page();
      const rows = await q(`SELECT l.*, u.username actor FROM audit_logs l
        LEFT JOIN users u ON u.id=l.actor_id ORDER BY l.id DESC LIMIT ? OFFSET ?`,
        [limit, offset]);
      return sendJson(res, 200, { logs: rows, limit, offset });
    }
    if (p === '/api/admin/backup') { // C5/C8: POST only, encrypted full or safe export
      if (method !== 'POST') return sendJson(res, 405, { error: 'استخدم POST' });
      if (user.role !== 'super_admin')
        return sendJson(res, 403, { error: 'النسخ الاحتياطي للسوبر أدمن فقط' });
      const b = await readBody(req);
      const tables = ['users','conversations','messages','reports','blocks','settings','ads','audit_logs'];
      const dump = { format: 'sudfa-backup-v2', exported_at: new Date().toISOString(),
        full: !!b.full, tables: {} };
      for (const t of tables) {
        let rows = await q(`SELECT * FROM ${t}`);
        if (t === 'users' && !b.full)
          rows = rows.map(({ pass_hash, salt, ...rest }) => rest); // safe export: no hashes
        dump.tables[t] = rows;
      }
      await audit(user.id, 'admin.backup.export', b.full ? 'full-encrypted' : 'safe');
      if (b.full) {
        const passphrase = String(b.passphrase || process.env.BACKUP_PASSPHRASE || '');
        if (passphrase.length < 12)
          return sendJson(res, 400, { error: 'النسخة الكاملة تتطلب عبارة مرور ١٢ حرفاً على الأقل للتشفير' });
        res.writeHead(200, { 'Content-Type': 'application/json',
          'Content-Disposition': 'attachment; filename="sudfa-backup-encrypted.json"' });
        return res.end(encryptBackup(JSON.stringify(dump), passphrase));
      }
      res.writeHead(200, { 'Content-Type': 'application/json',
        'Content-Disposition': 'attachment; filename="sudfa-backup-safe.json"' });
      return res.end(JSON.stringify(dump));
    }
    if (p === '/api/admin/restore' && method === 'POST') { // C1: import
      if (user.role !== 'super_admin')
        return sendJson(res, 403, { error: 'الاستعادة للسوبر أدمن فقط' });
      const b = await readBody(req, 10 * 1024 * 1024);
      let dump;
      try {
        dump = b.encrypted
          ? JSON.parse(decryptBackup(String(b.encrypted), String(b.passphrase || '')))
          : b.dump;
      } catch { return sendJson(res, 400, { error: 'فك التشفير فشل: عبارة المرور أو الملف غير صحيح' }); }
      if (!dump || dump.format !== 'sudfa-backup-v2' || !dump.tables)
        return sendJson(res, 400, { error: 'صيغة نسخة غير صالحة' });
      if (b.confirm !== 'RESTORE')
        return sendJson(res, 400, { error: 'أرسل confirm=RESTORE للتأكيد (الاستعادة تستبدل البيانات الحالية عدا حسابك)' });
      const meRow = await one('SELECT * FROM users WHERE id=?', [user.id]);
      for (const t of ['messages','conv_reads','queue','blocks','reports','conversations','ads','audit_logs','settings'])
        await exec(`DELETE FROM ${t}`);
      // keep the restoring admin's own session alive
      const curToken = (req.headers.cookie || '').match(/sudfa_session=([a-f0-9]+)/);
      if (curToken) await run('DELETE FROM sessions WHERE token_hash<>?', [sha(curToken[1])]);
      else await exec('DELETE FROM sessions');
      await run('DELETE FROM users WHERE id<>?', [user.id]);
      const insertRows = async (table, rows, cols) => {
        for (const r of rows || []) {
          const vals = cols.map(c => r[c] === undefined ? null : r[c]);
          await run(`INSERT INTO ${table}(${cols.join(',')}) VALUES(${cols.map(() => '?').join(',')})
            ON CONFLICT DO NOTHING`, vals).catch(() => {});
        }
      };
      await insertRows('users', (dump.tables.users || []).filter(u => u.id !== user.id),
        ['id','username','email','pass_hash','salt','country','role','banned','created_at','last_seen']);
      await insertRows('conversations', dump.tables.conversations,
        ['id','user_a','user_b','status','created_at','last_activity']);
      await insertRows('messages', dump.tables.messages,
        ['id','conv_id','sender_id','body','created_at']);
      await insertRows('reports', dump.tables.reports,
        ['id','reporter_id','reported_id','conv_id','reason','status','created_at']);
      await insertRows('blocks', dump.tables.blocks, ['blocker_id','blocked_id']);
      await insertRows('ads', dump.tables.ads,
        ['id','name','code','placement','enabled','publisher_id','slot_id']);
      await insertRows('audit_logs', dump.tables.audit_logs,
        ['id','actor_id','action','detail','created_at']);
      for (const s of dump.tables.settings || []) await setSetting(s.key, s.value);
      if (isPG) for (const t of ['users','conversations','messages','reports','ads','audit_logs'])
        await exec(`SELECT setval(pg_get_serial_sequence('${t}','id'), COALESCE((SELECT MAX(id) FROM ${t}),1))`);
      await audit(user.id, 'admin.backup.restore', meRow.username);
      return sendJson(res, 200, { ok: true });
    }
    return sendJson(res, 404, { error: 'غير موجود' });
  }

  return sendJson(res, 404, { error: 'غير موجود' });
}

const server = http.createServer((req, res) => {
  handle(req, res).catch(e => {
    if (res.headersSent) return;
    if (e.status) return sendJson(res, e.status, { error: e.message });
    console.error(e); sendJson(res, 500, { error: 'خطأ في الخادم' });
  });
});
async function shutdown(sig) { // m8 graceful shutdown
  console.log(`[sudfa] ${sig} — shutting down`);
  server.close(async () => {
    try { if (pgPool) await pgPool.end(); if (sqlite) sqlite.close(); } catch {}
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 5000).unref();
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

initDb().then(bootstrapSuperAdmin).then(() => {
  server.listen(PORT, () => console.log(
    `[sudfa] listening on http://localhost:${PORT} storage=${isPG ? 'postgres' : 'sqlite'}`));
}).catch(e => { console.error('[sudfa] startup failed', e); process.exit(1); });
