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
const SESSION_IDLE_MS = Number(process.env.SESSION_IDLE_MS || 7 * 24 * 3600 * 1000);
const MAX_SESSIONS_PER_USER = Math.max(1, Number(process.env.MAX_SESSIONS_PER_USER || 5));
const TRUST_PROXY = process.env.TRUST_PROXY === '1' || process.env.TRUST_PROXY === 'true';
const SUPER_ADMIN_USERNAME = process.env.SUPER_ADMIN_USERNAME || 'N1';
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
  // TLS verification ON by default; explicit opt-out only (DATABASE_SSL_VERIFY=0).
  pgPool = new pg.Pool({ connectionString: DATABASE_URL, max: 5,
    connectionTimeoutMillis: 5000, idleTimeoutMillis: 30000, query_timeout: 15000,
    ssl: needSsl ? { rejectUnauthorized: process.env.DATABASE_SSL_VERIFY !== '0' } : undefined });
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
// Transaction context: PG uses a dedicated client; SQLite (single connection)
// serializes whole transactions and makes other requests wait for them.
const { AsyncLocalStorage } = require('async_hooks');
const txALS = new AsyncLocalStorage();
let sqliteTxDone = null; // promise resolved when the open SQLite tx finishes
async function waitSqliteTx() {
  while (!isPG && sqliteTxDone && !txALS.getStore()) await sqliteTxDone;
}
async function withTransaction(fn) {
  if (txALS.getStore()) return fn(); // already inside a transaction
  if (isPG) {
    const client = await pgPool.connect();
    try {
      await client.query('BEGIN');
      const r = await txALS.run({ client }, fn);
      await client.query('COMMIT');
      return r;
    } catch (e) {
      try { await client.query('ROLLBACK'); } catch {}
      throw e;
    } finally { client.release(); }
  }
  await waitSqliteTx();
  let release; sqliteTxDone = new Promise(r => { release = r; });
  try {
    sqlite.exec('BEGIN IMMEDIATE');
    const r = await txALS.run({ sqlite: true }, fn);
    sqlite.exec('COMMIT');
    return r;
  } catch (e) {
    try { sqlite.exec('ROLLBACK'); } catch {}
    throw e;
  } finally { sqliteTxDone = null; release(); }
}
const pgExec = () => { const t = txALS.getStore(); return t && t.client ? t.client : pgPool; };
async function q(sql, params = []) {           // returns rows array
  if (isPG) return (await pgExec().query(toPg(sql), params)).rows;
  await waitSqliteTx();
  return sqlite.prepare(sql).all(...params);
}
async function one(sql, params = []) { return (await q(sql, params))[0] || null; }
async function run(sql, params = []) {         // returns {lastInsertRowid, changes}
  if (isPG) {
    let s = toPg(sql);
    const insertId = /^\s*INSERT INTO (users|conversations|messages|reports|ads|audit_logs|friendships|notifications|rooms|room_messages|room_invites|icebreakers|xp_events|warnings)\b/i.test(sql)
      && !/RETURNING/i.test(sql);
    if (insertId) s += ' RETURNING id';
    const r = await pgExec().query(s, params);
    return { lastInsertRowid: r.rows[0] ? r.rows[0].id : null, changes: r.rowCount };
  }
  await waitSqliteTx();
  const r = sqlite.prepare(sql).run(...params);
  return { lastInsertRowid: Number(r.lastInsertRowid), changes: Number(r.changes) };
}
async function exec(sql) {
  if (isPG) await pgExec().query(sql);
  else { await waitSqliteTx(); sqlite.exec(sql); }
}
const isUniqueViolation = e => !!e && (e.code === '23505' ||
  /unique|duplicate/i.test(String(e.message || '')));

// R6: index health, exposed (names only, no data/secrets) via /api/health.
const uniqueIndexStatus = { ok: true, missing: [] };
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
    user_b INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE CHECK(user_a<>user_b),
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
    blocker_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE CHECK(blocker_id<>blocked_id),
    blocked_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY(blocker_id,blocked_id));
  CREATE TABLE IF NOT EXISTS audit_logs(
    id ${ID}, actor_id INTEGER, action TEXT, detail TEXT, created_at ${BIG});
  CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
  CREATE TABLE IF NOT EXISTS ads(
    id ${ID}, name TEXT, code TEXT, placement TEXT, enabled INTEGER DEFAULT 1,
    publisher_id TEXT DEFAULT '', slot_id TEXT DEFAULT '');
  CREATE TABLE IF NOT EXISTS conv_reads(
    conv_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, last_read_id INTEGER DEFAULT 0,
    typing_until ${BIG} DEFAULT 0, PRIMARY KEY(conv_id,user_id));
  CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
  CREATE INDEX IF NOT EXISTS idx_conv_a ON conversations(user_a,status);
  CREATE INDEX IF NOT EXISTS idx_conv_b ON conversations(user_b,status);
  CREATE INDEX IF NOT EXISTS idx_msg_conv ON messages(conv_id,id);
  CREATE INDEX IF NOT EXISTS idx_reports_status ON reports(status,id);
  CREATE INDEX IF NOT EXISTS idx_audit_id ON audit_logs(id);
  CREATE INDEX IF NOT EXISTS idx_users_lower ON users(LOWER(username));
  CREATE TABLE IF NOT EXISTS friendships(
    id ${ID}, requester_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    addressee_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    initiator_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    status TEXT DEFAULT 'pending' CHECK(status IN ('pending','accepted')),
    created_at ${BIG}, updated_at ${BIG}, UNIQUE(requester_id,addressee_id));
  CREATE TABLE IF NOT EXISTS icebreakers(
    id ${ID}, category TEXT NOT NULL, text_ar TEXT NOT NULL, text_en TEXT NOT NULL,
    enabled INTEGER DEFAULT 1, created_at ${BIG});
  CREATE TABLE IF NOT EXISTS translations(
    hash TEXT NOT NULL, target TEXT NOT NULL, text TEXT NOT NULL, created_at ${BIG},
    PRIMARY KEY(hash,target));
  CREATE TABLE IF NOT EXISTS rooms(
    id ${ID}, name TEXT NOT NULL, topic TEXT DEFAULT '', country TEXT DEFAULT '',
    language TEXT DEFAULT 'ar', max_members INTEGER DEFAULT 50, is_private INTEGER DEFAULT 0,
    owner_id INTEGER REFERENCES users(id) ON DELETE SET NULL, created_at ${BIG});
  CREATE TABLE IF NOT EXISTS room_members(
    room_id INTEGER NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT DEFAULT 'member' CHECK(role IN ('owner','mod','member')),
    joined_at ${BIG}, banned INTEGER DEFAULT 0, PRIMARY KEY(room_id,user_id));
  CREATE TABLE IF NOT EXISTS room_messages(
    id ${ID}, room_id INTEGER NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
    sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    body TEXT NOT NULL, client_msg_id TEXT, kind TEXT DEFAULT 'text', created_at ${BIG});
  CREATE TABLE IF NOT EXISTS room_invites(
    id ${ID}, room_id INTEGER NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
    inviter_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    invitee_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    status TEXT DEFAULT 'pending' CHECK(status IN ('pending','accepted','declined')),
    created_at ${BIG}, UNIQUE(room_id,invitee_id));
  CREATE TABLE IF NOT EXISTS achievements(
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code TEXT NOT NULL, earned_at ${BIG}, PRIMARY KEY(user_id,code));
  CREATE TABLE IF NOT EXISTS xp_events(
    id ${ID}, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL, ref TEXT NOT NULL, points INTEGER NOT NULL, created_at ${BIG},
    UNIQUE(user_id,kind,ref));
  CREATE TABLE IF NOT EXISTS notifications(
    id ${ID}, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    type TEXT NOT NULL, title TEXT NOT NULL, body TEXT DEFAULT '', data TEXT DEFAULT '{}',
    "read" INTEGER DEFAULT 0, created_at ${BIG});
  CREATE TABLE IF NOT EXISTS warnings(
    id ${ID}, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    admin_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    reason TEXT DEFAULT '', created_at ${BIG});
  CREATE INDEX IF NOT EXISTS idx_friend_a ON friendships(requester_id,status);
  CREATE INDEX IF NOT EXISTS idx_friend_b ON friendships(addressee_id,status);
  CREATE INDEX IF NOT EXISTS idx_notif_user ON notifications(user_id,"read",id);
  CREATE INDEX IF NOT EXISTS idx_room_msg ON room_messages(room_id,id);
  CREATE INDEX IF NOT EXISTS idx_room_members_user ON room_members(user_id);
  CREATE INDEX IF NOT EXISTS idx_xp_user ON xp_events(user_id,created_at);
  CREATE INDEX IF NOT EXISTS idx_rooms_created ON rooms(id);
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
  // --- global platform: additive columns only (existing data preserved) ---
  for (const [c, d] of [['language', "TEXT DEFAULT 'ar'"], ['interests', "TEXT DEFAULT '[]'"],
    ['bio', "TEXT DEFAULT ''"], ['avatar_color', "TEXT DEFAULT '#7c3aed'"],
    ['xp', 'INTEGER DEFAULT 0'], ['privacy', "TEXT DEFAULT '{}'"],
    ['notif_prefs', "TEXT DEFAULT '{}'"], ['warnings', 'INTEGER DEFAULT 0'],
    ['banned_until', `${BIG} DEFAULT 0`], ['daily_last', "TEXT DEFAULT ''"],
    ['weekly_stats', "TEXT DEFAULT '{}'"], ['last_partner_id', 'INTEGER'],
    ['last_partner_at', `${BIG} DEFAULT 0`]]) await addCol('users', c, d);
  for (const [c, d] of [['country_pref', "TEXT DEFAULT ''"], ['language_pref', "TEXT DEFAULT ''"],
    ['interests', "TEXT DEFAULT '[]'"]]) await addCol('queue', c, d);
  for (const [c, d] of [['kind', "TEXT DEFAULT 'random'"], ['state', "TEXT DEFAULT 'ACTIVE'"],
    ['ended_at', `${BIG}`], ['end_reason', "TEXT DEFAULT ''"], ['ended_by', 'INTEGER']])
    await addCol('conversations', c, d);
  for (const [c, d] of [['client_msg_id', 'TEXT'], ['reply_to_id', 'INTEGER'],
    ['delivered_at', `${BIG}`], ['read_at', `${BIG}`], ['kind', "TEXT DEFAULT 'text'"]])
    await addCol('messages', c, d);
  for (const [c, d] of [['action_taken', "TEXT DEFAULT ''"], ['room_id', 'INTEGER']])
    await addCol('reports', c, d);
  await exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_msg_client
    ON messages(sender_id,client_msg_id) WHERE client_msg_id IS NOT NULL AND client_msg_id<>''`);
  await exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_room_msg_client
    ON room_messages(sender_id,client_msg_id) WHERE client_msg_id IS NOT NULL AND client_msg_id<>''`);
  await exec(`UPDATE conversations SET kind='random' WHERE kind IS NULL OR kind=''`);
  await exec(`UPDATE conversations SET state=CASE WHEN status='ended' THEN 'ENDED' ELSE 'ACTIVE' END
    WHERE state IS NULL OR state=''`);
  await exec(`UPDATE messages SET kind='text' WHERE kind IS NULL OR kind=''`);
  // reports: allow 'dismissed' on pre-existing DBs (constraint widening only)
  try {
    if (isPG) {
      const cons = await q(`SELECT conname FROM pg_constraint
        WHERE conrelid='reports'::regclass AND contype='c'`);
      for (const c of cons) {
        const def = await one('SELECT pg_get_constraintdef(oid) AS d FROM pg_constraint WHERE conname=?', [c.conname]);
        if (def && /status/.test(def.d) && !/dismissed/.test(def.d)) {
          await exec(`ALTER TABLE reports DROP CONSTRAINT "${c.conname}"`);
          await exec(`ALTER TABLE reports ADD CONSTRAINT reports_status_check
            CHECK(status IN ('open','resolved','dismissed'))`);
        }
      }
    } else {
      const row = sqlite.prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='reports'").get();
      if (row && row.sql && /status/.test(row.sql) && !/dismissed/.test(row.sql)) {
        sqlite.exec(`PRAGMA foreign_keys=OFF;
          ALTER TABLE reports RENAME TO reports_old_mig;
          CREATE TABLE reports(id INTEGER PRIMARY KEY,
            reporter_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            reported_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            conv_id INTEGER REFERENCES conversations(id) ON DELETE SET NULL,
            reason TEXT, status TEXT DEFAULT 'open' CHECK(status IN ('open','resolved','dismissed')),
            created_at INTEGER, action_taken TEXT DEFAULT '', room_id INTEGER);
          INSERT INTO reports(id,reporter_id,reported_id,conv_id,reason,status,created_at,action_taken,room_id)
            SELECT id,reporter_id,reported_id,conv_id,reason,status,created_at,
              COALESCE(action_taken,''),room_id FROM reports_old_mig;
          DROP TABLE reports_old_mig; PRAGMA foreign_keys=ON;`);
      }
    }
  } catch (e) { console.warn('[sudfa] reports status migration skipped:', e.message); }
  await addCol('sessions', 'created_at', `${BIG} DEFAULT 0`);
  await addCol('sessions', 'last_seen', `${BIG} DEFAULT 0`);
  await exec(`CREATE TABLE IF NOT EXISTS room_kicks(
    room_id INTEGER NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kicked_at ${BIG} NOT NULL, PRIMARY KEY(room_id,user_id))`);
  // Case-insensitive uniqueness (H5): only if existing data has no duplicates.
  // R6: never crash existing prod over duplicates, but fail LOUDLY: startup
  // ERROR log + degraded flag in /api/health (unique_indexes_ok=false).
  const tryUniqueIndex = async (name, ddl, dupSql) => {
    try {
      const dup = await one(dupSql);
      if (dup) {
        uniqueIndexStatus.ok = false; uniqueIndexStatus.missing.push(name);
        console.error(`[sudfa] ERROR: unique index ${name} NOT created: duplicate values exist. ` +
          'Case-insensitive uniqueness is NOT enforced until duplicates are resolved and the server restarted. ' +
          '/api/health reports unique_indexes_ok=false (degraded).');
        return;
      }
      await exec(ddl);
    } catch (e) {
      uniqueIndexStatus.ok = false; uniqueIndexStatus.missing.push(name);
      console.error(`[sudfa] ERROR: unique index ${name} could not be created:`, e.message,
        '/api/health reports unique_indexes_ok=false (degraded).');
    }
  };
  await tryUniqueIndex('idx_users_lower_unique',
    'CREATE UNIQUE INDEX IF NOT EXISTS idx_users_lower_unique ON users(LOWER(username))',
    'SELECT LOWER(username) k FROM users GROUP BY LOWER(username) HAVING COUNT(*)>1 LIMIT 1');
  await tryUniqueIndex('idx_users_email_lower_unique',
    'CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower_unique ON users(LOWER(email)) WHERE email IS NOT NULL',
    'SELECT LOWER(email) k FROM users WHERE email IS NOT NULL GROUP BY LOWER(email) HAVING COUNT(*)>1 LIMIT 1');
  await tryUniqueIndex('idx_friend_conv_unique',
    `CREATE UNIQUE INDEX IF NOT EXISTS idx_friend_conv_unique ON conversations(
       (CASE WHEN user_a<user_b THEN user_a ELSE user_b END),
       (CASE WHEN user_a<user_b THEN user_b ELSE user_a END)) WHERE kind='friend'`,
    `SELECT 1 AS k FROM conversations WHERE kind='friend'
     GROUP BY CASE WHEN user_a<user_b THEN user_a ELSE user_b END,
              CASE WHEN user_a<user_b THEN user_b ELSE user_a END
     HAVING COUNT(*)>1 LIMIT 1`);
  // seed icebreakers once
  const ibCount = Number((await one('SELECT COUNT(*) c FROM icebreakers')).c);
  if (ibCount === 0) for (const [category, text_ar, text_en] of ICEBREAKER_SEED)
    await run('INSERT INTO icebreakers(category,text_ar,text_en,enabled,created_at) VALUES(?,?,?,1,?)',
      [category, text_ar, text_en, Date.now()]);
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
  admin: ['users.view','users.ban','users.warn','reports.manage','ads.manage','stats.view',
    'settings.manage','audit.view','rooms.manage','questions.manage','notifications.send',
    'achievements.manage'],
  moderator: ['users.view','users.warn','reports.manage','stats.view'],
  user: []
};
const hasPerm = (user, perm) =>
  !!user && (PERMISSIONS[user.role] || []).some(p => p === '*' || p === perm);
const permList = user => user ? (user.role === 'super_admin'
  ? ['users.view','users.ban','users.warn','users.role','users.delete','reports.manage','ads.manage',
     'stats.view','settings.manage','audit.view','backup','rooms.manage','questions.manage',
     'notifications.send','achievements.manage']
  : PERMISSIONS[user.role] || []) : [];

const LANGUAGES = ['ar','en','fr','es','de','pt','tr','ur','hi','zh','ja','ko','ru','it','nl','fa','id','ms'];
const INTEREST_SUGGESTIONS = ['music','movies','travel','sports','gaming','books','food','tech',
  'art','history','nature','football','anime','photography','science','fashion'];
const ICEBREAKER_CATEGORIES = ['funny','deep','travel','games','life'];
const ICEBREAKER_SEED = [
  ['funny','لو تقدر تاكل أكلة وحدة طول عمرك، وش بتختار؟','If you could eat only one food forever, what would it be?'],
  ['funny','وش أغرب شي صار لك في مكان عام؟','What is the weirdest thing that happened to you in public?'],
  ['funny','لو حيوانك الأليف يقدر يتكلم، وش أول شي بيقوله عنك؟','If your pet could talk, what would it say about you first?'],
  ['funny','وش المهارة عديمة الفايدة اللي تتقنها؟','What useless skill are you secretly great at?'],
  ['funny','لو فزت بمليون اليوم، وش أول شي غبي بتشتريه؟','If you won a million today, what silly thing would you buy first?'],
  ['funny','وش أكثر موقف محرج ما تنساه؟','What is your most unforgettable embarrassing moment?'],
  ['funny','لو حياتك فيلم كوميدي، وش بيكون اسمه؟','If your life were a comedy film, what would it be called?'],
  ['funny','تفضل تطير ولا تصير غير مرئي؟ وليه؟','Would you rather fly or be invisible? Why?'],
  ['deep','وش الشي اللي تتمنى الناس تفهمه عنك؟','What do you wish people understood about you?'],
  ['deep','وش أكبر درس علمتك إياه الحياة؟','What is the biggest lesson life has taught you?'],
  ['deep','لو تقدر ترجع بالزمن وتغير قرار واحد، وش بيكون؟','If you could change one past decision, what would it be?'],
  ['deep','وش معنى السعادة بالنسبة لك؟','What does happiness mean to you?'],
  ['deep','متى آخر مرة حسيت بفخر حقيقي بنفسك؟','When did you last feel truly proud of yourself?'],
  ['deep','وش الخوف اللي ودك تتغلب عليه؟','What fear would you love to overcome?'],
  ['deep','لو عندك سنة وحدة بس تعيشها، كيف بتقضيها؟','If you had only one year left, how would you spend it?'],
  ['deep','وش الشي اللي يخليك تكمل رغم التعب؟','What keeps you going when things get hard?'],
  ['travel','وش أجمل مدينة زرتها؟','What is the most beautiful city you have visited?'],
  ['travel','لو تقدر تسافر أي مكان بكرة، وين بتروح؟','If you could travel anywhere tomorrow, where would you go?'],
  ['travel','تفضل البحر ولا الجبال؟','Do you prefer the sea or the mountains?'],
  ['travel','وش أكلة من بلد ثاني ودك تجربها؟','What food from another country do you want to try?'],
  ['travel','وش أغرب عادة شفتها في بلد ثاني؟','What is the strangest custom you have seen abroad?'],
  ['travel','لو تعيش سنة في بلد ثاني، أي بلد تختار؟','If you lived abroad for a year, which country would you pick?'],
  ['travel','وش الشي اللي ما تسافر بدونه أبداً؟','What do you never travel without?'],
  ['travel','رحلة برية طويلة ولا طيارة سريعة؟','Long road trip or quick flight?'],
  ['games','وش لعبتك المفضلة وليه؟','What is your favorite game and why?'],
  ['games','لو تصمم لعبة، وش بتكون فكرتها؟','If you designed a game, what would it be about?'],
  ['games','تفضل تلعب لحالك ولا مع فريق؟','Do you prefer playing solo or with a team?'],
  ['games','وش أصعب مرحلة أو بوس واجهته؟','What is the hardest level or boss you have faced?'],
  ['games','لو تعيش داخل عالم لعبة، أي لعبة تختار؟','If you lived inside a game world, which game would you choose?'],
  ['games','وش أول لعبة لعبتها في حياتك؟','What was the first game you ever played?'],
  ['games','ألعاب جوال ولا كمبيوتر ولا كونسول؟','Mobile, PC, or console games?'],
  ['games','لو عندك قوة خارقة من لعبة، وش بتختار؟','Which video-game superpower would you pick?'],
  ['life','كيف يبدأ يومك المثالي؟','How does your perfect day start?'],
  ['life','وش الهواية اللي ودك تتعلمها؟','What hobby do you want to learn?'],
  ['life','قهوة ولا شاي؟ وكيف تحبها؟','Coffee or tea? And how do you take it?'],
  ['life','وش أغنية ما تمل منها أبداً؟','What song do you never get tired of?'],
  ['life','لو تقابل نفسك قبل عشر سنوات، وش بتقول لها؟','If you met yourself ten years ago, what would you say?'],
  ['life','وش الشي الصغير اللي يفرحك كل يوم؟','What small thing makes you happy every day?'],
  ['life','تفضل الصباح الباكر ولا سهر الليل؟','Early mornings or late nights?'],
  ['life','وش حلمك اللي تشتغل عليه حالياً؟','What dream are you working on right now?']
];
const BADGES = {
  first_chat: { name_ar: 'أول محادثة', name_en: 'First Chat', icon: '💬' },
  social_10: { name_ar: 'اجتماعي', name_en: 'Social Butterfly', icon: '🦋' },
  first_friend: { name_ar: 'أول صديق', name_en: 'First Friend', icon: '🤝' },
  friends_5: { name_ar: 'دائرة الأصدقاء', name_en: 'Circle of Friends', icon: '👥' },
  room_explorer: { name_ar: 'مستكشف الغرف', name_en: 'Room Explorer', icon: '🏠' },
  globetrotter_5: { name_ar: 'رحّالة', name_en: 'Globetrotter', icon: '🌍' },
  chatter_100: { name_ar: 'ثرثار', name_en: 'Chatterbox', icon: '🗣️' },
  level_5: { name_ar: 'المستوى الخامس', name_en: 'Level 5', icon: '⭐' },
  daily_7: { name_ar: 'أسبوع كامل', name_en: 'Full Week', icon: '📅' }
};

// ---------------------------------------------------------------- helpers
const now = () => Date.now();
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const settingsCache = {};
const getSetting = (k, d = '') => settingsCache[k] !== undefined ? settingsCache[k] : d;
async function rebuildSettingsCache() {
  for (const k of Object.keys(settingsCache)) delete settingsCache[k];
  for (const r of await q('SELECT key,value FROM settings')) settingsCache[r.key] = r.value;
  bannedWordsCache = null;
}
async function setSetting(k, v) {
  await run('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=?',
    [k, String(v), String(v)]);
  settingsCache[k] = String(v);
}
async function audit(actorId, action, detail = '') {
  try { await run('INSERT INTO audit_logs(actor_id,action,detail,created_at) VALUES(?,?,?,?)',
    [actorId || null, action, String(detail).slice(0, 300), now()]); } catch {}
}
const levelFromXp = xp => Math.floor(Math.sqrt(Math.max(0, Number(xp) || 0) / 100)) + 1;
const isBannedUser = u => !!u && (!!u.banned || Number(u.banned_until || 0) > now());
const parseJson = (s, d) => { try { const v = JSON.parse(s || ''); return v ?? d; } catch { return d; } };
const publicUser = u => u && ({ id: u.id, username: u.username, country: u.country,
  role: u.role, banned: isBannedUser(u), banned_until: Number(u.banned_until || 0),
  language: u.language || 'ar', avatar_color: u.avatar_color || '#7c3aed',
  xp: Number(u.xp || 0), level: levelFromXp(u.xp), permissions: permList(u) });

// text-only enforcement: no attachments, calls, data: URLs or base64 blobs
const ATTACHMENT_FIELDS = ['attachment','attachments','file','files','image','images','audio',
  'video','voice','media','call','sticker','gif','document','photo'];
function textOnlyViolation(bodyObj, text) {
  if (bodyObj && ATTACHMENT_FIELDS.some(f => bodyObj[f] !== undefined && bodyObj[f] !== null && bodyObj[f] !== ''))
    return 'صدفة نصية فقط: المرفقات والمكالمات غير مدعومة';
  const t = String(text || '');
  if (/data\s*:\s*[\w.+-]+\/[\w.+-]+/i.test(t) || /;base64,/i.test(t))
    return 'صدفة نصية فقط: لا يمكن إرسال ملفات أو صور مضمّنة';
  for (const tok of t.split(/\s+/))
    if (tok.length >= 200 && /^[A-Za-z0-9+/]+={0,2}$/.test(tok) && /[+/]/.test(tok))
      return 'صدفة نصية فقط: لا يمكن إرسال بيانات مضمّنة';
  return null;
}
// Normalize for matching: NFKD, strip Arabic diacritics/tatweel, zero-width
// chars and separators, so "b a d", "b.a.d", "بـــاد" style evasions match.
const HOMOGLYPH_MAP = { // Cyrillic/Greek lookalikes -> Latin
  '\u0430':'a','\u0435':'e','\u043E':'o','\u0440':'p','\u0441':'c','\u0445':'x','\u0443':'y',
  '\u0456':'i','\u0458':'j','\u0455':'s','\u04BB':'h','\u043A':'k','\u043C':'m','\u0442':'t',
  '\u03B1':'a','\u03B5':'e','\u03BF':'o','\u03C1':'p','\u03C4':'t','\u03C5':'u','\u03C7':'x',
  '\u03B9':'i','\u03BA':'k','\u03BD':'v','\u03C9':'w',
  // Arabic letter variants -> canonical form
  '\u0625':'\u0627','\u0623':'\u0627','\u0622':'\u0627','\u0671':'\u0627',
  '\u0629':'\u0647',
  '\u0649':'\u064A','\u0626':'\u064A','\u06CC':'\u064A',
  '\u0624':'\u0648',
  '\u06A9':'\u0643','\u06AF':'\u0643',
  '\u067E':'\u0628','\u0686':'\u062C','\u06A4':'\u0641',
  // leet-speak
  '0':'o','1':'i','3':'e','4':'a','5':'s','7':'t','8':'b','@':'a','$':'s','!':'i','+':'t' };
const normalizeForMatch = str => String(str || '').normalize('NFKD')
  .replace(/[\u064B-\u0652\u0670\u0640\u200B-\u200D\uFEFF\u00AD]/g, '')
  .toLowerCase().replace(/[\s\S]/g, ch => HOMOGLYPH_MAP[ch] || ch);
// Drop every separator/punctuation so "b a d", "b.a.d", "b-a-d", "b_a_d" match.
const compactForMatch = str => normalizeForMatch(str).replace(/[^\p{L}\p{N}]+/gu, '');
let bannedWordsCache = null; // {raw, words:[compact,...]} compiled once per setting value
function compiledBannedWords() {
  const raw = getSetting('banned_words', '');
  if (bannedWordsCache && bannedWordsCache.raw === raw) return bannedWordsCache.words;
  const words = raw.split(/[\n,،]/).map(w => compactForMatch(w.trim())).filter(w => w.length >= 2);
  bannedWordsCache = { raw, words };
  return words;
}
function applyBannedWords(text) {
  const words = compiledBannedWords();
  const original = String(text || '');
  if (!words.length) return { body: original, blocked: false, hit: false };
  // Build compact normalized text with a map back to original indices.
  let compact = ''; const indexMap = [];
  for (let i = 0; i < original.length; i++) {
    const c = compactForMatch(original[i]);
    for (const ch of c) { compact += ch; indexMap.push(i); }
  }
  const mask = new Array(original.length).fill(false);
  let hit = false;
  for (const w of words) {
    let from = 0;
    for (;;) {
      const at = compact.indexOf(w, from);
      if (at < 0) break;
      hit = true;
      for (let i = indexMap[at]; i <= indexMap[at + w.length - 1]; i++) mask[i] = true;
      from = at + Math.max(1, w.length);
    }
  }
  if (!hit) return { body: original, blocked: false, hit: false };
  let body = '', i = 0;
  while (i < original.length) {
    if (mask[i]) { body += '***'; while (i < original.length && mask[i]) i++; }
    else body += original[i++];
  }
  return { body, blocked: getSetting('banned_words_mode', 'mask') === 'block', hit };
}
async function notify(userId, type, title, body = '', data = {}) {
  try {
    if (!userId) return;
    const u = await one('SELECT notif_prefs FROM users WHERE id=?', [userId]);
    if (!u) return;
    const prefs = parseJson(u.notif_prefs, {});
    if (prefs.all === false || prefs[type] === false) return;
    await run('INSERT INTO notifications(user_id,type,title,body,data,"read",created_at) VALUES(?,?,?,?,?,0,?)',
      [userId, type, String(title).slice(0, 160), String(body).slice(0, 400),
       JSON.stringify(data || {}), now()]);
  } catch {}
}
const achCheckAt = new Map(); // per-process throttle (see multi-instance note)
async function checkAchievements(userId, force = false) {
  try {
    if (!force && now() - (achCheckAt.get(userId) || 0) < 60e3) return;
    achCheckAt.set(userId, now());
    if (achCheckAt.size > 10000) achCheckAt.clear();
    // One round-trip for all counters instead of ~6 queries per message.
    const agg = await one(`SELECT
      (SELECT xp FROM users WHERE id=?) AS xp,
      (SELECT COUNT(*) FROM conversations WHERE user_a=? OR user_b=?) AS convs,
      (SELECT COUNT(*) FROM friendships WHERE status='accepted' AND (requester_id=? OR addressee_id=?)) AS friends,
      (SELECT COUNT(*) FROM room_members WHERE user_id=? AND banned=0) AS rooms,
      (SELECT COUNT(*) FROM messages WHERE sender_id=?) AS msgs,
      (SELECT COUNT(*) FROM xp_events WHERE user_id=? AND kind='daily') AS daily`,
      [userId, userId, userId, userId, userId, userId, userId, userId]);
    if (!agg || agg.xp === null || agg.xp === undefined) return;
    const u = { xp: agg.xp };
    const convs = Number(agg.convs), friends = Number(agg.friends),
      rooms = Number(agg.rooms), msgs = Number(agg.msgs), daily = Number(agg.daily);
    const countryRows = await q(`SELECT DISTINCT o.country AS country FROM conversations c
      JOIN users o ON o.id=CASE WHEN c.user_a=? THEN c.user_b ELSE c.user_a END
      WHERE c.user_a=? OR c.user_b=?`, [userId, userId, userId]);
    const earned = [];
    if (convs >= 1) earned.push('first_chat');
    if (convs >= 10) earned.push('social_10');
    if (friends >= 1) earned.push('first_friend');
    if (friends >= 5) earned.push('friends_5');
    if (rooms >= 1) earned.push('room_explorer');
    if (countryRows.filter(r => COUNTRIES.includes(r.country) && r.country !== 'أخرى').length >= 5) earned.push('globetrotter_5');
    if (msgs >= 100) earned.push('chatter_100');
    if (levelFromXp(u.xp) >= 5) earned.push('level_5');
    if (daily >= 7) earned.push('daily_7');
    for (const code of earned) {
      const r = await run('INSERT INTO achievements(user_id,code,earned_at) VALUES(?,?,?) ON CONFLICT DO NOTHING',
        [userId, code, now()]);
      if (r.changes > 0 && BADGES[code])
        await notify(userId, 'achievement', 'إنجاز جديد ' + BADGES[code].icon,
          BADGES[code].name_ar, { code });
    }
  } catch {}
}
const XP_DAILY_CAPS = { friend: 60, room_join: 25, match: 50, country: 25, message: 20, daily: 10 };
async function awardXp(userId, kind, ref, points) {
  try {
    if (getSetting('maintenance', '0') === '1') return 0; // no XP in maintenance
    const awarded = await withTransaction(async () => {
      // R7: lock the user row so concurrent awards cannot both pass the
      // daily cap (PG READ COMMITTED); SQLite txs are already serialized.
      if (isPG) await one('SELECT id FROM users WHERE id=? FOR UPDATE', [userId]);
      const cap = XP_DAILY_CAPS[kind];
      if (cap !== undefined) {
        const today = Number((await one(
          'SELECT COALESCE(SUM(points),0) c FROM xp_events WHERE user_id=? AND kind=? AND created_at>?',
          [userId, kind, now() - 86400e3])).c);
        if (today + points > cap) return 0;
      }
      const r = await run('INSERT INTO xp_events(user_id,kind,ref,points,created_at) VALUES(?,?,?,?,?) ON CONFLICT DO NOTHING',
        [userId, kind, String(ref), points, now()]);
      if (r.changes > 0) {
        await run('UPDATE users SET xp=COALESCE(xp,0)+? WHERE id=?', [points, userId]);
        return points;
      }
      return 0;
    });
    if (awarded) await checkAchievements(userId, true);
    return awarded;
  } catch {}
  return 0;
}
async function awardDaily(user) {
  if (getSetting('maintenance', '0') === '1' && !hasPerm(user, 'settings.manage')) return;
  const today = new Date().toISOString().slice(0, 10);
  if (!user || user.daily_last === today) return;
  await run('UPDATE users SET daily_last=? WHERE id=?', [today, user.id]).catch(() => {});
  user.daily_last = today;
  await awardXp(user.id, 'daily', today, 10);
}
async function userStats(userId) {
  const cnt = async (sql, p) => Number((await one(sql, p)).c);
  const weekAgo = now() - 7 * 86400e3;
  const [friends, convs, msgs, rooms, weekMsgs, weekConvs, weekXp] = await Promise.all([
    cnt("SELECT COUNT(*) c FROM friendships WHERE status='accepted' AND (requester_id=? OR addressee_id=?)", [userId, userId]),
    cnt('SELECT COUNT(*) c FROM conversations WHERE user_a=? OR user_b=?', [userId, userId]),
    cnt('SELECT COUNT(*) c FROM messages WHERE sender_id=?', [userId]),
    cnt('SELECT COUNT(*) c FROM room_members WHERE user_id=? AND banned=0', [userId]),
    cnt('SELECT COUNT(*) c FROM messages WHERE sender_id=? AND created_at>?', [userId, weekAgo]),
    cnt('SELECT COUNT(*) c FROM conversations WHERE (user_a=? OR user_b=?) AND created_at>?', [userId, userId, weekAgo]),
    cnt('SELECT COALESCE(SUM(points),0) c FROM xp_events WHERE user_id=? AND created_at>?', [userId, weekAgo])]);
  const countryRows = await q(`SELECT DISTINCT o.country AS country FROM conversations c
    JOIN users o ON o.id=CASE WHEN c.user_a=? THEN c.user_b ELSE c.user_a END
    WHERE c.user_a=? OR c.user_b=?`, [userId, userId, userId]);
  const countries = countryRows.map(r => r.country).filter(Boolean);
  return { friends, conversations: convs, messages: msgs, rooms,
    countries: countries.length, countryList: countries,
    weekly: { messages: weekMsgs, conversations: weekConvs, xpEarned: weekXp } };
}
async function achievementsOf(userId) {
  const rows = await q('SELECT code,earned_at FROM achievements WHERE user_id=? ORDER BY earned_at', [userId]);
  const earnedMap = Object.fromEntries(rows.map(r => [r.code, r.earned_at]));
  return Object.entries(BADGES).map(([code, b]) => ({ code, ...b,
    earned: code in earnedMap, earned_at: earnedMap[code] || null }));
}
function profileView(u, { self = false, stats = null, achievements = null } = {}) {
  const privacy = parseJson(u.privacy, {});
  const show = k => self || privacy[k] !== false;
  const v = { id: u.id, username: u.username, role: u.role,
    country: show('show_country') ? (u.country || 'أخرى') : null,
    language: u.language || 'ar',
    bio: show('show_bio') ? (u.bio || '') : null,
    interests: show('show_interests') ? parseJson(u.interests, []) : null,
    avatar_color: u.avatar_color || '#7c3aed',
    xp: Number(u.xp || 0), level: levelFromXp(u.xp),
    online: show('show_online') ? (now() - (u.last_seen || 0) < 90e3) : null,
    created_at: u.created_at };
  if (stats && show('show_stats')) v.stats = stats;
  if (achievements && show('show_achievements')) v.achievements = achievements;
  if (self) { v.privacy = privacy; v.notif_prefs = parseJson(u.notif_prefs, {});
    v.warnings = Number(u.warnings || 0); v.banned = isBannedUser(u);
    v.banned_until = Number(u.banned_until || 0); }
  return v;
}
async function endConversation(conv, endedBy, reason) {
  if (!conv || conv.status === 'ended') return false;
  const state = reason === 'disconnected' ? 'DISCONNECTED' : 'ENDED';
  const r = await run(`UPDATE conversations SET status='ended',state=?,ended_at=?,
    end_reason=?,ended_by=? WHERE id=? AND status='active'`,
    [state, now(), reason || 'ended', endedBy || null, conv.id]);
  if (r.changes > 0) {
    const otherId = endedBy ? (conv.user_a === endedBy ? conv.user_b : conv.user_a) : null;
    if (otherId) await notify(otherId, 'conversation_ended', 'انتهت المحادثة',
      reason === 'disconnected' ? 'انقطع اتصال الطرف الآخر' : 'أنهى الطرف الآخر المحادثة',
      { conversationId: conv.id, reason: reason || 'ended' });
    return true;
  }
  return false;
}
async function checkStaleConversation(conv, meId) {
  if (!conv || conv.status !== 'active' || (conv.kind || 'random') !== 'random') return conv;
  const otherId = conv.user_a === meId ? conv.user_b : conv.user_a;
  const other = await one('SELECT last_seen FROM users WHERE id=?', [otherId]);
  if (other && now() - (other.last_seen || 0) > 90e3 && now() - (conv.created_at || 0) > 10e3) {
    if (await endConversation(conv, meId, 'disconnected'))
      await notify(meId, 'conversation_ended', 'انتهت المحادثة', 'انقطع اتصال الطرف الآخر',
        { conversationId: conv.id, reason: 'disconnected' });
    return await one('SELECT * FROM conversations WHERE id=?', [conv.id]);
  }
  return conv;
}
async function sendFriendRequest(meId, targetId) {
  if (meId === targetId) return { status: 400, error: 'لا يمكنك إضافة نفسك' };
  const target = await one('SELECT * FROM users WHERE id=?', [targetId]);
  if (!target || isBannedUser(target)) return { status: 404, error: 'المستخدم غير موجود' };
  const blocked = await one(`SELECT 1 AS x FROM blocks WHERE
    (blocker_id=? AND blocked_id=?) OR (blocker_id=? AND blocked_id=?)`,
    [meId, targetId, targetId, meId]);
  if (blocked) return { status: 403, error: 'لا يمكن إرسال طلب لهذا المستخدم' };
  const lo = Math.min(meId, targetId), hi = Math.max(meId, targetId);
  const existing = await one('SELECT * FROM friendships WHERE requester_id=? AND addressee_id=?', [lo, hi]);
  if (existing && existing.status === 'accepted')
    return { status: 409, error: 'أنتم أصدقاء بالفعل', friendship: existing };
  if (existing && existing.status === 'pending') {
    if (existing.initiator_id === meId)
      return { status: 409, error: 'الطلب مرسل بالفعل', friendship: existing };
    // mutual request => auto-accept (conditional: only one racer wins)
    const acc = await run("UPDATE friendships SET status='accepted',updated_at=? WHERE id=? AND status='pending'",
      [now(), existing.id]);
    if (acc.changes === 0) {
      const cur = await one('SELECT * FROM friendships WHERE id=?', [existing.id]);
      if (cur && cur.status === 'accepted')
        return { status: 200, accepted: true, mutual: true, friendship: cur };
      return { status: 409, error: 'الطلب لم يعد متاحاً' };
    }
    // XP ref is the stable user pair, so unfriend/re-friend cannot re-farm.
    await awardXp(meId, 'friend', `pair:${lo}:${hi}`, 20);
    await awardXp(targetId, 'friend', `pair:${lo}:${hi}`, 20);
    await notify(targetId, 'friend_accept', 'طلب صداقة مقبول', 'أصبحتم أصدقاء الآن', { userId: meId });
    return { status: 200, accepted: true, mutual: true,
      friendship: await one('SELECT * FROM friendships WHERE id=?', [existing.id]) };
  }
  const tPrivacy = parseJson(target.privacy, {});
  if (tPrivacy.friend_requests === 'nobody')
    return { status: 403, error: 'هذا المستخدم لا يستقبل طلبات صداقة' };
  let info;
  try {
    info = await run(`INSERT INTO friendships(requester_id,addressee_id,initiator_id,status,created_at,updated_at)
      VALUES(?,?,?,'pending',?,?)`, [lo, hi, meId, now(), now()]);
  } catch (e) {
    if (isUniqueViolation(e)) return { status: 409, error: 'الطلب موجود بالفعل' };
    throw e;
  }
  const me = await one('SELECT username FROM users WHERE id=?', [meId]);
  await notify(targetId, 'friend_request', 'طلب صداقة جديد',
    (me ? me.username : 'مستخدم') + ' يريد إضافتك صديقاً', { userId: meId, friendshipId: info.lastInsertRowid });
  return { status: 201, accepted: false,
    friendship: await one('SELECT * FROM friendships WHERE id=?', [info.lastInsertRowid]) };
}

// async scrypt with bounded concurrency (C3: no event-loop freeze)
let scryptActive = 0; const scryptWaiters = [];
function scryptAsync(pw, salt, keylen = 64) {
  return new Promise((resolve, reject) => {
    const go = () => { scryptActive++;
      crypto.scrypt(pw, salt, keylen, (e, h) => { scryptActive--;
        const n = scryptWaiters.shift(); if (n) n();
        e ? reject(e) : resolve(h); }); };
    if (scryptActive < 4) go();
    else if (scryptWaiters.length >= 32) {
      const e = new Error('الخادم مشغول، حاول بعد قليل'); e.status = 503; reject(e);
    } else scryptWaiters.push(go);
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

// rate limiting (C3): in-memory sliding buckets.
// NOTE (multi-instance): buckets, settings/banned-words caches, achievement
// throttles and the translation-cache salt are per-process. Running >1
// instance multiplies effective limits and can serve stale settings; use a
// single instance (current Render setup) or move these to Redis/DB first.
const buckets = new Map();
const MAX_BUCKETS = 10000;
function rateLimit(key, limit, windowMs) {
  const t = now(); let b = buckets.get(key);
  if (!b) {
    if (buckets.size >= MAX_BUCKETS) { // cap memory: prune expired, then oldest
      for (const [k, v] of buckets) if (t - v.start > 3600e3) buckets.delete(k);
      while (buckets.size >= MAX_BUCKETS) buckets.delete(buckets.keys().next().value);
    }
    b = { start: t, count: 0 }; buckets.set(key, b);
  } else if (t - b.start > windowMs) { b.start = t; b.count = 0; }
  b.count++;
  return b.count <= limit;
}
setInterval(() => { const t = now();
  for (const [k, b] of buckets) if (t - b.start > 3600e3) buckets.delete(k);
}, 600e3).unref();
// Failure-only buckets (R7): peek/hit without counting successes.
function bucketPeek(key, windowMs) {
  const b = buckets.get(key);
  if (!b || now() - b.start > windowMs) return 0;
  return b.count;
}
function bucketHit(key, windowMs) {
  const t = now(); let b = buckets.get(key);
  if (!b || t - b.start > windowMs) {
    if (!b && buckets.size >= MAX_BUCKETS) {
      for (const [k, v] of buckets) if (t - v.start > 3600e3) buckets.delete(k);
      while (buckets.size >= MAX_BUCKETS) buckets.delete(buckets.keys().next().value);
    }
    b = { start: t, count: 0 }; buckets.set(key, b);
  }
  return ++b.count;
}
// Only trust X-Forwarded-For behind a known proxy (TRUST_PROXY=1, e.g. Render);
// then the LAST entry is the one our proxy appended (client-spoofed entries
// come first). Otherwise use the socket address and ignore the header.
const clientIp = req => {
  const sock = String(req.socket.remoteAddress || '');
  if (!TRUST_PROXY) return sock;
  const parts = String(req.headers['x-forwarded-for'] || '').split(',')
    .map(x => x.trim()).filter(Boolean);
  const last = parts[parts.length - 1] || '';
  return /^[0-9a-fA-F:.]{3,45}$/.test(last) ? last : sock;
};
const IP_TAG_KEY = process.env.IP_TAG_SECRET || crypto.randomBytes(32).toString('hex');
const ipTag = req => crypto.createHmac('sha256', IP_TAG_KEY)
  .update(clientIp(req)).digest('hex').slice(0, 12); // HMAC IP tag for audit

const isSecureReq = req => IS_PROD || process.env.COOKIE_SECURE === '1' ||
  (TRUST_PROXY && req.headers['x-forwarded-proto'] === 'https');
async function createSession(req, res, userId) {
  const token = crypto.randomBytes(32).toString('hex');
  await run('INSERT INTO sessions(token_hash,user_id,expires,created_at,last_seen) VALUES(?,?,?,?,?)',
    [sha(token), userId, now() + SESSION_MS, now(), now()]);
  // Cap concurrent sessions: keep the just-created one plus the newest
  // MAX-1 others (created_at ties must never evict the newest session).
  await run(`DELETE FROM sessions WHERE user_id=? AND token_hash<>? AND token_hash NOT IN
    (SELECT token_hash FROM sessions WHERE user_id=? AND token_hash<>?
     ORDER BY COALESCE(created_at,0) DESC, expires DESC LIMIT ?)`,
    [userId, sha(token), userId, sha(token), MAX_SESSIONS_PER_USER - 1]).catch(() => {});
  res.setHeader('Set-Cookie',
    `sudfa_session=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${SESSION_MS / 1000}` +
    (isSecureReq(req) ? '; Secure' : ''));
}
async function currentUser(req) {
  const m = (req.headers.cookie || '').match(/sudfa_session=([a-f0-9]+)/);
  if (!m) return null;
  const s = await one('SELECT * FROM sessions WHERE token_hash=? AND expires>?', [sha(m[1]), now()]);
  if (!s) return null;
  if (s.last_seen && now() - s.last_seen > SESSION_IDLE_MS) { // idle timeout
    await run('DELETE FROM sessions WHERE token_hash=?', [s.token_hash]).catch(() => {});
    return null;
  }
  if (!s.last_seen || now() - s.last_seen > 300e3)
    run('UPDATE sessions SET last_seen=? WHERE token_hash=?', [now(), s.token_hash]).catch(() => {});
  const u = await one('SELECT * FROM users WHERE id=?', [s.user_id]);
  if (u && now() - (u.last_seen || 0) > 60e3) { // presence heartbeat, throttled
    u.last_seen = now();
    run('UPDATE users SET last_seen=? WHERE id=?', [now(), u.id]).catch(() => {});
  }
  return u;
}

// ---------------------------------------------------------------- Super Admin bootstrap (C4)
const strongEnvPassword = pw => typeof pw === 'string' && pw.length >= 12 &&
  /[A-Za-z]/.test(pw) && /[0-9]/.test(pw);
async function bootstrapSuperAdmin() {
  const username = SUPER_ADMIN_USERNAME;
  const password = process.env.SUPER_ADMIN_PASSWORD;
  const existing = await one('SELECT * FROM users WHERE LOWER(username)=LOWER(?)', [username]);
  if (existing) {
    if (existing.role !== 'super_admin') {
      if (process.env.SUPER_ADMIN_FORCE_PROMOTE === '1') {
        if (!strongEnvPassword(password)) {
          console.error('[sudfa] SUPER_ADMIN_FORCE_PROMOTE refused: SUPER_ADMIN_PASSWORD must be strong (12+ chars, letters+digits).');
          return;
        }
        // Promote AND reset the password to the env one, so an account that
        // merely occupied the reserved name keeps no access.
        const { salt, hash } = await hashPassword(password);
        await run("UPDATE users SET role='super_admin',pass_hash=?,salt=? WHERE id=?",
          [hash, salt, existing.id]);
        await run('DELETE FROM sessions WHERE user_id=?', [existing.id]);
        await audit(existing.id, 'super_admin.force_promote', username);
        console.warn('[sudfa] Existing account promoted to Super Admin via SUPER_ADMIN_FORCE_PROMOTE=1. Remove that env var now.');
      } else {
        console.warn(`[sudfa] Account "${username}" exists but is NOT super_admin; not auto-promoting. ` +
          'Set SUPER_ADMIN_FORCE_PROMOTE=1 for one boot if this is really you.');
      }
      return;
    }
    if (password && strongEnvPassword(password) && process.env.SUPER_ADMIN_ROTATE_PASSWORD === '1') {
      const { salt, hash } = await hashPassword(password);
      await run('UPDATE users SET pass_hash=?,salt=? WHERE id=?', [hash, salt, existing.id]);
      await run('DELETE FROM sessions WHERE user_id=?', [existing.id]);
      await audit(existing.id, 'super_admin.password_rotated', 'via env flag');
      console.warn('[sudfa] Super Admin password rotated from env. Remove SUPER_ADMIN_ROTATE_PASSWORD now.');
    }
    if (password && process.env.SUPER_ADMIN_ROTATE_PASSWORD === '1' && !strongEnvPassword(password))
      console.error('[sudfa] SUPER_ADMIN_ROTATE_PASSWORD refused: password too weak (12+ chars, letters+digits).');
    return;
  }
  if (!password) {
    console.warn(`[sudfa] No SUPER_ADMIN_PASSWORD env set — Super Admin "${username}" not created yet.`);
    return;
  }
  if (!strongEnvPassword(password)) {
    console.error('[sudfa] SUPER_ADMIN_PASSWORD is too weak (need 12+ chars with letters and digits); Super Admin not created.');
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
    // R5: collect Buffers and decode UTF-8 ONCE, so a multi-byte (Arabic)
    // character split across TCP chunks is never corrupted into U+FFFD.
    const chunks = []; let size = 0;
    req.on('data', c => { size += c.length;
      if (size > maxBytes) { const e = new Error('الطلب كبير جداً'); e.status = 413; reject(e); req.destroy(); }
      else chunks.push(c); });
    req.on('end', () => {
      const data = Buffer.concat(chunks).toString('utf8');
      if (!data) return resolve({});
      try {
        const v = JSON.parse(data);
        if (!v || typeof v !== 'object' || Array.isArray(v)) {
          const e = new Error('جسم الطلب يجب أن يكون كائن JSON'); e.status = 400; return reject(e);
        }
        resolve(v);
      }
      catch { const e = new Error('JSON غير صالح'); e.status = 400; reject(e); }
    });
    req.on('error', reject);
  });
}
// All world countries (ISO 3166-1 alpha-2). Display names via Intl;
// legacy Arabic short names preserved so existing data/matching keep working.
const COUNTRY_CODES = ('AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW').split(' ');
const LEGACY_COUNTRY_NAMES = { SA:'السعودية', YE:'اليمن', EG:'مصر', AE:'الإمارات', KW:'الكويت',
  QA:'قطر', JO:'الأردن', MA:'المغرب', DZ:'الجزائر', TN:'تونس', IQ:'العراق', SY:'سوريا',
  LB:'لبنان', PS:'فلسطين', OM:'عُمان', BH:'البحرين', LY:'ليبيا', SD:'السودان' };
const _dnAr = (() => { try { return new Intl.DisplayNames(['ar'], { type:'region' }); } catch { return null; } })();
const _dnEn = (() => { try { return new Intl.DisplayNames(['en'], { type:'region' }); } catch { return null; } })();
const flagEmoji = code => /^[A-Z]{2}$/.test(code)
  ? String.fromCodePoint(...[...code].map(c => 0x1F1E6 + c.charCodeAt(0) - 65)) : '🌍';
const COUNTRY_META = COUNTRY_CODES.map(code => {
  let ar = LEGACY_COUNTRY_NAMES[code] || '', en = code;
  try { ar = ar || (_dnAr && _dnAr.of(code)) || code; } catch { ar = ar || code; }
  try { en = (_dnEn && _dnEn.of(code)) || code; } catch {}
  return { code, name: ar, nameEn: en, flag: flagEmoji(code) };
}).filter(c => c.name && c.name !== c.code || LEGACY_COUNTRY_NAMES[c.code]);
const COUNTRY_BY_CODE = Object.fromEntries(COUNTRY_META.map(c => [c.code, c]));
const _arabFirst = Object.values(LEGACY_COUNTRY_NAMES);
const COUNTRIES = [..._arabFirst,
  ...COUNTRY_META.map(c => c.name).filter(n => !_arabFirst.includes(n))
    .sort((a, b) => a.localeCompare(b, 'ar')), 'أخرى'];

// --- Automatic country from IP geolocation (never user-editable) ---
const geoCache = new Map(); // ip -> {code, exp}
const isPrivateIp = ip => !ip || /^(::1|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|::ffff:(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.))/.test(ip)
  || /^(fc|fd|fe80)/i.test(ip);
async function detectCountryCode(req) {
  // Server-side override for local testing only (env, never client input).
  const forced = String(process.env.SUDFA_GEO_COUNTRY || '').toUpperCase();
  if (COUNTRY_BY_CODE[forced]) return forced;
  // Trusted proxy country headers (only behind our known proxy).
  if (TRUST_PROXY) {
    const h = String(req.headers['cf-ipcountry'] || req.headers['x-country-code'] || '').toUpperCase();
    if (COUNTRY_BY_CODE[h]) return h;
  }
  const ip = clientIp(req).replace(/^::ffff:/, '');
  if (isPrivateIp(ip)) return null;
  const hit = geoCache.get(ip);
  if (hit && hit.exp > Date.now()) return hit.code;
  let code = null;
  try { // free HTTPS geolocation, country only (no city stored/shown)
    const r = await fetch('https://ipwho.is/' + encodeURIComponent(ip) + '?fields=success,country_code',
      { signal: AbortSignal.timeout(2500) });
    if (r.ok) { const j = await r.json(); if (j && j.success !== false) code = String(j.country_code || '').toUpperCase(); }
  } catch {}
  if (!COUNTRY_BY_CODE[code]) {
    try {
      const r = await fetch('https://ipapi.co/' + encodeURIComponent(ip) + '/country/',
        { signal: AbortSignal.timeout(2500) });
      if (r.ok) code = (await r.text()).trim().toUpperCase();
    } catch {}
  }
  code = COUNTRY_BY_CODE[code] ? code : null;
  if (geoCache.size > 5000) geoCache.clear();
  geoCache.set(ip, { code, exp: Date.now() + (code ? 24 * 3600e3 : 10 * 60e3) });
  return code;
}
async function detectCountryName(req) {
  try { const c = await detectCountryCode(req); return c ? COUNTRY_BY_CODE[c].name : null; }
  catch { return null; }
}
// Refresh a user's country from their current IP; failure keeps the old value.
async function applyGeoCountry(req, user) {
  if (!user) return user;
  const name = await detectCountryName(req);
  if (name && name !== user.country) {
    await run('UPDATE users SET country=? WHERE id=?', [name, user.id]).catch(() => {});
    user.country = name;
  }
  return user;
}
const USERNAME_RE = /^[A-Za-z0-9_.\-]{3,24}$/;               // C2
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

// static frontend cached with ETag + gzip (M10)
const INDEX_HTML = INDEX_HTML_EARLY;
const INDEX_ETAG = '"' + sha(INDEX_HTML).slice(0, 16) + '"';
const INDEX_GZ = zlib.gzipSync(INDEX_HTML);
const FAVICON = fs.readFileSync(path.join(__dirname, 'public', 'app-icon-192.png'));

// ---- input validation (400, never 500) ----
const MAX_ID = 2147483647;
const validId = v => Number.isInteger(v) && v > 0 && v <= MAX_ID;
function parsePageParam(raw, def, max) {
  if (raw === null || raw === undefined || raw === '') return def;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 0 || n > MAX_ID) {
    const e = new Error('معامل ترقيم غير صالح'); e.status = 400; throw e;
  }
  return Math.min(max, Math.max(def === 0 ? 0 : 1, n));
}
const parseLimit = (raw, def = 50, max = 200) => parsePageParam(raw, def, max);
const parseOffset = raw => parsePageParam(raw, 0, 100000);
const parseSince = raw => parsePageParam(raw, 0, MAX_ID);
// Re-auth (step-up) for destructive super-admin actions (H2): the actor must
// send body.confirm_password matching their own current password.
async function confirmPasswordOk(req, res, actor, body) {
  const supplied = String((body && body.confirm_password) || '');
  if (!supplied) { // missing -> 401 prompt, does not burn the failure budget
    sendJson(res, 401, { error: 'أدخل كلمة مرورك الحالية للتأكيد (confirm_password)',
      confirmRequired: true });
    return false;
  }
  // Failure-only limiting: legitimate repeated confirms never lock the admin.
  const key = 'confirm-fail:' + actor.id + ':' + clientIp(req);
  if (bucketPeek(key, 15 * 60e3) >= 10) {
    sendJson(res, 429, { error: 'محاولات تأكيد كثيرة، انتظر قليلاً' }); return false;
  }
  const ok = await verifyPassword(supplied.slice(0, 256), actor.salt, actor.pass_hash);
  if (!ok) {
    bucketHit(key, 15 * 60e3);
    await audit(actor.id, 'admin.confirm_failed', `ip=${ipTag(req)}`);
    sendJson(res, 401, { error: 'أدخل كلمة مرورك الحالية للتأكيد (confirm_password)',
      confirmRequired: true });
    return false;
  }
  buckets.delete(key);
  return true;
}
// Central interaction guard (M3): blocks, global ban, friend-only chats.
async function interactionGuard(meId, otherId, conv) {
  const blocked = await one(
    'SELECT 1 AS x FROM blocks WHERE (blocker_id=? AND blocked_id=?) OR (blocker_id=? AND blocked_id=?)',
    [meId, otherId, otherId, meId]);
  if (blocked) return { status: 403, error: 'هذه المحادثة محظورة' };
  const other = await one('SELECT banned,banned_until FROM users WHERE id=?', [otherId]);
  if (!other) return { status: 404, error: 'المستخدم غير موجود' };
  if (isBannedUser(other)) return { status: 403, error: 'الطرف الآخر محظور من المنصة' };
  if (conv && (conv.kind || 'random') === 'friend') {
    const lo = Math.min(meId, otherId), hi = Math.max(meId, otherId);
    const fr = await one(`SELECT id FROM friendships WHERE requester_id=? AND addressee_id=?
      AND status='accepted'`, [lo, hi]);
    if (!fr) return { status: 403, error: 'لم تعودا صديقين' };
  }
  return null;
}
// Privacy serializer for chat/rooms/blocks (M5): honors show_country/show_online.
function peerView(u) {
  if (!u) return null;
  const privacy = parseJson(u.privacy, {});
  return { id: u.id, username: u.username,
    country: privacy.show_country === false ? null : (u.country || 'أخرى'),
    language: u.language || 'ar', avatar_color: u.avatar_color || '#7c3aed',
    online: privacy.show_online === false ? null : (now() - (u.last_seen || 0) < 90e3) };
}
async function convView(c, me) { // C6: null-safe for deleted partner
  const otherId = c.user_a === me.id ? c.user_b : c.user_a;
  const other = await one('SELECT id,username,country,last_seen,language,avatar_color,privacy FROM users WHERE id=?', [otherId]);
  return { id: c.id, status: c.status, kind: c.kind || 'random',
    state: c.state || (c.status === 'ended' ? 'ENDED' : 'ACTIVE'),
    created_at: c.created_at, ended_at: c.ended_at || null,
    end_reason: c.end_reason || '', ended_by: c.ended_by || null,
    other: other ? peerView(other)
                 : { id: otherId, username: 'مستخدم محذوف', country: 'أخرى', online: false } };
}
async function deleteUserCascade(targetId) { // C6: no orphans, atomic
  return withTransaction(async () => {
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
  for (const sql of [
    'DELETE FROM friendships WHERE requester_id=? OR addressee_id=? OR initiator_id=?',
    'DELETE FROM notifications WHERE user_id=?',
    'DELETE FROM achievements WHERE user_id=?',
    'DELETE FROM xp_events WHERE user_id=?',
    'DELETE FROM warnings WHERE user_id=?',
    'DELETE FROM room_invites WHERE invitee_id=? OR inviter_id=?',
    'DELETE FROM room_messages WHERE sender_id=?',
    'DELETE FROM room_members WHERE user_id=?'])
    // No .catch() inside the transaction: on PG a swallowed error leaves the
    // tx aborted; let the whole cascade roll back instead.
    await run(sql, sql.includes('OR') && sql.includes('friendships') ? [targetId, targetId, targetId]
      : sql.includes('OR') ? [targetId, targetId] : [targetId]);
  await run('DELETE FROM room_kicks WHERE user_id=?', [targetId]);
  const ownedRooms = await q('SELECT id FROM rooms WHERE owner_id=?', [targetId]);
  for (const r of ownedRooms) {
    await run('DELETE FROM room_messages WHERE room_id=?', [r.id]);
    await run('DELETE FROM room_members WHERE room_id=?', [r.id]);
    await run('DELETE FROM room_invites WHERE room_id=?', [r.id]);
    await run('DELETE FROM room_kicks WHERE room_id=?', [r.id]);
    await run('DELETE FROM rooms WHERE id=?', [r.id]);
  }
  await run('DELETE FROM sessions WHERE user_id=?', [targetId]);
  await run('DELETE FROM queue WHERE user_id=?', [targetId]);
  await run('UPDATE audit_logs SET actor_id=NULL WHERE actor_id=?', [targetId]);
  await run('DELETE FROM users WHERE id=?', [targetId]);
  });
}

// encrypted backup helpers (C8)
async function encryptBackup(plain, passphrase) {
  const salt = crypto.randomBytes(16), iv = crypto.randomBytes(12);
  const key = await scryptAsync(passphrase, salt, 32); // async: no loop block
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  return JSON.stringify({ format: 'sudfa-backup-encrypted-v1',
    salt: salt.toString('base64'), iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'), data: data.toString('base64') });
}
async function decryptBackup(payload, passphrase) {
  const o = JSON.parse(payload);
  if (o.format !== 'sudfa-backup-encrypted-v1') throw new Error('صيغة نسخة غير مدعومة');
  const key = await scryptAsync(passphrase, Buffer.from(o.salt, 'base64'), 32);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(o.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(o.tag, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(o.data, 'base64')), decipher.final()]).toString('utf8');
}

async function handle(req, res) {
  securityHeaders(req, res);
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname, method = req.method;
  if (p.split('/').some(seg => /^\d+$/.test(seg) && Number(seg) > MAX_ID))
    return sendJson(res, 400, { error: 'معرف غير صالح' });
  const user = await currentUser(req);

  // CSRF (C5): every mutating request needs our custom header + same-origin Origin
  if (['POST', 'PUT', 'DELETE', 'PATCH'].includes(method)) {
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
  if (p === '/favicon.ico' || p === '/favicon.png') {
    res.writeHead(200, { 'Content-Type': 'image/png', 'Cache-Control': 'public,max-age=86400' });
    return res.end(method === 'HEAD' ? undefined : FAVICON);
  }
  // PWA assets (created by frontend): serve from public/ when present
  const PWA_FILES = { '/manifest.webmanifest': 'application/manifest+json; charset=utf-8',
    '/sw.js': 'text/javascript; charset=utf-8', '/icon.svg': 'image/svg+xml',
    '/logo.png': 'image/png', '/app-icon.png': 'image/png',
    '/app-icon-192.png': 'image/png', '/app-icon-512.png': 'image/png',
    '/apple-touch-icon.png': 'image/png',
    '/NotoKufiArabic-Bold.woff2': 'font/woff2' };
  if ((method === 'GET' || method === 'HEAD') && PWA_FILES[p]) {
    const file = path.join(__dirname, 'public', p.slice(1));
    if (!fs.existsSync(file)) return sendJson(res, 404, { error: 'غير موجود' });
    const data = fs.readFileSync(file);
    res.writeHead(200, { 'Content-Type': PWA_FILES[p],
      'Cache-Control': p === '/sw.js' ? 'no-cache, no-store, must-revalidate'
        : 'public, max-age=86400',
      ...(p === '/sw.js' ? { 'Service-Worker-Allowed': '/' } : {}) });
    return res.end(method === 'HEAD' ? undefined : data);
  }
  // text-only platform: attachment/call/media endpoints do not exist
  if (/^\/api\/.*(upload|attachment|call|voice|video|media|sticker)/i.test(p))
    return sendJson(res, 400, { error: 'صدفة نصية فقط: المرفقات والمكالمات غير مدعومة', textOnly: true });
  if (p === '/api/health') { // m8: real DB check
    try { await one('SELECT 1 AS ok'); }
    catch { return sendJson(res, 503, { ok: false, db: 'down' }); }
    return sendJson(res, 200, { ok: true, app: 'sudfa', db: isPG ? 'postgres' : 'sqlite',
      persistent: isPG, unique_indexes_ok: uniqueIndexStatus.ok,
      degraded: !uniqueIndexStatus.ok,
      ...(uniqueIndexStatus.ok ? {} : { missing_unique_indexes: uniqueIndexStatus.missing }) });
  }
  if (p === '/api/config') return sendJson(res, 200, {
    siteName: getSetting('site_name', 'صدفة'),
    announcement: getSetting('announcement', ''),
    maintenance: getSetting('maintenance', '0') === '1',
    countries: COUNTRIES, countryMeta: COUNTRY_META, countryAuto: true,
    languages: LANGUAGES, interests: INTEREST_SUGGESTIONS,
    icebreakerCategories: ICEBREAKER_CATEGORIES,
    textOnly: true, translationProvider: 'MyMemory',
    // M6: only structured, validated AdSense units are exposed for rendering
    ads: (await q("SELECT id,name,placement,publisher_id,slot_id FROM ads WHERE enabled=1 AND publisher_id<>'' AND slot_id<>''"))
  });
  // M7: Google OAuth removed by owner decision — routes are gone (404 below)

  // maintenance gate (admins pass)
  if (getSetting('maintenance', '0') === '1' && !hasPerm(user, 'settings.manage')
      && p.startsWith('/api/') && !['/api/login','/api/logout','/api/me','/api/health','/api/config'].includes(p))
    return sendJson(res, 503, { error: 'الموقع في وضع الصيانة حالياً', maintenance: true });

  // ----- Auth -----
  if (p === '/api/register' && method === 'POST') {
    if (!rateLimit('register:' + clientIp(req), 20, 3600e3) ||
        !rateLimit('register-global', 300, 3600e3))
      return sendJson(res, 429, { error: 'محاولات كثيرة، حاول لاحقاً' });
    const b = await readBody(req);
    const username = String(b.username || '').trim();
    const password = String(b.password || '');
    const email = b.email ? String(b.email).trim().toLowerCase() : null;
    const country = (await detectCountryName(req)) || 'أخرى'; // auto from IP; client value ignored
    if (!USERNAME_RE.test(username))
      return sendJson(res, 400, { error: 'اسم المستخدم: ٣-٢٤ حرفاً إنجليزياً أو أرقاماً أو _ . -' });
    if (password.length < 8 || password.length > 128)
      return sendJson(res, 400, { error: 'كلمة المرور ٨ أحرف على الأقل' });
    if (email && (email.length > 254 || !EMAIL_RE.test(email)))
      return sendJson(res, 400, { error: 'البريد غير صالح' });
    if (applyBannedWords(username).hit)
      return sendJson(res, 400, { error: 'اسم المستخدم غير مسموح' });
    // Reserved names (incl. the Super Admin name) + generic duplicate error:
    // never reveal whether the username or the email is the taken one.
    const reserved = [SUPER_ADMIN_USERNAME.toLowerCase(), 'admin', 'super_admin', 'sudfa',
      'support', 'administrator', 'system', 'root', 'moderator', 'official', 'mod',
      'superadmin', 'admin1', 'sudfa_admin', 'sudfa_support'];
    // Hash BEFORE existence/reserved checks so response timing does not
    // enumerate which usernames/emails are taken (same scrypt work either way).
    const { salt, hash } = await hashPassword(password);
    if (reserved.includes(username.toLowerCase()) ||
        await one('SELECT id FROM users WHERE LOWER(username)=LOWER(?)', [username]) ||
        (email && await one('SELECT id FROM users WHERE LOWER(email)=?', [email])))
      return sendJson(res, 409, { error: 'اسم المستخدم أو البريد مستخدم' });
    let info;
    try {
      info = await run(
        "INSERT INTO users(username,email,pass_hash,salt,country,role,created_at,last_seen) VALUES(?,?,?,?,?,'user',?,?)",
        [username, email, hash, salt, country, now(), now()]);
    } catch (e) {
      if (/unique|duplicate/i.test(e.message)) return sendJson(res, 409, { error: 'اسم المستخدم أو البريد مستخدم' });
      throw e;
    }
    if (LANGUAGES.includes(b.language))
      await run('UPDATE users SET language=? WHERE id=?', [b.language, info.lastInsertRowid]);
    if (Array.isArray(b.interests))
      await run('UPDATE users SET interests=? WHERE id=?',
        [JSON.stringify([...new Set(b.interests.slice(0, 50)
          .map(x => String(x).trim().slice(0, 30))
          .filter(x => x && !applyBannedWords(x).hit))].slice(0, 10)), info.lastInsertRowid]);
    const u = await one('SELECT * FROM users WHERE id=?', [info.lastInsertRowid]);
    await awardDaily(u);
    await audit(u.id, 'user.register', `${username} ip=${ipTag(req)}`);
    await createSession(req, res, u.id);
    return sendJson(res, 201, { user: publicUser(u) });
  }
  if (p === '/api/login' && method === 'POST') {
    const b = await readBody(req);
    const username = String(b.username || '').trim().slice(0, 64);
    const acct = username.toLowerCase();
    // R7 failure-only limiting: successes never count, and account-wide /
    // global failure volume can only DELAY (never hard-lock) a login, so an
    // attacker cannot lock a victim out of their own account. Hard 429 only
    // for the attacking IP+account pair (10 fails/15m) or IP (60 fails/15m).
    const ipAcctKey = 'login-fail:' + clientIp(req) + ':' + acct;
    const acctKey = 'login-fail-acct:' + acct;
    const ipKey = 'login-fail-ip:' + clientIp(req);
    if (bucketPeek(ipAcctKey, 15 * 60e3) >= 10 || bucketPeek(ipKey, 15 * 60e3) >= 60) {
      await audit(null, 'user.login.rate_limited', `${username} ip=${ipTag(req)}`);
      return sendJson(res, 429, { error: 'محاولات دخول كثيرة، انتظر قليلاً' });
    }
    const acctFails = bucketPeek(acctKey, 15 * 60e3);
    const globalFails = bucketPeek('login-fail-global', 15 * 60e3);
    if (acctFails > 20 || globalFails > 600) // delay only; password still checked
      await new Promise(r => setTimeout(r, 250));
    const u = await one('SELECT * FROM users WHERE LOWER(username)=LOWER(?)', [username]);
    // 256 cap: a Super Admin env password may legitimately exceed 128 chars.
    // verifyPassword does dummy scrypt work when the user/hash is missing,
    // so timing does not enumerate accounts.
    const ok = await verifyPassword(String(b.password || '').slice(0, 256),
      u && u.salt, u && u.pass_hash);
    if (!u || !ok) {
      const fails = bucketHit(ipAcctKey, 15 * 60e3);
      bucketHit(acctKey, 15 * 60e3);
      bucketHit(ipKey, 15 * 60e3);
      bucketHit('login-fail-global', 15 * 60e3);
      if (fails > 2) // progressive delay for the failing IP+account pair
        await new Promise(r => setTimeout(r, Math.min(1000, 50 * 2 ** (fails - 3))));
      await audit(u ? u.id : null, 'user.login.failed', `${username} ip=${ipTag(req)}`); // M13
      if (fails >= 10)
        return sendJson(res, 429, { error: 'محاولات دخول كثيرة، انتظر قليلاً' });
      return sendJson(res, 401, { error: 'بيانات الدخول غير صحيحة' });
    }
    // Success resets the account buckets (victim is never punished for
    // an attacker's failures once they prove the password).
    buckets.delete(ipAcctKey);
    buckets.delete(acctKey);
    if (isBannedUser(u)) return sendJson(res, 403, { error: 'الحساب محظور', banned: true,
      banned_until: Number(u.banned_until || 0) });
    await run('UPDATE users SET last_seen=? WHERE id=?', [now(), u.id]);
    await applyGeoCountry(req, u);
    await awardDaily(u);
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
  if (p === '/api/me') { // M4: banned flag included
    if (user && !isBannedUser(user)) { await applyGeoCountry(req, user); await awardDaily(user); }
    const fresh = user ? await one('SELECT * FROM users WHERE id=?', [user.id]) : null;
    const unread = user ? Number((await one(
      'SELECT COUNT(*) c FROM notifications WHERE user_id=? AND "read"=0', [user.id])).c) : 0;
    return sendJson(res, 200, { user: publicUser(fresh || user),
      unreadNotifications: unread, notificationsUnread: unread });
  }

  if (!user) return sendJson(res, p.startsWith('/api/') ? 401 : 404,
    { error: p.startsWith('/api/') ? 'سجّل الدخول أولاً' : 'غير موجود' });
  if (p.startsWith('/api/') && isBannedUser(user))
    return sendJson(res, 403, { error: 'الحساب محظور', banned: true,
      banned_until: Number(user.banned_until || 0) });

  // account self-service (M2/M4/C8)
  if (p === '/api/change-password' && method === 'POST') {
    if (!rateLimit('change-pw:' + user.id, 5, 3600e3))
      return sendJson(res, 429, { error: 'محاولات كثيرة، انتظر لاحقاً' });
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
    if (!rateLimit('delete-acct:' + user.id, 5, 3600e3))
      return sendJson(res, 429, { error: 'محاولات كثيرة، انتظر لاحقاً' });
    if (user.role === 'super_admin')
      return sendJson(res, 403, { error: 'حساب Super Admin لا يُحذف من هنا' });
    const b = await readBody(req);
    if (!await verifyPassword(String(b.password || ''), user.salt, user.pass_hash))
      return sendJson(res, 401, { error: 'كلمة المرور غير صحيحة' });
    await audit(null, 'user.delete_account', user.username);
    await deleteUserCascade(user.id);
    return sendJson(res, 200, { ok: true });
  }

  // ----- Profile / XP / achievements -----
  if (p === '/api/profile' && method === 'GET') {
    const stats = await userStats(user.id);
    await run('UPDATE users SET weekly_stats=? WHERE id=?',
      [JSON.stringify(stats.weekly), user.id]).catch(() => {});
    const fresh = await one('SELECT * FROM users WHERE id=?', [user.id]);
    return sendJson(res, 200, { profile: profileView(fresh, { self: true, stats,
      achievements: await achievementsOf(user.id) }) });
  }
  if (p === '/api/profile' && (method === 'PUT' || method === 'POST')) {
    const b = await readBody(req);
    const sets = [], vals = [];
    const set = (col, v) => { sets.push(col + '=?'); vals.push(v); };
    if (b.language !== undefined) {
      if (!LANGUAGES.includes(b.language)) return sendJson(res, 400, { error: 'لغة غير مدعومة' });
      set('language', b.language);
    }
    if (b.country !== undefined && String(b.country).trim() !== String(user.country || '')) {
      // Country is detected automatically from IP and cannot be changed manually.
      return sendJson(res, 403, { error: 'الدولة تُحدَّد تلقائياً من موقعك ولا يمكن تغييرها يدوياً', countryAuto: true });
    }
    if (b.bio !== undefined) {
      const bio = String(b.bio).trim().slice(0, 300);
      const v = textOnlyViolation(null, bio); if (v) return sendJson(res, 400, { error: v });
      set('bio', applyBannedWords(bio).body);
    }
    if (b.interests !== undefined) {
      if (!Array.isArray(b.interests)) return sendJson(res, 400, { error: 'الاهتمامات يجب أن تكون قائمة' });
      const list = [...new Set(b.interests.slice(0, 50)
        .map(x => String(x).trim().slice(0, 30))
        .filter(x => x && !applyBannedWords(x).hit))].slice(0, 10);
      set('interests', JSON.stringify(list));
    }
    if (b.avatar_color !== undefined) {
      if (!/^#[0-9a-fA-F]{6}$/.test(String(b.avatar_color)))
        return sendJson(res, 400, { error: 'لون غير صالح (مثال #7c3aed)' });
      set('avatar_color', String(b.avatar_color));
    }
    if (b.privacy !== undefined) {
      if (typeof b.privacy !== 'object' || !b.privacy) return sendJson(res, 400, { error: 'خصوصية غير صالحة' });
      const cur = parseJson(user.privacy, {});
      for (const k of ['show_country','show_bio','show_interests','show_stats','show_online','show_achievements'])
        if (b.privacy[k] !== undefined) cur[k] = !!b.privacy[k];
      if (b.privacy.friend_requests !== undefined) {
        if (!['everyone','nobody'].includes(b.privacy.friend_requests))
          return sendJson(res, 400, { error: 'إعداد طلبات الصداقة: everyone أو nobody' });
        cur.friend_requests = b.privacy.friend_requests;
      }
      set('privacy', JSON.stringify(cur));
    }
    if (b.notif_prefs !== undefined) {
      if (typeof b.notif_prefs !== 'object' || !b.notif_prefs)
        return sendJson(res, 400, { error: 'تفضيلات إشعارات غير صالحة' });
      const cur = parseJson(user.notif_prefs, {});
      for (const [k, v] of Object.entries(b.notif_prefs))
        if (/^[a-z_]{1,40}$/.test(k)) cur[k] = !!v;
      set('notif_prefs', JSON.stringify(cur));
    }
    if (sets.length) await run(`UPDATE users SET ${sets.join(',')} WHERE id=?`, [...vals, user.id]);
    const fresh = await one('SELECT * FROM users WHERE id=?', [user.id]);
    return sendJson(res, 200, { ok: true, profile: profileView(fresh, { self: true,
      stats: await userStats(user.id), achievements: await achievementsOf(user.id) }) });
  }
  const userProfileMatch = p.match(/^\/api\/users\/(\d+)\/profile$/);
  if (userProfileMatch && method === 'GET') {
    const target = await one('SELECT * FROM users WHERE id=?', [Number(userProfileMatch[1])]);
    if (!target) return sendJson(res, 404, { error: 'المستخدم غير موجود' });
    const lo = Math.min(user.id, target.id), hi = Math.max(user.id, target.id);
    const fr = user.id === target.id ? null
      : await one('SELECT * FROM friendships WHERE requester_id=? AND addressee_id=?', [lo, hi]);
    return sendJson(res, 200, { profile: profileView(target, { self: user.id === target.id,
      stats: await userStats(target.id), achievements: await achievementsOf(target.id) }),
      isFriend: !!(fr && fr.status === 'accepted'),
      friendStatus: fr ? fr.status : null,
      friendInitiator: fr ? fr.initiator_id : null });
  }
  if (p === '/api/users/search' && method === 'GET') {
    const qq = String(url.searchParams.get('q') || '').slice(0, 64);
    if (qq.length < 2) return sendJson(res, 200, { users: [] });
    const rows = await q(`SELECT * FROM users WHERE id<>? AND banned=0
      AND LOWER(username) LIKE LOWER(?) ORDER BY username LIMIT 20`,
      [user.id, '%' + qq.replace(/[%_]/g, '') + '%']);
    return sendJson(res, 200, { users: rows.filter(u => !isBannedUser(u))
      .map(u => profileView(u)) });
  }
  if (p === '/api/achievements' && method === 'GET') {
    await checkAchievements(user.id, true);
    const fresh = await one('SELECT xp FROM users WHERE id=?', [user.id]);
    return sendJson(res, 200, { achievements: await achievementsOf(user.id),
      badges: BADGES, xp: Number(fresh.xp || 0), level: levelFromXp(fresh.xp) });
  }
  if (p === '/api/leaderboard' && method === 'GET') {
    const rows = await q(`SELECT id,username,country,language,avatar_color,xp,last_seen,privacy,banned,banned_until
      FROM users WHERE banned=0 AND COALESCE(banned_until,0)<=? ORDER BY xp DESC, id ASC LIMIT 50`,
      [now()]);
    return sendJson(res, 200, { leaderboard: rows.filter(u => !isBannedUser(u)).map((u, i) => ({
      rank: i + 1, id: u.id, username: u.username,
      country: parseJson(u.privacy, {}).show_country === false ? null : u.country,
      language: u.language || 'ar', avatar_color: u.avatar_color || '#7c3aed',
      xp: Number(u.xp || 0), level: levelFromXp(u.xp) })) });
  }
  if (p === '/api/presence' && method === 'POST') {
    if (now() - (user.last_seen || 0) > 30e3)
      await run('UPDATE users SET last_seen=? WHERE id=?', [now(), user.id]);
    const active = await one(`SELECT * FROM conversations WHERE status='active'
      AND kind='random' AND (user_a=? OR user_b=?) ORDER BY id DESC`, [user.id, user.id]);
    const checked = active ? await checkStaleConversation(active, user.id) : null;
    return sendJson(res, 200, { ok: true, online: true,
      conversation: checked ? await convView(checked, user) : null });
  }

  // ----- Notifications -----
  if (p === '/api/notifications' && method === 'GET') {
    const limit = parseLimit(url.searchParams.get('limit'), 50, 100);
    const rows = await q('SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT ?',
      [user.id, limit]);
    const unread = Number((await one(
      'SELECT COUNT(*) c FROM notifications WHERE user_id=? AND "read"=0', [user.id])).c);
    return sendJson(res, 200, { unreadCount: unread, notifications: rows.map(n => ({
      id: n.id, type: n.type, title: n.title, body: n.body,
      data: parseJson(n.data, {}), read: !!n.read, created_at: n.created_at })) });
  }
  if (p === '/api/notifications/read-all' && method === 'POST') {
    await run('UPDATE notifications SET "read"=1 WHERE user_id=?', [user.id]);
    return sendJson(res, 200, { ok: true, unreadCount: 0 });
  }
  const notifRead = p.match(/^\/api\/notifications\/(\d+)\/read$/);
  if (notifRead && method === 'POST') {
    await run('UPDATE notifications SET "read"=1 WHERE id=? AND user_id=?',
      [Number(notifRead[1]), user.id]);
    return sendJson(res, 200, { ok: true });
  }

  // ----- Icebreakers -----
  if (p === '/api/icebreaker' && method === 'GET') {
    const category = String(url.searchParams.get('category') || '');
    const exclude = String(url.searchParams.get('exclude') || '')
      .split(',').map(Number).filter(n => Number.isInteger(n) && n > 0).slice(0, 100);
    let rows = await q('SELECT * FROM icebreakers WHERE enabled=1' +
      (ICEBREAKER_CATEGORIES.includes(category) ? ' AND category=?' : ''),
      ICEBREAKER_CATEGORIES.includes(category) ? [category] : []);
    const fresh = rows.filter(r => !exclude.includes(r.id));
    if (fresh.length) rows = fresh;
    if (!rows.length) return sendJson(res, 404, { error: 'لا توجد أسئلة متاحة' });
    const pick = rows[Math.floor(Math.random() * rows.length)];
    return sendJson(res, 200, { icebreaker: { id: pick.id, category: pick.category,
      text_ar: pick.text_ar, text_en: pick.text_en,
      text: (user.language === 'en' ? pick.text_en : pick.text_ar) } });
  }

  // ----- Translation (MyMemory free API, cached, graceful fallback) -----
  if (p === '/api/translate' && method === 'POST') {
    if (!rateLimit('translate:' + user.id, 30, 60e3))
      return sendJson(res, 429, { error: 'طلبات ترجمة كثيرة، انتظر قليلاً' });
    const b = await readBody(req);
    const text = String(b.text || '').trim();
    const target = String(b.target || '').trim().toLowerCase();
    if (!text || text.length > 500) return sendJson(res, 400, { error: 'النص مطلوب (حتى ٥٠٠ حرف)' });
    if (!LANGUAGES.includes(target)) return sendJson(res, 400, { error: 'لغة هدف غير مدعومة' });
    const v = textOnlyViolation(b, text); if (v) return sendJson(res, 400, { error: v });
    const detect = t => {
      if (/[\u0600-\u06FF]/.test(t)) return 'ar';
      if (/[\u0400-\u04FF]/.test(t)) return 'ru';
      if (/[\u4e00-\u9fff]/.test(t)) return 'zh';
      if (/[\u3040-\u30ff]/.test(t)) return 'ja';
      const low = ' ' + t.toLowerCase() + ' ';
      if (/\b(hola|gracias|qué|cómo|porque|también)\b/.test(low)) return 'es';
      if (/\b(bonjour|merci|comment|pourquoi|avec|vous)\b/.test(low)) return 'fr';
      return 'en';
    };
    const source = detect(text);
    const privacyNote = 'يُرسل النص إلى خدمة ترجمة خارجية مجانية (MyMemory) لترجمته؛ لا ترسل معلومات حساسة.';
    if (source === target)
      return sendJson(res, 200, { translatedText: text, source, target, privacyNote });
    // Salted (HMAC) cache key: a leaked DB cannot be dictionary-attacked to
    // recover which texts were translated. Never reveal cache hits.
    const hash = crypto.createHmac('sha256',
      process.env.TRANSLATION_CACHE_SECRET || IP_TAG_KEY)
      .update(source + '|' + text).digest('hex');
    const cached = await one('SELECT text,created_at FROM translations WHERE hash=? AND target=?',
      [hash, target]);
    if (cached && now() - (cached.created_at || 0) < 7 * 86400e3)
      return sendJson(res, 200, { translatedText: cached.text, source, target, privacyNote });
    try {
      if (process.env.TRANSLATE_DISABLED === '1') throw new Error('disabled');
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 5000); // covers body read too
      const rawChunks = []; // R5: decode once, never per-chunk
      try {
        const apiUrl = 'https://api.mymemory.translated.net/get?q=' + encodeURIComponent(text) +
          '&langpair=' + encodeURIComponent(source + '|' + target);
        const resp = await fetch(apiUrl, { signal: ctrl.signal, redirect: 'error' });
        if (!resp.ok || !resp.body) throw new Error('provider');
        const reader = resp.body.getReader();
        let size = 0;
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          size += value.length;
          if (size > 64 * 1024) { ctrl.abort(); throw new Error('provider response too large'); }
          rawChunks.push(Buffer.from(value));
        }
      } finally { clearTimeout(timer); }
      const data = JSON.parse(Buffer.concat(rawChunks).toString('utf8'));
      const translated = data && data.responseData && data.responseData.translatedText;
      // Never cache provider errors/quota messages as if they were translations.
      if (!translated || Number(data.responseStatus) !== 200 ||
          /QUERY LENGTH LIMIT|INVALID (SOURCE|TARGET|EMAIL)|MYMEMORY WARNING|YOU USED ALL AVAILABLE/i
            .test(String(translated))) throw new Error('provider');
      await run(`INSERT INTO translations(hash,target,text,created_at) VALUES(?,?,?,?)
        ON CONFLICT(hash,target) DO UPDATE SET text=?,created_at=?`,
        [hash, target, String(translated).slice(0, 2000), now(),
         String(translated).slice(0, 2000), now()]);
      return sendJson(res, 200, { translatedText: translated, source, target, privacyNote });
    } catch {
      return sendJson(res, 200, { error: 'تعذّرت الترجمة حالياً، جرّب لاحقاً',
        fallback: true, translatedText: null, original: text, source, target, privacyNote });
    }
  }

  // ----- Blocks list / unblock -----
  if (p === '/api/blocks' && method === 'GET') {
    const rows = await q(`SELECT u.id,u.username,u.country,u.avatar_color,u.language,u.last_seen,u.privacy
      FROM blocks b JOIN users u ON u.id=b.blocked_id WHERE b.blocker_id=? ORDER BY u.username`,
      [user.id]);
    return sendJson(res, 200, { blocks: rows.map(peerView) });
  }
  const unblockMatch = p.match(/^\/api\/blocks\/(\d+)$/);
  if (unblockMatch && method === 'DELETE') {
    await run('DELETE FROM blocks WHERE blocker_id=? AND blocked_id=?',
      [user.id, Number(unblockMatch[1])]);
    return sendJson(res, 200, { ok: true });
  }

  // ----- Friends -----
  const friendRowView = (f, o) => {
    const otherId = f.requester_id === user.id ? f.addressee_id : f.requester_id;
    return { id: f.id, friendship_id: f.id, status: f.status,
      initiator_id: f.initiator_id, created_at: f.created_at, updated_at: f.updated_at,
      user: o ? profileView(o) : { id: otherId, username: 'مستخدم محذوف' } };
  };
  const friendViewOf = async (f) => { // single-row convenience
    const otherId = f.requester_id === user.id ? f.addressee_id : f.requester_id;
    return friendRowView(f, await one('SELECT * FROM users WHERE id=?', [otherId]));
  };
  if (p === '/api/friends' && method === 'GET') {
    const rows = await q(`SELECT * FROM friendships
      WHERE requester_id=? OR addressee_id=? ORDER BY updated_at DESC`, [user.id, user.id]);
    // Batch-fetch all counterpart users in ONE query (was N+1).
    const otherIds = [...new Set(rows.map(f =>
      f.requester_id === user.id ? f.addressee_id : f.requester_id))];
    const byId = new Map();
    if (otherIds.length)
      for (const o of await q(
        `SELECT * FROM users WHERE id IN (${otherIds.map(() => '?').join(',')})`, otherIds))
        byId.set(o.id, o);
    const friends = [], incoming = [], outgoing = [];
    for (const f of rows) {
      const view = friendRowView(f,
        byId.get(f.requester_id === user.id ? f.addressee_id : f.requester_id));
      if (f.status === 'accepted') friends.push(view);
      else if (f.initiator_id === user.id) outgoing.push(view);
      else incoming.push(view);
    }
    return sendJson(res, 200, { friends, incoming, outgoing });
  }
  if (p === '/api/friends/request' && method === 'POST') {
    if (!rateLimit('friend-req:' + user.id, 30, 3600e3))
      return sendJson(res, 429, { error: 'طلبات صداقة كثيرة، انتظر لاحقاً' });
    const b = await readBody(req);
    const targetId = Number(b.userId ?? b.user_id ?? b.id);
    if (!validId(targetId))
      return sendJson(res, 400, { error: 'userId مطلوب' });
    const r = await sendFriendRequest(user.id, targetId);
    if (r.error) return sendJson(res, r.status, { error: r.error });
    return sendJson(res, r.status, { ok: true, accepted: !!r.accepted, mutual: !!r.mutual,
      friendship: await friendViewOf(r.friendship) });
  }
  const friendAction = p.match(/^\/api\/friends\/(\d+)\/(accept|reject|cancel|chat)$/);
  if (friendAction && (method === 'POST' || (friendAction[2] === 'chat' && method === 'GET'))) {
    const idNum = Number(friendAction[1]), act = friendAction[2];
    if (act === 'chat') { // :id is the friend's userId
      const lo = Math.min(user.id, idNum), hi = Math.max(user.id, idNum);
      const guard = await interactionGuard(user.id, idNum, { kind: 'friend' });
      if (guard) return sendJson(res, guard.status,
        { error: guard.error === 'لم تعودا صديقين' ? 'يمكنك مراسلة الأصدقاء فقط' : guard.error });
      const conv = await withTransaction(async () => {
        // Serialize the pair: lock the friendship row on PG (SQLite tx is global).
        const fr = await one(`SELECT * FROM friendships WHERE requester_id=? AND addressee_id=?
          AND status='accepted'${isPG ? ' FOR UPDATE' : ''}`, [lo, hi]);
        if (!fr) return null;
        let c = await one(`SELECT * FROM conversations WHERE kind='friend' AND
          ((user_a=? AND user_b=?) OR (user_a=? AND user_b=?)) ORDER BY id DESC`,
          [user.id, idNum, idNum, user.id]);
        if (c && c.status !== 'active') {
          await run(`UPDATE conversations SET status='active',state='ACTIVE',ended_at=NULL,
            end_reason='',ended_by=NULL,last_activity=? WHERE id=? AND status<>'active'`,
            [now(), c.id]);
          c = await one('SELECT * FROM conversations WHERE id=?', [c.id]);
        }
        if (!c) {
          const info = await run(`INSERT INTO conversations(user_a,user_b,status,kind,state,created_at,last_activity)
            VALUES(?,?,'active','friend','ACTIVE',?,?)`, [lo, hi, now(), now()]);
          c = await one('SELECT * FROM conversations WHERE id=?', [info.lastInsertRowid]);
        }
        return c;
      }).catch(async e => {
        if (!isUniqueViolation(e)) throw e;
        return one(`SELECT * FROM conversations WHERE kind='friend' AND
          ((user_a=? AND user_b=?) OR (user_a=? AND user_b=?)) ORDER BY id DESC`,
          [user.id, idNum, idNum, user.id]);
      });
      if (!conv) return sendJson(res, 403, { error: 'يمكنك مراسلة الأصدقاء فقط' });
      return sendJson(res, 200, { ok: true, conversation: await convView(conv, user) });
    }
    // accept/reject/cancel: :id is friendship id, or the other user's id
    let f = await one(`SELECT * FROM friendships WHERE id=?
      AND (requester_id=? OR addressee_id=?)`, [idNum, user.id, user.id]);
    if (!f) {
      const lo = Math.min(user.id, idNum), hi = Math.max(user.id, idNum);
      f = await one('SELECT * FROM friendships WHERE requester_id=? AND addressee_id=?', [lo, hi]);
    }
    if (!f || f.status !== 'pending') return sendJson(res, 404, { error: 'الطلب غير موجود' });
    if (act === 'accept') {
      if (f.initiator_id === user.id) return sendJson(res, 403, { error: 'لا يمكنك قبول طلبك أنت' });
      const acc = await run(`UPDATE friendships SET status='accepted',updated_at=?
        WHERE id=? AND status='pending' AND initiator_id<>?`, [now(), f.id, user.id]);
      if (acc.changes === 0) return sendJson(res, 409, { error: 'الطلب لم يعد متاحاً' });
      const pairRef = `pair:${Math.min(user.id, f.initiator_id)}:${Math.max(user.id, f.initiator_id)}`;
      await awardXp(user.id, 'friend', pairRef, 20);
      await awardXp(f.initiator_id, 'friend', pairRef, 20);
      await notify(f.initiator_id, 'friend_accept', 'طلب صداقة مقبول',
        user.username + ' قبل طلب صداقتك', { userId: user.id });
      const fresh = await one('SELECT * FROM friendships WHERE id=?', [f.id]);
      return sendJson(res, 200, { ok: true, accepted: true, friendship: await friendViewOf(fresh) });
    }
    if (act === 'reject' && f.initiator_id === user.id)
      return sendJson(res, 403, { error: 'استخدم الإلغاء لطلبك أنت' });
    if (act === 'cancel' && f.initiator_id !== user.id)
      return sendJson(res, 403, { error: 'يمكنك إلغاء طلباتك أنت فقط' });
    const del = await run(`DELETE FROM friendships WHERE id=? AND status='pending'
      AND ${act === 'cancel' ? 'initiator_id=?' : 'initiator_id<>?'}`, [f.id, user.id]);
    if (del.changes === 0) return sendJson(res, 409, { error: 'الطلب لم يعد متاحاً' });
    return sendJson(res, 200, { ok: true });
  }
  const friendDelete = p.match(/^\/api\/friends\/(\d+)$/);
  if (friendDelete && method === 'DELETE') {
    const otherId = Number(friendDelete[1]);
    const lo = Math.min(user.id, otherId), hi = Math.max(user.id, otherId);
    const r = await run('DELETE FROM friendships WHERE requester_id=? AND addressee_id=?', [lo, hi]);
    return sendJson(res, 200, { ok: true, removed: r.changes > 0 });
  }

  // ----- Rooms (text only) -----
  const roomView = async (room) => {
    const cnt = Number((await one(
      'SELECT COUNT(*) c FROM room_members WHERE room_id=? AND banned=0', [room.id])).c);
    const mine = await one('SELECT role,banned FROM room_members WHERE room_id=? AND user_id=?',
      [room.id, user.id]);
    return { id: room.id, name: room.name, topic: room.topic || '', country: room.country || '',
      language: room.language || 'ar', max_members: room.max_members,
      is_private: !!room.is_private, owner_id: room.owner_id, created_at: room.created_at,
      member_count: cnt, is_member: !!(mine && !mine.banned),
      my_role: mine && !mine.banned ? mine.role : null, banned: !!(mine && mine.banned) };
  };
  const roomMember = (roomId, uid) =>
    one('SELECT * FROM room_members WHERE room_id=? AND user_id=?', [roomId, uid]);
  if (p === '/api/rooms' && method === 'GET') {
    const qq = String(url.searchParams.get('q') || '').slice(0, 64);
    const country = String(url.searchParams.get('country') || '').slice(0, 40);
    const language = String(url.searchParams.get('language') || '').slice(0, 8);
    let rows = await q('SELECT * FROM rooms ORDER BY id DESC LIMIT 200');
    const invited = new Set((await q(
      "SELECT room_id FROM room_invites WHERE invitee_id=? AND status='pending'", [user.id]))
      .map(r => r.room_id));
    const memberOf = new Set((await q(
      'SELECT room_id FROM room_members WHERE user_id=? AND banned=0', [user.id])).map(r => r.room_id));
    rows = rows.filter(r => (!r.is_private || memberOf.has(r.id) || invited.has(r.id) ||
        hasPerm(user, 'rooms.manage')) &&
      (!qq || (r.name + ' ' + (r.topic || '')).toLowerCase().includes(qq.toLowerCase())) &&
      (!country || r.country === country) && (!language || r.language === language));
    // Batch member counts + my membership in 2 queries (was 2 per room).
    const pageRows = rows.slice(0, 100);
    const counts = new Map(), mineByRoom = new Map();
    if (pageRows.length) {
      const ids = pageRows.map(r => r.id), ph = ids.map(() => '?').join(',');
      for (const c of await q(`SELECT room_id,COUNT(*) c FROM room_members
        WHERE banned=0 AND room_id IN (${ph}) GROUP BY room_id`, ids))
        counts.set(c.room_id, Number(c.c));
      for (const m of await q(`SELECT room_id,role,banned FROM room_members
        WHERE user_id=? AND room_id IN (${ph})`, [user.id, ...ids]))
        mineByRoom.set(m.room_id, m);
    }
    const rooms = pageRows.map(room => {
      const mine = mineByRoom.get(room.id);
      return { id: room.id, name: room.name, topic: room.topic || '', country: room.country || '',
        language: room.language || 'ar', max_members: room.max_members,
        is_private: !!room.is_private, owner_id: room.owner_id, created_at: room.created_at,
        member_count: counts.get(room.id) || 0, is_member: !!(mine && !mine.banned),
        my_role: mine && !mine.banned ? mine.role : null, banned: !!(mine && mine.banned) };
    });
    return sendJson(res, 200, { rooms });
  }
  if (p === '/api/rooms' && method === 'POST') {
    if (!rateLimit('room-create:' + user.id, 10, 3600e3))
      return sendJson(res, 429, { error: 'أنشأت غرفاً كثيرة، انتظر لاحقاً' });
    const b = await readBody(req);
    const name = String(b.name || '').trim().slice(0, 60);
    if (name.length < 2) return sendJson(res, 400, { error: 'اسم الغرفة مطلوب' });
    const v = textOnlyViolation(b, name + ' ' + String(b.topic || ''));
    if (v) return sendJson(res, 400, { error: v });
    const maxMembers = Math.min(500, Math.max(2, Number(b.max_members) || 50));
    const nameF = applyBannedWords(name);
    const topicF = applyBannedWords(String(b.topic || '').trim().slice(0, 200));
    if (nameF.blocked || topicF.blocked)
      return sendJson(res, 400, { error: 'اسم الغرفة أو موضوعها يحتوي كلمات ممنوعة' });
    const roomCountry = COUNTRIES.includes(b.country) ? b.country
      : (COUNTRIES.includes(user.country) ? user.country : 'أخرى');
    const info = await run(`INSERT INTO rooms(name,topic,country,language,max_members,is_private,owner_id,created_at)
      VALUES(?,?,?,?,?,?,?,?)`,
      [nameF.body, topicF.body, roomCountry,
       LANGUAGES.includes(b.language) ? b.language : (user.language || 'ar'),
       maxMembers, b.is_private ? 1 : 0, user.id, now()]);
    await run("INSERT INTO room_members(room_id,user_id,role,joined_at,banned) VALUES(?,?,'owner',?,0)",
      [info.lastInsertRowid, user.id, now()]);
    await awardXp(user.id, 'room_join', 'room:' + info.lastInsertRowid, 5);
    const room = await one('SELECT * FROM rooms WHERE id=?', [info.lastInsertRowid]);
    return sendJson(res, 201, { ok: true, room: await roomView(room) });
  }
  const roomMatch = p.match(/^\/api\/rooms\/(\d+)(\/join|\/leave|\/members|\/messages|\/kick|\/ban|\/unban|\/invite|\/report)?$/);
  if (roomMatch) {
    const room = await one('SELECT * FROM rooms WHERE id=?', [Number(roomMatch[1])]);
    if (!room) return sendJson(res, 404, { error: 'الغرفة غير موجودة' });
    const action = roomMatch[2] || '';
    const mine = await roomMember(room.id, user.id);
    const isMember = !!(mine && !mine.banned);
    const canMod = isMember && ['owner','mod'].includes(mine.role);
    if (!action && method === 'GET') {
      let invitedOnly = false;
      if (room.is_private && !isMember && !hasPerm(user, 'rooms.manage')) {
        const inv = await one(`SELECT id FROM room_invites WHERE room_id=? AND invitee_id=?
          AND status='pending'`, [room.id, user.id]);
        if (!inv) return sendJson(res, 404, { error: 'الغرفة غير موجودة' });
        invitedOnly = true; // invitee sees the room, not its member list
      }
      if (invitedOnly) return sendJson(res, 200, { room: await roomView(room), members: [] });
      const members = await q(`SELECT m.user_id,m.role,m.joined_at,m.banned,
        u.username,u.country,u.avatar_color,u.language,u.last_seen,u.privacy FROM room_members m
        JOIN users u ON u.id=m.user_id WHERE m.room_id=? ORDER BY m.joined_at`, [room.id]);
      return sendJson(res, 200, { room: await roomView(room),
        members: members.filter(m => !m.banned || canMod).map(m => ({
          ...peerView({ id: m.user_id, username: m.username, country: m.country,
            avatar_color: m.avatar_color, language: m.language,
            last_seen: m.last_seen, privacy: m.privacy }),
          user_id: m.user_id, role: m.role,
          banned: !!m.banned, joined_at: m.joined_at })) });
    }
    if (!action && method === 'DELETE') {
      if (room.owner_id !== user.id && !hasPerm(user, 'rooms.manage'))
        return sendJson(res, 403, { error: 'صاحب الغرفة فقط يمكنه حذفها' });
      await withTransaction(async () => { // atomic room delete
        await run('DELETE FROM room_messages WHERE room_id=?', [room.id]);
        await run('DELETE FROM room_members WHERE room_id=?', [room.id]);
        await run('DELETE FROM room_invites WHERE room_id=?', [room.id]);
        await run('DELETE FROM room_kicks WHERE room_id=?', [room.id]);
        await run('DELETE FROM rooms WHERE id=?', [room.id]);
      });
      return sendJson(res, 200, { ok: true });
    }
    if (action === '/join' && method === 'POST') {
      if (!rateLimit('room-join:' + user.id, 60, 3600e3))
        return sendJson(res, 429, { error: 'محاولات انضمام كثيرة، انتظر لاحقاً' });
      if (mine && mine.banned) return sendJson(res, 403, { error: 'أنت محظور من هذه الغرفة' });
      if (isMember) return sendJson(res, 200, { ok: true, room: await roomView(room) });
      const kicked = await one('SELECT kicked_at FROM room_kicks WHERE room_id=? AND user_id=?',
        [room.id, user.id]).catch(() => null);
      if (kicked && now() - kicked.kicked_at < 10 * 60e3 && !hasPerm(user, 'rooms.manage'))
        return sendJson(res, 403, { error: 'تمت إزالتك من هذه الغرفة مؤخراً، حاول لاحقاً' });
      // Atomic: capacity is checked BEFORE the invite is consumed, and the
      // room row lock (PG) / serialized tx (SQLite) prevents overfilling.
      const joinResult = await withTransaction(async () => {
        const freshRoom = await one(`SELECT * FROM rooms WHERE id=?${isPG ? ' FOR UPDATE' : ''}`,
          [room.id]);
        if (!freshRoom) return { status: 404, error: 'الغرفة غير موجودة' };
        const freshMine = await roomMember(room.id, user.id);
        if (freshMine && freshMine.banned) return { status: 403, error: 'أنت محظور من هذه الغرفة' };
        if (freshMine) return { status: 200 };
        let inv = null;
        if (freshRoom.is_private) {
          inv = await one(`SELECT * FROM room_invites WHERE room_id=? AND invitee_id=?
            AND status='pending'`, [room.id, user.id]);
          if (!inv) return { status: 403, error: 'غرفة خاصة: تحتاج دعوة' };
        }
        const cnt = Number((await one(
          'SELECT COUNT(*) c FROM room_members WHERE room_id=? AND banned=0', [room.id])).c);
        if (cnt >= freshRoom.max_members) return { status: 409, error: 'الغرفة ممتلئة' };
        if (inv) {
          const used = await run("UPDATE room_invites SET status='accepted' WHERE id=? AND status='pending'",
            [inv.id]);
          if (used.changes === 0) return { status: 403, error: 'غرفة خاصة: تحتاج دعوة' };
        }
        await run(`INSERT INTO room_members(room_id,user_id,role,joined_at,banned)
          VALUES(?,?,'member',?,0) ON CONFLICT(room_id,user_id) DO UPDATE SET banned=0,joined_at=?`,
          [room.id, user.id, now(), now()]);
        return { status: 200 };
      });
      if (joinResult.status !== 200)
        return sendJson(res, joinResult.status, { error: joinResult.error });
      await awardXp(user.id, 'room_join', 'room:' + room.id, 5);
      if (room.owner_id && room.owner_id !== user.id)
        await notify(room.owner_id, 'room_join', 'عضو جديد في غرفتك',
          user.username + ' انضم إلى ' + room.name, { roomId: room.id });
      return sendJson(res, 200, { ok: true, room: await roomView(room) });
    }
    if (action === '/leave' && method === 'POST') {
      if (!isMember) return sendJson(res, 400, { error: 'لست عضواً في الغرفة' });
      await run('DELETE FROM room_members WHERE room_id=? AND user_id=?', [room.id, user.id]);
      if (room.owner_id === user.id) {
        const next = await one(`SELECT user_id FROM room_members WHERE room_id=? AND banned=0
          ORDER BY CASE role WHEN 'mod' THEN 0 ELSE 1 END, joined_at ASC LIMIT 1`, [room.id]);
        if (next) {
          await run('UPDATE rooms SET owner_id=? WHERE id=?', [next.user_id, room.id]);
          await run("UPDATE room_members SET role='owner' WHERE room_id=? AND user_id=?",
            [room.id, next.user_id]);
          await notify(next.user_id, 'room_owner', 'أصبحت صاحب الغرفة', room.name, { roomId: room.id });
        } else {
          await withTransaction(async () => {
            await run('DELETE FROM room_messages WHERE room_id=?', [room.id]);
            await run('DELETE FROM room_invites WHERE room_id=?', [room.id]);
            await run('DELETE FROM room_kicks WHERE room_id=?', [room.id]);
            await run('DELETE FROM rooms WHERE id=?', [room.id]);
          });
        }
      }
      return sendJson(res, 200, { ok: true });
    }
    if (action === '/members' && method === 'GET') {
      if (room.is_private && !isMember) return sendJson(res, 403, { error: 'غرفة خاصة' });
      const members = await q(`SELECT m.user_id,m.role,m.joined_at,m.banned,
        u.username,u.country,u.avatar_color,u.language,u.last_seen,u.privacy FROM room_members m
        JOIN users u ON u.id=m.user_id WHERE m.room_id=? ORDER BY m.joined_at`, [room.id]);
      return sendJson(res, 200, { members: members.filter(m => !m.banned || canMod).map(m => ({
        ...peerView({ id: m.user_id, username: m.username, country: m.country,
          avatar_color: m.avatar_color, language: m.language,
          last_seen: m.last_seen, privacy: m.privacy }),
        user_id: m.user_id, role: m.role,
        banned: !!m.banned, joined_at: m.joined_at })) });
    }
    if (action === '/messages' && method === 'GET') {
      if (!isMember) return sendJson(res, 403, { error: 'انضم للغرفة أولاً' });
      const since = parseSince(url.searchParams.get('since'));
      const limit = parseLimit(url.searchParams.get('limit'), 200, 200);
      const msgs = await q(`SELECT m.id,m.room_id,m.sender_id,m.body,m.client_msg_id,m.kind,
        m.created_at,u.username,u.avatar_color FROM room_messages m
        LEFT JOIN users u ON u.id=m.sender_id
        WHERE m.room_id=? AND m.id>? ORDER BY m.id ASC LIMIT ?`, [room.id, since, limit]);
      return sendJson(res, 200, { messages: msgs });
    }
    if (action === '/messages' && method === 'POST') {
      if (!isMember) return sendJson(res, 403, { error: 'انضم للغرفة أولاً' });
      if (!rateLimit('room-msg:' + user.id, 120, 60e3))
        return sendJson(res, 429, { error: 'رسائل كثيرة بسرعة، انتظر قليلاً' });
      const b = await readBody(req);
      const rawBody = String(b.body || '').trim().slice(0, 2000);
      if (!rawBody) return sendJson(res, 400, { error: 'رسالة فارغة' });
      const v = textOnlyViolation(b, rawBody); if (v) return sendJson(res, 400, { error: v });
      const filtered = applyBannedWords(rawBody);
      if (filtered.blocked) return sendJson(res, 400, { error: 'الرسالة تحتوي كلمات ممنوعة' });
      const clientMsgId = b.client_msg_id ? String(b.client_msg_id).slice(0, 80) : null;
      if (clientMsgId) {
        const dup = await one('SELECT * FROM room_messages WHERE sender_id=? AND client_msg_id=?',
          [user.id, clientMsgId]);
        if (dup) return sendJson(res, 200, { deduped: true, message: dup });
      }
      const recent = await one(`SELECT * FROM room_messages WHERE room_id=? AND sender_id=?
        AND body=? AND created_at>? ORDER BY id DESC LIMIT 1`,
        [room.id, user.id, filtered.body, now() - 2500]);
      if (recent) return sendJson(res, 200, { deduped: true, message: recent });
      // R8: re-check membership inside the insert transaction (room row lock
      // on PG serializes vs kick/ban/delete; SQLite tx is serialized), so a
      // kick/ban landing after the pre-check cannot be raced past.
      let info;
      try {
        info = await withTransaction(async () => {
          const freshRoom = await one(
            `SELECT id FROM rooms WHERE id=?${isPG ? ' FOR UPDATE' : ''}`, [room.id]);
          if (!freshRoom) return { gone: true };
          const freshMine = await roomMember(room.id, user.id);
          if (!freshMine || freshMine.banned) return { forbidden: true };
          return run(`INSERT INTO room_messages(room_id,sender_id,body,client_msg_id,kind,created_at)
            VALUES(?,?,?,?,'text',?)`, [room.id, user.id, filtered.body, clientMsgId, now()]);
        });
      } catch (e) {
        if (isUniqueViolation(e) && clientMsgId) {
          const dup = await one('SELECT * FROM room_messages WHERE sender_id=? AND client_msg_id=?',
            [user.id, clientMsgId]);
          if (dup) return sendJson(res, 200, { deduped: true, message: dup });
        }
        throw e;
      }
      if (info.gone) return sendJson(res, 404, { error: 'الغرفة غير موجودة' });
      if (info.forbidden) return sendJson(res, 403, { error: 'انضم للغرفة أولاً' });
      return sendJson(res, 201, { message: { id: info.lastInsertRowid, room_id: room.id,
        sender_id: user.id, body: filtered.body, client_msg_id: clientMsgId,
        kind: 'text', created_at: now(), username: user.username } });
    }
    if (['/kick','/ban','/unban'].includes(action) && method === 'POST') {
      if (!canMod && !hasPerm(user, 'rooms.manage'))
        return sendJson(res, 403, { error: 'صلاحية غير كافية' });
      const b = await readBody(req);
      const targetId = Number(b.userId ?? b.user_id);
      if (!validId(targetId)) return sendJson(res, 400, { error: 'userId مطلوب' });
      if (targetId === room.owner_id) return sendJson(res, 403, { error: 'لا يمكن طرد صاحب الغرفة' });
      const targetUser = await one('SELECT id,role FROM users WHERE id=?', [targetId]);
      if (!targetUser) return sendJson(res, 404, { error: 'المستخدم غير موجود' }); // was 500 on FK
      const target = await roomMember(room.id, targetId);
      // ban/unban may target a non-member (e.g. just kicked, in cooldown)
      if (action === '/kick' && !target) return sendJson(res, 404, { error: 'العضو غير موجود' });
      if (mine && mine.role === 'mod' && target && target.role !== 'member')
        return sendJson(res, 403, { error: 'المشرف لا يطرد مشرفاً أو صاحب الغرفة' });
      // R2 hierarchy: kick/ban can never target a platform rank >= the
      // actor's (incl. Super Admin), whoever owns the room. Ordinary members
      // (rank user) remain moderatable by the room owner/mod as before.
      const RANK = { super_admin: 4, admin: 3, moderator: 2, user: 1 };
      if (action !== '/unban' && (RANK[targetUser.role] || 1) > 1 &&
          (RANK[targetUser.role] || 1) >= (RANK[user.role] || 1))
        return sendJson(res, 403, { error: 'لا يمكن طرد أو حظر مستخدم برتبة مساوية أو أعلى' });
      await withTransaction(async () => {
        if (isPG) await one('SELECT id FROM rooms WHERE id=? FOR UPDATE', [room.id]);
        if (action === '/kick') {
          await run('DELETE FROM room_members WHERE room_id=? AND user_id=?', [room.id, targetId]);
          await run(`INSERT INTO room_kicks(room_id,user_id,kicked_at) VALUES(?,?,?)
            ON CONFLICT(room_id,user_id) DO UPDATE SET kicked_at=?`,
            [room.id, targetId, now(), now()]);
        } else if (action === '/ban') {
          await run(`INSERT INTO room_members(room_id,user_id,role,joined_at,banned)
            VALUES(?,?,'member',?,1) ON CONFLICT(room_id,user_id) DO UPDATE SET banned=1,role='member'`,
            [room.id, targetId, now()]);
        } else {
          await run('DELETE FROM room_members WHERE room_id=? AND user_id=? AND banned=1',
            [room.id, targetId]);
          await run('DELETE FROM room_kicks WHERE room_id=? AND user_id=?',
            [room.id, targetId]);
        }
      });
      if (action === '/kick')
        await notify(targetId, 'room_kick', 'تمت إزالتك من غرفة', room.name, { roomId: room.id });
      else if (action === '/ban')
        await notify(targetId, 'room_ban', 'تم حظرك من غرفة', room.name, { roomId: room.id });
      await audit(user.id, 'room.' + action.slice(1), `room=${room.id} target=${targetId}`);
      return sendJson(res, 200, { ok: true });
    }
    if (action === '/invite' && method === 'POST') {
      if (!isMember) return sendJson(res, 403, { error: 'انضم للغرفة أولاً' });
      if (room.is_private && !canMod && !hasPerm(user, 'rooms.manage'))
        return sendJson(res, 403, { error: 'دعوات الغرف الخاصة لصاحب الغرفة والمشرفين فقط' });
      if (!rateLimit('room-invite:' + user.id, 20, 3600e3))
        return sendJson(res, 429, { error: 'دعوات كثيرة، انتظر لاحقاً' });
      const b = await readBody(req);
      const inviteeId = Number(b.userId ?? b.user_id);
      if (!validId(inviteeId) || inviteeId === user.id)
        return sendJson(res, 400, { error: 'userId مطلوب' });
      const invitee = await one('SELECT id,banned,banned_until FROM users WHERE id=?', [inviteeId]);
      if (!invitee || isBannedUser(invitee)) return sendJson(res, 404, { error: 'المستخدم غير موجود' });
      const blk = await one(`SELECT 1 AS x FROM blocks WHERE
        (blocker_id=? AND blocked_id=?) OR (blocker_id=? AND blocked_id=?)`,
        [user.id, inviteeId, inviteeId, user.id]);
      if (blk) return sendJson(res, 403, { error: 'لا يمكن دعوة هذا المستخدم' });
      const existingMember = await roomMember(room.id, inviteeId);
      if (existingMember && existingMember.banned)
        return sendJson(res, 403, { error: 'هذا المستخدم محظور من الغرفة' });
      if (existingMember) return sendJson(res, 409, { error: 'عضو بالفعل' });
      await run(`INSERT INTO room_invites(room_id,inviter_id,invitee_id,status,created_at)
        VALUES(?,?,?,'pending',?) ON CONFLICT(room_id,invitee_id)
        DO UPDATE SET status='pending',inviter_id=?`,
        [room.id, user.id, inviteeId, now(), user.id]);
      await notify(inviteeId, 'room_invite', 'دعوة لغرفة',
        user.username + ' دعاك إلى ' + room.name, { roomId: room.id });
      return sendJson(res, 201, { ok: true });
    }
    if (action === '/report' && method === 'POST') {
      if (room.is_private && !isMember && !hasPerm(user, 'rooms.manage')) {
        const inv = await one(`SELECT id FROM room_invites WHERE room_id=? AND invitee_id=?
          AND status='pending'`, [room.id, user.id]);
        if (!inv) return sendJson(res, 404, { error: 'الغرفة غير موجودة' });
      }
      if (!rateLimit('report:' + user.id, 10, 3600e3))
        return sendJson(res, 429, { error: 'بلاغات كثيرة، انتظر لاحقاً' });
      const b = await readBody(req);
      await run(`INSERT INTO reports(reporter_id,reported_id,conv_id,reason,room_id,created_at)
        VALUES(?,?,NULL,?,?,?)`,
        [user.id, room.owner_id, ('[room:' + room.id + '] ' + String(b.reason || '')).slice(0, 300),
         room.id, now()]);
      await audit(user.id, 'report.room', `room=${room.id}`);
      return sendJson(res, 201, { ok: true });
    }
    return sendJson(res, 404, { error: 'غير موجود' });
  }

  // ----- Random matching: smart scoring + random tiebreak -----
  const cleanupQueue = () => run('DELETE FROM queue WHERE last_seen<?', [now() - QUEUE_TTL_MS]);
  const activeConv = () => one(
    `SELECT * FROM conversations WHERE status='active' AND kind='random'
     AND (user_a=? OR user_b=?) ORDER BY id DESC`, [user.id, user.id]);
  if (p === '/api/match' && method === 'POST') {
    if (!rateLimit('match:' + user.id, 30, 60e3))
      return sendJson(res, 429, { error: 'طلبات مطابقة كثيرة، انتظر قليلاً' });
    const b = await readBody(req).catch(() => ({}));
    if (now() - (user.last_seen || 0) > 30e3)
      await run('UPDATE users SET last_seen=? WHERE id=?', [now(), user.id]);
    await cleanupQueue();
    let active = await activeConv();
    if (active) active = await checkStaleConversation(active, user.id);
    if (active && active.status === 'active' &&
        (b.forceNew || now() - (active.last_activity || active.created_at) > STALE_ACTIVE_MS)) {
      await endConversation(active, user.id, b.forceNew ? 'next' : 'stale');
      await audit(user.id, 'conversation.end', `conv=${active.id} forceNew=${!!b.forceNew}`);
      active = null;
    }
    if (active && active.status === 'active')
      return sendJson(res, 200, { matched: true, conversation: await convView(active, user) });
    const countryPref = String(b.country ?? b.country_pref ?? '').trim().slice(0, 40);
    const languagePref = LANGUAGES.includes(b.language ?? b.language_pref)
      ? (b.language ?? b.language_pref) : '';
    const myInterests = Array.isArray(b.interests)
      ? b.interests.map(x => String(x).trim().slice(0, 30)).filter(Boolean).slice(0, 10)
      : parseJson(user.interests, []);
    const candidates = await q(`
      SELECT q.user_id, q.since, q.country_pref, q.language_pref, q.interests AS q_interests,
        u.country, u.language, u.interests, u.last_partner_id, u.last_partner_at
      FROM queue q JOIN users u ON u.id=q.user_id
      WHERE q.user_id<>? AND u.banned=0 AND COALESCE(u.banned_until,0)<=? AND q.last_seen>?
        AND q.user_id NOT IN (SELECT blocked_id FROM blocks WHERE blocker_id=?)
        AND q.user_id NOT IN (SELECT blocker_id FROM blocks WHERE blocked_id=?)
      ORDER BY q.since ASC LIMIT 50`,
      [user.id, now(), now() - QUEUE_TTL_MS, user.id, user.id]);
    const recentWindow = 10 * 60e3;
    const eligible = candidates.filter(c =>
      !(user.last_partner_id === c.user_id && now() - (user.last_partner_at || 0) < recentWindow) &&
      !(c.last_partner_id === user.id && now() - (c.last_partner_at || 0) < recentWindow));
    let waiting = null, bestScore = -1;
    for (const c of eligible) {
      let score = Math.random(); // random tiebreak keeps matching genuinely random
      const cInterests = parseJson(c.q_interests, []).length
        ? parseJson(c.q_interests, []) : parseJson(c.interests, []);
      if (languagePref && c.language === languagePref) score += 3;
      if (c.language_pref && c.language_pref === (user.language || 'ar')) score += 3;
      if (!languagePref && !c.language_pref && c.language === (user.language || 'ar')) score += 1;
      if (countryPref && c.country === countryPref) score += 3;
      if (c.country_pref && c.country_pref === user.country) score += 3;
      score += 2 * myInterests.filter(i => cInterests.includes(i)).length;
      score += Math.min(1, (now() - c.since) / 60e3); // fairness for long waiters
      if (score > bestScore) { bestScore = score; waiting = c; }
    }
    if (waiting) {
      // Atomic claim: exactly one matcher can delete the waiting queue row,
      // and neither side may already have an active random conversation.
      const conv = await withTransaction(async () => {
        // R3: lock BOTH user rows in fixed (id) order before claim/busy-check/
        // insert. A concurrent match involving either user blocks on the lock
        // and then sees the active conversation, so no user can land in two
        // active random chats (PG READ COMMITTED). SQLite tx is serialized.
        if (isPG) await q('SELECT id FROM users WHERE id IN (?,?) ORDER BY id FOR UPDATE',
          [user.id, waiting.user_id]);
        const claimed = await run('DELETE FROM queue WHERE user_id=?', [waiting.user_id]);
        if (claimed.changes === 0) return null; // another request claimed them
        await run('DELETE FROM queue WHERE user_id=?', [user.id]);
        const busy = await one(`SELECT id FROM conversations WHERE status='active'
          AND kind='random' AND (user_a IN (?,?) OR user_b IN (?,?)) LIMIT 1`,
          [user.id, waiting.user_id, user.id, waiting.user_id]);
        if (busy) return null;
        const blockedNow = await one(`SELECT 1 AS x FROM blocks WHERE
          (blocker_id=? AND blocked_id=?) OR (blocker_id=? AND blocked_id=?)`,
          [user.id, waiting.user_id, waiting.user_id, user.id]);
        if (blockedNow) return null;
        const info = await run(
          `INSERT INTO conversations(user_a,user_b,status,kind,state,created_at,last_activity)
           VALUES(?,?,'active','random','ACTIVE',?,?)`,
          [waiting.user_id, user.id, now(), now()]);
        return one('SELECT * FROM conversations WHERE id=?', [info.lastInsertRowid]);
      });
      if (!conv) { // lost the race: re-queue instead of double-matching
        await run(`INSERT INTO queue(user_id,since,last_seen,country_pref,language_pref,interests)
          VALUES(?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET
          last_seen=?,country_pref=?,language_pref=?,interests=?`,
          [user.id, now(), now(), countryPref, languagePref, JSON.stringify(myInterests),
           now(), countryPref, languagePref, JSON.stringify(myInterests)]);
        return sendJson(res, 200, { matched: false, waiting: true, state: 'WAITING' });
      }
      await run('UPDATE users SET last_partner_id=?,last_partner_at=?,last_seen=? WHERE id=?',
        [waiting.user_id, now(), now(), user.id]);
      await run('UPDATE users SET last_partner_id=?,last_partner_at=?,last_seen=? WHERE id=?',
        [user.id, now(), now(), waiting.user_id]);
      // XP: 5 per match, capped at 10 rewarded matches/day (anti-farm)
      for (const uid of [user.id, waiting.user_id]) {
        const todayCount = Number((await one(
          "SELECT COUNT(*) c FROM xp_events WHERE user_id=? AND kind='match' AND created_at>?",
          [uid, now() - 86400e3])).c);
        if (todayCount < 10) await awardXp(uid, 'match', 'conv:' + conv.id, 5);
        const other = await one('SELECT country FROM users WHERE id=?',
          [uid === user.id ? waiting.user_id : user.id]);
        if (other && COUNTRIES.includes(other.country) && other.country !== 'أخرى')
          await awardXp(uid, 'country', 'country:' + other.country, 5);
      }
      await audit(user.id, 'conversation.match', `conv=${conv.id}`);
      return sendJson(res, 200, { matched: true, conversation: await convView(conv, user) });
    }
    await run(`INSERT INTO queue(user_id,since,last_seen,country_pref,language_pref,interests)
      VALUES(?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET
      last_seen=?,country_pref=?,language_pref=?,interests=?`,
      [user.id, now(), now(), countryPref, languagePref, JSON.stringify(myInterests),
       now(), countryPref, languagePref, JSON.stringify(myInterests)]);
    return sendJson(res, 200, { matched: false, waiting: true, state: 'WAITING' });
  }
  if (p === '/api/match/status') {
    if (!rateLimit('match-status:' + user.id, 180, 60e3))
      return sendJson(res, 429, { error: 'طلبات كثيرة، انتظر قليلاً' });
    // Heartbeat write only when stale (>10s): polling must not write per hit.
    await run('UPDATE queue SET last_seen=? WHERE user_id=? AND last_seen<?',
      [now(), user.id, now() - 10e3]);
    if (now() - (user.last_seen || 0) > 30e3)
      await run('UPDATE users SET last_seen=? WHERE id=?', [now(), user.id]);
    let active = await activeConv();
    if (active) {
      active = await checkStaleConversation(active, user.id);
      if (active.status === 'active')
        return sendJson(res, 200, { matched: true, conversation: await convView(active, user) });
      return sendJson(res, 200, { matched: false, waiting: false, ended: true,
        reason: active.end_reason || 'disconnected', conversation: await convView(active, user) });
    }
    const row = await one('SELECT * FROM queue WHERE user_id=? AND last_seen>?',
      [user.id, now() - QUEUE_TTL_MS]);
    return sendJson(res, 200, { matched: false, waiting: !!row,
      state: row ? 'WAITING' : null });
  }
  if (p === '/api/match/cancel' && method === 'POST') {
    await run('DELETE FROM queue WHERE user_id=?', [user.id]);
    return sendJson(res, 200, { ok: true });
  }

  // ----- Conversations & messages -----
  if (p === '/api/conversations' && method === 'GET') {
    const limit = parseLimit(url.searchParams.get('limit'), 50, 100);
    const offset = parseOffset(url.searchParams.get('offset'));
    const kindFilter = ['random','friend'].includes(url.searchParams.get('kind'))
      ? url.searchParams.get('kind') : null;
    const rows = await q(`
      SELECT c.*, o.username AS other_name, o.country AS other_country, o.last_seen AS other_seen,
        o.language AS other_language, o.avatar_color AS other_color, o.privacy AS other_privacy,
        (SELECT body FROM messages m WHERE m.conv_id=c.id ORDER BY m.id DESC LIMIT 1) AS last_body,
        (SELECT COUNT(*) FROM messages m WHERE m.conv_id=c.id AND m.sender_id<>?
           AND m.id > COALESCE((SELECT last_read_id FROM conv_reads r
             WHERE r.conv_id=c.id AND r.user_id=?),0)) AS unread
      FROM conversations c
      LEFT JOIN users o ON o.id = CASE WHEN c.user_a=? THEN c.user_b ELSE c.user_a END
      WHERE (c.user_a=? OR c.user_b=?) ${kindFilter ? "AND c.kind=?" : ''}
      ORDER BY c.id DESC LIMIT ? OFFSET ?`,
      kindFilter ? [user.id, user.id, user.id, user.id, user.id, kindFilter, limit, offset]
                 : [user.id, user.id, user.id, user.id, user.id, limit, offset]);
    return sendJson(res, 200, { conversations: rows.map(c => ({
      id: c.id, status: c.status, kind: c.kind || 'random',
      state: c.state || (c.status === 'ended' ? 'ENDED' : 'ACTIVE'),
      created_at: c.created_at, ended_at: c.ended_at || null,
      end_reason: c.end_reason || '', unread: Number(c.unread || 0),
      other: c.other_name ? peerView({ id: c.user_a === user.id ? c.user_b : c.user_a,
          username: c.other_name, country: c.other_country, language: c.other_language,
          avatar_color: c.other_color, last_seen: c.other_seen, privacy: c.other_privacy })
        : { id: c.user_a === user.id ? c.user_b : c.user_a,
            username: 'مستخدم محذوف', country: 'أخرى', online: false },
      last: c.last_body ? { body: c.last_body } : null })) });
  }
  const convMatch = p.match(/^\/api\/conversations\/(\d+)(\/messages|\/end|\/report|\/block|\/typing|\/friend-request|\/icebreaker)?$/);
  if (convMatch) {
    let conv = await one('SELECT * FROM conversations WHERE id=?', [Number(convMatch[1])]);
    if (!conv || (conv.user_a !== user.id && conv.user_b !== user.id))
      return sendJson(res, 404, { error: 'المحادثة غير موجودة' });
    const action = convMatch[2] || '';
    const otherId = conv.user_a === user.id ? conv.user_b : conv.user_a;
    if (action === '/messages' && method === 'GET') {
      conv = await checkStaleConversation(conv, user.id);
      const since = parseSince(url.searchParams.get('since'));
      const limit = parseLimit(url.searchParams.get('limit'), 200, 200);
      // fetching = delivered + read for the partner's messages
      await run(`UPDATE messages SET delivered_at=COALESCE(delivered_at,?),
        read_at=COALESCE(read_at,?) WHERE conv_id=? AND sender_id<>?`,
        [now(), now(), conv.id, user.id]);
      const msgs = await q(
        `SELECT id,conv_id,sender_id,body,kind,client_msg_id,reply_to_id,
         delivered_at,read_at,created_at FROM messages
         WHERE conv_id=? AND id>? ORDER BY id ASC LIMIT ?`,
        [conv.id, since, limit]);
      if (msgs.length) await run(`INSERT INTO conv_reads(conv_id,user_id,last_read_id) VALUES(?,?,?)
        ON CONFLICT(conv_id,user_id) DO UPDATE SET last_read_id=?`,
        [conv.id, user.id, msgs[msgs.length - 1].id, msgs[msgs.length - 1].id]);
      const typing = await one(
        'SELECT typing_until FROM conv_reads WHERE conv_id=? AND user_id=?', [conv.id, otherId]);
      const other = await one('SELECT last_seen,privacy FROM users WHERE id=?', [otherId]);
      return sendJson(res, 200, { messages: msgs, status: conv.status,
        kind: conv.kind || 'random', state: conv.state || 'ACTIVE',
        end_reason: conv.end_reason || '', ended_by: conv.ended_by || null,
        otherOnline: !other || parseJson(other.privacy, {}).show_online === false ? null
          : (now() - (other.last_seen || 0) < 90e3),
        typing: !!(typing && typing.typing_until > now()) });
    }
    if (action === '/typing' && method === 'POST') {
      if (!rateLimit('typing:' + user.id, 90, 60e3))
        return sendJson(res, 429, { error: 'طلبات كثيرة، انتظر قليلاً' });
      if (conv.status !== 'active')
        return sendJson(res, 400, { error: 'المحادثة منتهية', ended: true });
      const tGuard = await interactionGuard(user.id, otherId, conv);
      if (tGuard) return sendJson(res, tGuard.status, { error: tGuard.error });
      await run(`INSERT INTO conv_reads(conv_id,user_id,typing_until) VALUES(?,?,?)
        ON CONFLICT(conv_id,user_id) DO UPDATE SET typing_until=?`,
        [conv.id, user.id, now() + 4000, now() + 4000]);
      return sendJson(res, 200, { ok: true });
    }
    if (action === '/messages' && method === 'POST') {
      conv = await checkStaleConversation(conv, user.id);
      if (conv.status !== 'active')
        return sendJson(res, 400, { error: 'المحادثة منتهية', ended: true,
          reason: conv.end_reason || 'ended' });
      if (!rateLimit('msg:' + user.id, 120, 60e3))
        return sendJson(res, 429, { error: 'رسائل كثيرة بسرعة، انتظر قليلاً' });
      const guard = await interactionGuard(user.id, otherId, conv);
      if (guard) return sendJson(res, guard.status, { error: guard.error });
      const b = await readBody(req);
      const rawBody = String(b.body || '').trim().slice(0, 2000);
      if (!rawBody) return sendJson(res, 400, { error: 'رسالة فارغة' });
      const v = textOnlyViolation(b, rawBody); if (v) return sendJson(res, 400, { error: v });
      const filtered = applyBannedWords(rawBody);
      if (filtered.blocked) return sendJson(res, 400, { error: 'الرسالة تحتوي كلمات ممنوعة' });
      const body = filtered.body;
      const clientMsgId = b.client_msg_id ? String(b.client_msg_id).slice(0, 80) : null;
      if (clientMsgId) {
        const dup = await one('SELECT * FROM messages WHERE sender_id=? AND client_msg_id=?',
          [user.id, clientMsgId]);
        if (dup) return sendJson(res, 200, { deduped: true, message: dup });
      }
      const recent = await one(`SELECT * FROM messages WHERE conv_id=? AND sender_id=?
        AND body=? AND created_at>? ORDER BY id DESC LIMIT 1`,
        [conv.id, user.id, body, now() - 2500]);
      if (recent) return sendJson(res, 200, { deduped: true, message: recent });
      let replyTo = null;
      if (b.reply_to_id !== undefined && b.reply_to_id !== null && !validId(Number(b.reply_to_id)))
        return sendJson(res, 400, { error: 'الرسالة المُرد عليها غير موجودة' });
      if (b.reply_to_id) {
        const parent = await one('SELECT id FROM messages WHERE id=? AND conv_id=?',
          [Number(b.reply_to_id), conv.id]);
        if (!parent) return sendJson(res, 400, { error: 'الرسالة المُرد عليها غير موجودة' });
        replyTo = parent.id;
      }
      // R8: insert inside a transaction that locks the conversation row
      // (PG FOR UPDATE; SQLite serialized) and RE-CHECKS state + interaction
      // guard at write time, so end/block/unfriend racing the pre-checks
      // above cannot be slipped past.
      let info;
      try {
        info = await withTransaction(async () => {
          const fresh = await one(
            `SELECT * FROM conversations WHERE id=?${isPG ? ' FOR UPDATE' : ''}`, [conv.id]);
          if (!fresh || fresh.status !== 'active')
            return { ended: true, reason: fresh ? (fresh.end_reason || 'ended') : 'ended' };
          const g2 = await interactionGuard(user.id, otherId, fresh);
          if (g2) return { guard: g2 };
          const ins = await run(
            `INSERT INTO messages(conv_id,sender_id,body,kind,client_msg_id,reply_to_id,created_at)
             VALUES(?,?,?,'text',?,?,?)`,
            [conv.id, user.id, body, clientMsgId, replyTo, now()]);
          await run('UPDATE conversations SET last_activity=? WHERE id=?', [now(), conv.id]);
          return ins;
        });
      } catch (e) {
        if (isUniqueViolation(e) && clientMsgId) {
          const dup = await one('SELECT * FROM messages WHERE sender_id=? AND client_msg_id=?',
            [user.id, clientMsgId]);
          if (dup) return sendJson(res, 200, { deduped: true, message: dup });
        }
        throw e;
      }
      if (info.ended)
        return sendJson(res, 400, { error: 'المحادثة منتهية', ended: true, reason: info.reason });
      if (info.guard) return sendJson(res, info.guard.status, { error: info.guard.error });
      const sentCount = Number((await one(
        'SELECT COUNT(*) c FROM messages WHERE sender_id=?', [user.id])).c);
      if (sentCount === 1) await awardXp(user.id, 'message', 'first', 5);
      if (sentCount % 50 === 0)
        await awardXp(user.id, 'message', 'milestone:' + sentCount, 10);
      else await checkAchievements(user.id);
      return sendJson(res, 201, { message: { id: info.lastInsertRowid, conv_id: conv.id,
        sender_id: user.id, body, kind: 'text', client_msg_id: clientMsgId,
        reply_to_id: replyTo, delivered_at: null, read_at: null, created_at: now() } });
    }
    if (action === '/friend-request' && method === 'POST') {
      const r = await sendFriendRequest(user.id, otherId);
      if (r.error) return sendJson(res, r.status, { error: r.error });
      return sendJson(res, r.status, { ok: true, accepted: !!r.accepted, mutual: !!r.mutual,
        friendshipId: r.friendship.id });
    }
    if (action === '/icebreaker' && method === 'POST') {
      if (conv.status !== 'active') return sendJson(res, 400, { error: 'المحادثة منتهية' });
      const guard = await interactionGuard(user.id, otherId, conv);
      if (guard) return sendJson(res, guard.status, { error: guard.error });
      if (!rateLimit('icebreaker:' + user.id, 20, 60e3))
        return sendJson(res, 429, { error: 'أسئلة كثيرة بسرعة، انتظر قليلاً' });
      const b = await readBody(req).catch(() => ({}));
      let pick = null;
      if (b.icebreakerId || b.id) {
        if (!validId(Number(b.icebreakerId || b.id)))
          return sendJson(res, 400, { error: 'معرف سؤال غير صالح' });
        pick = await one('SELECT * FROM icebreakers WHERE id=? AND enabled=1',
          [Number(b.icebreakerId || b.id)]);
      }
      if (!pick) {
        const category = ICEBREAKER_CATEGORIES.includes(b.category) ? b.category : null;
        const exclude = Array.isArray(b.exclude) ? b.exclude.map(Number) : [];
        let rows = await q('SELECT * FROM icebreakers WHERE enabled=1' +
          (category ? ' AND category=?' : ''), category ? [category] : []);
        const fresh = rows.filter(r => !exclude.includes(r.id));
        if (fresh.length) rows = fresh;
        if (rows.length) pick = rows[Math.floor(Math.random() * rows.length)];
      }
      if (!pick) return sendJson(res, 404, { error: 'لا توجد أسئلة متاحة' });
      const text = user.language === 'en' ? pick.text_en : pick.text_ar;
      const info = await withTransaction(async () => { // R8 re-check at insert
        const fresh = await one(
          `SELECT * FROM conversations WHERE id=?${isPG ? ' FOR UPDATE' : ''}`, [conv.id]);
        if (!fresh || fresh.status !== 'active') return { ended: true };
        const g2 = await interactionGuard(user.id, otherId, fresh);
        if (g2) return { guard: g2 };
        const ins = await run(
          `INSERT INTO messages(conv_id,sender_id,body,kind,created_at)
           VALUES(?,?,?,'system',?)`, [conv.id, user.id, '🧊 ' + text, now()]);
        await run('UPDATE conversations SET last_activity=? WHERE id=?', [now(), conv.id]);
        return ins;
      });
      if (info.ended) return sendJson(res, 400, { error: 'المحادثة منتهية', ended: true });
      if (info.guard) return sendJson(res, info.guard.status, { error: info.guard.error });
      return sendJson(res, 201, { ok: true,
        icebreaker: { id: pick.id, category: pick.category,
          text_ar: pick.text_ar, text_en: pick.text_en, text },
        message: { id: info.lastInsertRowid, conv_id: conv.id, sender_id: user.id,
          body: '🧊 ' + text, kind: 'system', created_at: now() } });
    }
    if (action === '/end' && method === 'POST') {
      const b = await readBody(req).catch(() => ({}));
      if (conv.status === 'ended')
        return sendJson(res, 200, { ok: true, alreadyEnded: true,
          reason: conv.end_reason || 'ended' });
      await run("UPDATE conversations SET state='ENDING' WHERE id=?", [conv.id]);
      await endConversation(conv, user.id, String(b.reason || 'ended').slice(0, 40));
      await audit(user.id, 'conversation.end', `conv=${conv.id}`);
      return sendJson(res, 200, { ok: true });
    }
    if (action === '/report' && method === 'POST') {
      if (!rateLimit('report:' + user.id, 10, 3600e3))
        return sendJson(res, 429, { error: 'بلاغات كثيرة، انتظر لاحقاً' });
      const dup = await one(
        "SELECT id FROM reports WHERE reporter_id=? AND conv_id=? AND status='open'",
        [user.id, conv.id]);
      if (dup) return sendJson(res, 409, { error: 'بلاغك عن هذه المحادثة قيد المراجعة' });
      const b = await readBody(req);
      await run('INSERT INTO reports(reporter_id,reported_id,conv_id,reason,created_at) VALUES(?,?,?,?,?)',
        [user.id, otherId, conv.id, String(b.reason || '').slice(0, 300), now()]);
      await audit(user.id, 'report.create', `conv=${conv.id}`);
      return sendJson(res, 201, { ok: true });
    }
    if (action === '/block' && method === 'POST') {
      if (!rateLimit('block:' + user.id, 30, 3600e3))
        return sendJson(res, 429, { error: 'محاولات حظر كثيرة، انتظر لاحقاً' });
      const ins = await run('INSERT INTO blocks(blocker_id,blocked_id) VALUES(?,?) ON CONFLICT DO NOTHING',
        [user.id, otherId]);
      if (ins.changes === 0) // already blocked: no repeated side effects on victim
        return sendJson(res, 200, { ok: true, alreadyBlocked: true });
      await endConversation(conv, user.id, 'blocked');
      // Only the blocker leaves the queue; the victim keeps waiting.
      await run('DELETE FROM queue WHERE user_id=?', [user.id]);
      const lo = Math.min(user.id, otherId), hi = Math.max(user.id, otherId);
      await run('DELETE FROM friendships WHERE requester_id=? AND addressee_id=?', [lo, hi]);
      await audit(user.id, 'user.block', `blocked=${otherId}`);
      return sendJson(res, 200, { ok: true });
    }
    if (!action && method === 'GET')
      return sendJson(res, 200, { conversation: await convView(conv, user) });
  }

  // ----- Admin (RBAC enforced server-side) -----
  if (p.startsWith('/api/admin/')) {
    const need = perm => hasPerm(user, perm);
    const deny = () => sendJson(res, 403, { error: 'صلاحية غير كافية' });
    const page = () => ({ limit: parseLimit(url.searchParams.get('limit'), 50, 200),
                          offset: parseOffset(url.searchParams.get('offset')) });
    if (p === '/api/admin/stats') {
      if (!need('stats.view')) return deny();
      const one1 = async sql => Number((await one(sql)).c);
      await cleanupQueue();
      const todayStart = new Date(); todayStart.setUTCHours(0, 0, 0, 0);
      const regRows = await q('SELECT created_at FROM users WHERE created_at>?',
        [now() - 7 * 86400e3]);
      const byDay = {};
      for (const r of regRows) {
        const d = new Date(Number(r.created_at)).toISOString().slice(0, 10);
        byDay[d] = (byDay[d] || 0) + 1;
      }
      return sendJson(res, 200, {
        users: await one1('SELECT COUNT(*) c FROM users'),
        onlineNow: Number((await one('SELECT COUNT(*) c FROM users WHERE last_seen>?',
          [now() - 90e3])).c),
        conversations: await one1('SELECT COUNT(*) c FROM conversations'),
        activeConversations: await one1("SELECT COUNT(*) c FROM conversations WHERE status='active'"),
        messages: await one1('SELECT COUNT(*) c FROM messages'),
        roomMessages: await one1('SELECT COUNT(*) c FROM room_messages'),
        rooms: await one1('SELECT COUNT(*) c FROM rooms'),
        friendships: await one1("SELECT COUNT(*) c FROM friendships WHERE status='accepted'"),
        openReports: await one1("SELECT COUNT(*) c FROM reports WHERE status='open'"),
        banned: Number((await one(
          'SELECT COUNT(*) c FROM users WHERE banned=1 OR COALESCE(banned_until,0)>?', [now()])).c),
        dailyRegistrations: Number((await one(
          'SELECT COUNT(*) c FROM users WHERE created_at>=?', [todayStart.getTime()])).c),
        registrationsLast7Days: byDay,
        waiting: await one1('SELECT COUNT(*) c FROM queue'),
        maintenance: getSetting('maintenance', '0') === '1',
        storage: isPG ? 'postgres' : 'sqlite-ephemeral-warning' });
    }
    if (p === '/api/admin/users') {
      if (!need('users.view')) return deny();
      const { limit, offset } = page();
      const search = String(url.searchParams.get('q') || '').slice(0, 64);
      const rows = await q(
        `SELECT id,username,email,country,role,banned,banned_until,warnings,xp,language,
         created_at,last_seen FROM users
         WHERE LOWER(username) LIKE LOWER(?) ORDER BY id DESC LIMIT ? OFFSET ?`,
        ['%' + search.replace(/[%_]/g, '') + '%', limit, offset]);
      rows.forEach(r => { r.level = levelFromXp(r.xp);
        r.online = now() - (r.last_seen || 0) < 90e3; });
      // C8: email only for super_admin
      if (user.role !== 'super_admin') rows.forEach(r => delete r.email);
      return sendJson(res, 200, { users: rows, limit, offset });
    }
    const userAction = p.match(/^\/api\/admin\/users\/(\d+)\/(ban|unban|role|delete|reset-password|warn|temp-ban|permanent-ban)$/);
    if (userAction && method === 'POST') {
      const target = await one('SELECT * FROM users WHERE id=?', [Number(userAction[1])]);
      if (!target) return sendJson(res, 404, { error: 'المستخدم غير موجود' });
      if (target.role === 'super_admin')
        return sendJson(res, 403, { error: 'حساب Super Admin محمي من التعديل والحذف وسحب الصلاحيات' });
      const act = userAction[2];
      // Hierarchy: actor rank must be strictly above target rank.
      const RANK = { super_admin: 4, admin: 3, moderator: 2, user: 1 };
      if ((RANK[user.role] || 0) <= (RANK[target.role] || 0))
        return sendJson(res, 403, { error: 'لا يمكنك إجراء هذا على مستخدم برتبة مساوية أو أعلى' });
      if (act === 'warn') {
        if (!need('users.warn')) return deny();
        const b = await readBody(req).catch(() => ({}));
        const reason = String(b.reason || '').slice(0, 300);
        await run('UPDATE users SET warnings=COALESCE(warnings,0)+1 WHERE id=?', [target.id]);
        await run('INSERT INTO warnings(user_id,admin_id,reason,created_at) VALUES(?,?,?,?)',
          [target.id, user.id, reason, now()]);
        await notify(target.id, 'warning', 'تحذير من الإدارة',
          reason || 'يرجى الالتزام بقواعد المجتمع', {});
        const fresh = await one('SELECT warnings FROM users WHERE id=?', [target.id]);
        await audit(user.id, 'admin.user.warn', `${target.username} ${reason}`);
        return sendJson(res, 200, { ok: true, warnings: Number(fresh.warnings || 0) });
      }
      if (act === 'temp-ban') {
        if (!need('users.ban')) return deny();
        const b = await readBody(req).catch(() => ({}));
        let until = Number(b.until || b.banned_until || 0);
        if (!until) {
          const hours = Math.min(24 * 365, Math.max(0.01,
            Number(b.hours) || (Number(b.days) ? Number(b.days) * 24 : 24)));
          until = now() + hours * 3600e3;
        }
        if (until <= now() || until > now() + 365 * 86400e3)
          return sendJson(res, 400, { error: 'مدة حظر غير صالحة' });
        await run('UPDATE users SET banned_until=? WHERE id=?', [until, target.id]);
        await run('DELETE FROM sessions WHERE user_id=?', [target.id]);
        await run('DELETE FROM queue WHERE user_id=?', [target.id]);
        await audit(user.id, 'admin.user.temp_ban',
          `${target.username} until=${new Date(until).toISOString()} ${String(b.reason || '').slice(0, 120)}`);
        return sendJson(res, 200, { ok: true, banned_until: until });
      }
      if (act === 'ban' || act === 'permanent-ban' || act === 'unban') {
        if (!need('users.ban')) return deny();
        if (act !== 'unban') { // R2: permanent ban needs step-up re-auth
          const b = await readBody(req).catch(() => ({}));
          if (!await confirmPasswordOk(req, res, user, b)) return;
        }
        if (act === 'unban')
          await run('UPDATE users SET banned=0,banned_until=0 WHERE id=?', [target.id]);
        else {
          await run('UPDATE users SET banned=1 WHERE id=?', [target.id]);
          await run('DELETE FROM sessions WHERE user_id=?', [target.id]); // M4
          await run('DELETE FROM queue WHERE user_id=?', [target.id]);
        }
        await audit(user.id, `admin.user.${act}`, target.username);
        return sendJson(res, 200, { ok: true });
      }
      if (user.role !== 'super_admin')
        return sendJson(res, 403, { error: 'هذا الإجراء للسوبر أدمن فقط' });
      if (act === 'role') {
        const b = await readBody(req);
        if (!await confirmPasswordOk(req, res, user, b)) return;
        if (!['admin', 'moderator', 'user'].includes(b.role))
          return sendJson(res, 400, { error: 'دور غير صالح' });
        await run('UPDATE users SET role=? WHERE id=?', [b.role, target.id]);
        await run('DELETE FROM sessions WHERE user_id=?', [target.id]); // M4
        await audit(user.id, 'admin.user.role', `${target.username} -> ${b.role}`);
        return sendJson(res, 200, { ok: true });
      }
      if (act === 'reset-password') { // M2: admin-assisted recovery (no email infra)
        const b = await readBody(req).catch(() => ({}));
        if (!await confirmPasswordOk(req, res, user, b)) return;
        const temp = crypto.randomBytes(9).toString('base64url');
        const { salt, hash } = await hashPassword(temp);
        await run('UPDATE users SET pass_hash=?,salt=? WHERE id=?', [hash, salt, target.id]);
        await run('DELETE FROM sessions WHERE user_id=?', [target.id]);
        await audit(user.id, 'admin.user.reset_password', target.username);
        return sendJson(res, 200, { ok: true, temporaryPassword: temp,
          note: 'سلّمها للمستخدم بطريقة آمنة واطلب تغييرها فوراً' });
      }
      if (act === 'delete') {
        const b = await readBody(req).catch(() => ({}));
        if (!await confirmPasswordOk(req, res, user, b)) return;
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
    const repAction = p.match(/^\/api\/admin\/reports\/(\d+)\/(resolve|dismiss|status)$/);
    if (repAction && method === 'POST') {
      if (!need('reports.manage')) return deny();
      const b = await readBody(req).catch(() => ({}));
      const status = repAction[2] === 'dismiss' ? 'dismissed'
        : repAction[2] === 'status' && ['open','resolved','dismissed'].includes(b.status)
          ? b.status : 'resolved';
      const actionTaken = String(b.action_taken ?? b.action ?? '').slice(0, 300);
      const upd = await run('UPDATE reports SET status=?,action_taken=? WHERE id=?',
        [status, actionTaken, Number(repAction[1])]);
      if (upd.changes === 0) return sendJson(res, 404, { error: 'البلاغ غير موجود' });
      await audit(user.id, 'admin.report.' + status, repAction[1] + ' ' + actionTaken);
      return sendJson(res, 200, { ok: true, status });
    }
    if (p === '/api/admin/settings' && method === 'GET') { // M8: prefill
      if (!need('settings.manage')) return deny();
      return sendJson(res, 200, { site_name: getSetting('site_name', 'صدفة'),
        announcement: getSetting('announcement', ''),
        banned_words: getSetting('banned_words', ''),
        banned_words_mode: getSetting('banned_words_mode', 'mask'),
        maintenance: getSetting('maintenance', '0') });
    }
    if (p === '/api/admin/settings' && method === 'POST') {
      if (!need('settings.manage')) return deny();
      const b = await readBody(req);
      // R2: toggling maintenance (either direction) needs step-up re-auth,
      // checked BEFORE any setting in this request is applied.
      if (b.maintenance !== undefined &&
          (b.maintenance === '1' || b.maintenance === true ? '1' : '0') !==
            getSetting('maintenance', '0') &&
          !await confirmPasswordOk(req, res, user, b)) return;
      if (b.site_name !== undefined)
        await setSetting('site_name', applyBannedWords(String(b.site_name).slice(0, 60)).body || 'صدفة');
      if (b.announcement !== undefined)
        await setSetting('announcement', applyBannedWords(String(b.announcement).slice(0, 300)).body);
      if (b.maintenance !== undefined)
        await setSetting('maintenance', b.maintenance === '1' || b.maintenance === true ? '1' : '0');
      if (b.banned_words !== undefined)
        await setSetting('banned_words', String(b.banned_words).slice(0, 4000));
      if (b.banned_words_mode !== undefined)
        await setSetting('banned_words_mode',
          b.banned_words_mode === 'block' ? 'block' : 'mask');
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
      const r = adAction[2] === 'toggle'
        ? await run('UPDATE ads SET enabled=1-enabled WHERE id=?', [Number(adAction[1])])
        : await run('DELETE FROM ads WHERE id=?', [Number(adAction[1])]);
      if (r.changes === 0) return sendJson(res, 404, { error: 'الإعلان غير موجود' });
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
    if (p === '/api/admin/icebreakers' && method === 'GET') {
      if (!need('questions.manage')) return deny();
      return sendJson(res, 200, { icebreakers: await q(
        'SELECT * FROM icebreakers ORDER BY category,id') });
    }
    if (p === '/api/admin/icebreakers' && method === 'POST') {
      if (!need('questions.manage')) return deny();
      const b = await readBody(req);
      if (!ICEBREAKER_CATEGORIES.includes(b.category) || !String(b.text_ar || '').trim() ||
          !String(b.text_en || '').trim())
        return sendJson(res, 400, { error: 'category وtext_ar وtext_en مطلوبة' });
      const info = await run(`INSERT INTO icebreakers(category,text_ar,text_en,enabled,created_at)
        VALUES(?,?,?,?,?)`, [b.category, applyBannedWords(String(b.text_ar).slice(0, 300)).body,
        applyBannedWords(String(b.text_en).slice(0, 300)).body, b.enabled === false ? 0 : 1, now()]);
      await audit(user.id, 'admin.icebreaker.create', b.category);
      return sendJson(res, 201, { ok: true, id: info.lastInsertRowid });
    }
    const ibAction = p.match(/^\/api\/admin\/icebreakers\/(\d+)\/(toggle|delete|update)$/);
    if (ibAction && method === 'POST') {
      if (!need('questions.manage')) return deny();
      const id = Number(ibAction[1]);
      if (ibAction[2] === 'toggle' || ibAction[2] === 'delete') {
        const r = ibAction[2] === 'toggle'
          ? await run('UPDATE icebreakers SET enabled=1-enabled WHERE id=?', [id])
          : await run('DELETE FROM icebreakers WHERE id=?', [id]);
        if (r.changes === 0) return sendJson(res, 404, { error: 'السؤال غير موجود' });
      }
      else {
        const b = await readBody(req);
        const cur = await one('SELECT * FROM icebreakers WHERE id=?', [id]);
        if (!cur) return sendJson(res, 404, { error: 'السؤال غير موجود' });
        await run('UPDATE icebreakers SET category=?,text_ar=?,text_en=?,enabled=? WHERE id=?',
          [ICEBREAKER_CATEGORIES.includes(b.category) ? b.category : cur.category,
           applyBannedWords(String(b.text_ar ?? cur.text_ar).slice(0, 300)).body,
           applyBannedWords(String(b.text_en ?? cur.text_en).slice(0, 300)).body,
           b.enabled === undefined ? cur.enabled : (b.enabled ? 1 : 0), id]);
      }
      await audit(user.id, 'admin.icebreaker.' + ibAction[2], String(id));
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/rooms' && method === 'GET') {
      if (!need('rooms.manage')) return deny();
      const { limit, offset } = page();
      const rows = await q(`SELECT r.*, u.username owner_name,
        (SELECT COUNT(*) FROM room_members m WHERE m.room_id=r.id AND m.banned=0) AS member_count
        FROM rooms r LEFT JOIN users u ON u.id=r.owner_id
        ORDER BY r.id DESC LIMIT ? OFFSET ?`, [limit, offset]);
      return sendJson(res, 200, { rooms: rows.map(r => ({ ...r,
        is_private: !!r.is_private, member_count: Number(r.member_count || 0) })), limit, offset });
    }
    const adminRoomAction = p.match(/^\/api\/admin\/rooms\/(\d+)\/delete$/);
    if (adminRoomAction && method === 'POST') {
      if (!need('rooms.manage')) return deny();
      const b = await readBody(req).catch(() => ({}));
      if (!await confirmPasswordOk(req, res, user, b)) return; // R2 step-up
      const id = Number(adminRoomAction[1]);
      if (!await one('SELECT id FROM rooms WHERE id=?', [id]))
        return sendJson(res, 404, { error: 'الغرفة غير موجودة' });
      await withTransaction(async () => { // atomic
        await run('DELETE FROM room_messages WHERE room_id=?', [id]);
        await run('DELETE FROM room_members WHERE room_id=?', [id]);
        await run('DELETE FROM room_invites WHERE room_id=?', [id]);
        await run('DELETE FROM room_kicks WHERE room_id=?', [id]);
        await run('DELETE FROM rooms WHERE id=?', [id]);
      });
      await audit(user.id, 'admin.room.delete', String(id));
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/broadcast' && method === 'POST') {
      if (!need('notifications.send')) return deny();
      const b = await readBody(req);
      if (!await confirmPasswordOk(req, res, user, b)) return; // R2 step-up
      if (!rateLimit('broadcast:' + user.id, 10, 3600e3))
        return sendJson(res, 429, { error: 'بث كثير، انتظر لاحقاً' });
      const title = applyBannedWords(String(b.title || '').trim().slice(0, 160)).body;
      const body = applyBannedWords(String(b.body || '').trim().slice(0, 400)).body;
      if (!title) return sendJson(res, 400, { error: 'العنوان مطلوب' });
      // Batch insert honoring notification prefs (was ~4 queries per user).
      const targets = (await q(
        'SELECT id,notif_prefs FROM users WHERE banned=0 AND COALESCE(banned_until,0)<=?',
        [now()])).filter(t => {
          const prefs = parseJson(t.notif_prefs, {});
          return prefs.all !== false && prefs.announcement !== false;
        });
      let sent = 0;
      for (let i = 0; i < targets.length; i += 200) {
        const chunk = targets.slice(i, i + 200);
        const vals = [], params = [];
        for (const t of chunk) {
          vals.push('(?,?,?,?,?,0,?)');
          params.push(t.id, 'announcement', title.slice(0, 160), body.slice(0, 400), '{}', now());
        }
        const r = await run(`INSERT INTO notifications(user_id,type,title,body,data,"read",created_at)
          VALUES ${vals.join(',')}`, params);
        sent += r.changes;
      }
      await audit(user.id, 'admin.broadcast', title + ' sent=' + sent);
      return sendJson(res, 200, { ok: true, sent });
    }
    if (p === '/api/admin/achievements' && method === 'GET') {
      if (!need('achievements.manage') && !need('stats.view')) return deny();
      const counts = await q('SELECT code,COUNT(*) c FROM achievements GROUP BY code');
      const map = Object.fromEntries(counts.map(r => [r.code, Number(r.c)]));
      return sendJson(res, 200, { achievements: Object.entries(BADGES).map(([code, b]) =>
        ({ code, ...b, earnedCount: map[code] || 0 })) });
    }
    if (p === '/api/admin/achievements/award' && method === 'POST') {
      if (!need('achievements.manage')) return deny();
      const b = await readBody(req);
      const targetId = Number(b.userId ?? b.user_id);
      if (!BADGES[b.code] || !validId(targetId))
        return sendJson(res, 400, { error: 'userId وcode صالح مطلوبان' });
      const target = await one('SELECT id FROM users WHERE id=?', [targetId]);
      if (!target) return sendJson(res, 404, { error: 'المستخدم غير موجود' });
      await run('INSERT INTO achievements(user_id,code,earned_at) VALUES(?,?,?) ON CONFLICT DO NOTHING',
        [targetId, b.code, now()]);
      await notify(targetId, 'achievement', 'إنجاز جديد ' + BADGES[b.code].icon,
        BADGES[b.code].name_ar, { code: b.code });
      await audit(user.id, 'admin.achievement.award', `${targetId} ${b.code}`);
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/backup') { // C5/C8: POST only, encrypted full or safe export
      if (method !== 'POST') return sendJson(res, 405, { error: 'استخدم POST' });
      if (user.role !== 'super_admin')
        return sendJson(res, 403, { error: 'النسخ الاحتياطي للسوبر أدمن فقط' });
      const b = await readBody(req);
      // R1: ANY export (safe too) needs step-up: the safe dump still holds
      // every message/email/notification in plaintext.
      if (!await confirmPasswordOk(req, res, user, b)) return;
      const tables = ['users','conversations','messages','reports','blocks','settings','ads','audit_logs',
        'friendships','icebreakers','rooms','room_members','room_messages','room_invites',
        'achievements','xp_events','notifications','warnings','translations'];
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
        return res.end(await encryptBackup(JSON.stringify(dump), passphrase));
      }
      res.writeHead(200, { 'Content-Type': 'application/json',
        'Content-Disposition': 'attachment; filename="sudfa-backup-safe.json"' });
      return res.end(JSON.stringify(dump));
    }
    if (p === '/api/admin/restore' && method === 'POST') { // H2/H3: atomic restore
      if (user.role !== 'super_admin')
        return sendJson(res, 403, { error: 'الاستعادة للسوبر أدمن فقط' });
      const b = await readBody(req, 10 * 1024 * 1024);
      if (!await confirmPasswordOk(req, res, user, b)) return;
      if (b.confirm !== 'RESTORE')
        return sendJson(res, 400, { error: 'أرسل confirm=RESTORE للتأكيد (الاستعادة تستبدل البيانات الحالية عدا حسابك)' });
      // Plaintext dumps are rejected: only the encrypted full backup restores.
      if (!b.encrypted || typeof b.encrypted !== 'string')
        return sendJson(res, 400, { error: 'الاستعادة تقبل النسخة المشفرة فقط' });
      let dump;
      try { dump = JSON.parse(await decryptBackup(b.encrypted, String(b.passphrase || ''))); }
      catch { return sendJson(res, 400, { error: 'فك التشفير فشل: عبارة المرور أو الملف غير صحيح' }); }
      // ---- validate EVERYTHING before touching any table ----
      const bad = msg => sendJson(res, 400, { error: 'نسخة غير صالحة: ' + msg });
      if (!dump || typeof dump !== 'object' || Array.isArray(dump) ||
          dump.format !== 'sudfa-backup-v2' || dump.full !== true || !dump.tables ||
          typeof dump.tables !== 'object' || Array.isArray(dump.tables))
        return bad('صيغة (يلزم نسخة كاملة full)');
      const RESTORE_TABLES = {
        users: ['id','username','email','pass_hash','salt','country','role','banned','created_at','last_seen',
          'language','interests','bio','avatar_color','xp','privacy','notif_prefs','warnings',
          'banned_until','daily_last','weekly_stats','last_partner_id','last_partner_at'],
        conversations: ['id','user_a','user_b','status','created_at','last_activity','kind','state',
          'ended_at','end_reason','ended_by'],
        messages: ['id','conv_id','sender_id','body','created_at','client_msg_id','reply_to_id',
          'delivered_at','read_at','kind'],
        reports: ['id','reporter_id','reported_id','conv_id','reason','status','created_at','action_taken','room_id'],
        friendships: ['id','requester_id','addressee_id','initiator_id','status','created_at','updated_at'],
        icebreakers: ['id','category','text_ar','text_en','enabled','created_at'],
        rooms: ['id','name','topic','country','language','max_members','is_private','owner_id','created_at'],
        room_members: ['room_id','user_id','role','joined_at','banned'],
        room_messages: ['id','room_id','sender_id','body','client_msg_id','kind','created_at'],
        room_invites: ['id','room_id','inviter_id','invitee_id','status','created_at'],
        achievements: ['user_id','code','earned_at'],
        xp_events: ['id','user_id','kind','ref','points','created_at'],
        notifications: ['id','user_id','type','title','body','data','"read"','created_at'],
        warnings: ['id','user_id','admin_id','reason','created_at'],
        translations: ['hash','target','text','created_at'],
        blocks: ['blocker_id','blocked_id'],
        ads: ['id','name','code','placement','enabled','publisher_id','slot_id'],
        audit_logs: ['id','actor_id','action','detail','created_at'],
        settings: ['key','value']
      };
      let totalRows = 0;
      for (const [t, cols] of Object.entries(RESTORE_TABLES)) {
        const rows = dump.tables[t];
        // R4: a partial/truncated dump is rejected BEFORE touching anything:
        // every table must be present as an array (absent != empty).
        if (rows === undefined) return bad(t + ' مفقودة (نسخة جزئية مرفوضة)');
        if (!Array.isArray(rows)) return bad(t + ' ليست قائمة');
        totalRows += rows.length;
        if (totalRows > 500000) return bad('حجم كبير جداً');
        for (const r of rows) {
          if (!r || typeof r !== 'object' || Array.isArray(r)) return bad(t + ' صف غير صالح');
          for (const c of cols) {
            const v = r[c.replace(/"/g, '')];
            if (v !== undefined && v !== null &&
                !['string','number','boolean'].includes(typeof v))
              return bad(t + '.' + c + ' نوع غير صالح');
            if (typeof v === 'string' && v.length > 100000) return bad(t + '.' + c + ' طويل جداً');
          }
        }
      }
      const idsOf = t => {
        const set = new Set();
        for (const r of dump.tables[t]) {
          if (!validId(r.id) || set.has(r.id)) return null;
          set.add(r.id);
        }
        return set;
      };
      const userIds = idsOf('users'), convIds = idsOf('conversations'), roomIds = idsOf('rooms');
      for (const t of ['messages','reports','friendships','icebreakers','room_messages',
        'room_invites','xp_events','notifications','warnings','ads','audit_logs'])
        if (!idsOf(t)) return bad(t + ' معرفات مكررة أو غير صالحة');
      if (!userIds || !convIds || !roomIds) return bad('معرفات مكررة أو غير صالحة');
      const allUserIds = new Set([...userIds, user.id]);
      const seenNames = new Set(), seenEmails = new Set();
      for (const u of dump.tables.users) {
        if (typeof u.username !== 'string' ||
            (!USERNAME_RE.test(u.username) && u.id !== user.id &&
             u.username !== SUPER_ADMIN_USERNAME)) return bad('اسم مستخدم');
        const ln = u.username.toLowerCase();
        if (seenNames.has(ln)) return bad('اسم مستخدم مكرر');
        seenNames.add(ln);
        if (u.email !== undefined && u.email !== null) {
          if (typeof u.email !== 'string' || !EMAIL_RE.test(u.email)) return bad('بريد');
          const le = u.email.toLowerCase();
          if (seenEmails.has(le)) return bad('بريد مكرر');
          seenEmails.add(le);
        }
        if (!['super_admin','admin','moderator','user'].includes(u.role || 'user')) return bad('دور');
        // R4: full backup must carry credentials for every account, else the
        // restore would silently lock users out.
        if (typeof u.pass_hash !== 'string' || !u.pass_hash ||
            typeof u.salt !== 'string' || !u.salt) return bad('بيانات دخول ناقصة لمستخدم');
        // No extra super_admin may be planted; only the restoring account.
        if (u.role === 'super_admin' && u.id !== user.id) return bad('سوبر أدمن إضافي ممنوع');
        if (u.id !== user.id && ln === SUPER_ADMIN_USERNAME.toLowerCase())
          return bad('اسم السوبر أدمن محجوز');
      }
      for (const c of dump.tables.conversations) {
        if (!allUserIds.has(c.user_a) || !allUserIds.has(c.user_b) || c.user_a === c.user_b)
          return bad('محادثة بمرجع غير صالح');
        if (!['active','ended'].includes(c.status || 'active')) return bad('حالة محادثة');
      }
      for (const m of dump.tables.messages)
        if (!convIds.has(m.conv_id) || !allUserIds.has(m.sender_id) || typeof m.body !== 'string')
          return bad('رسالة بمرجع غير صالح');
      for (const f of dump.tables.friendships)
        if (!allUserIds.has(f.requester_id) || !allUserIds.has(f.addressee_id) ||
            !allUserIds.has(f.initiator_id) || f.requester_id === f.addressee_id)
          return bad('صداقة بمرجع غير صالح');
      for (const r of dump.tables.rooms)
        if (typeof r.name !== 'string' || !r.name) return bad('غرفة');
      for (const m of dump.tables.room_members)
        if (!roomIds.has(m.room_id) || !allUserIds.has(m.user_id)) return bad('عضوية غرفة');
      for (const m of dump.tables.room_messages)
        if (!roomIds.has(m.room_id) || !allUserIds.has(m.sender_id) || typeof m.body !== 'string')
          return bad('رسالة غرفة');
      for (const i of dump.tables.room_invites)
        if (!roomIds.has(i.room_id) || !allUserIds.has(i.invitee_id)) return bad('دعوة غرفة');
      for (const bl of dump.tables.blocks)
        if (!allUserIds.has(bl.blocker_id) || !allUserIds.has(bl.blocked_id) ||
            bl.blocker_id === bl.blocked_id) return bad('حظر');
      const SETTING_KEYS = ['site_name','announcement','banned_words','banned_words_mode','maintenance'];
      for (const st of dump.tables.settings)
        if (!SETTING_KEYS.includes(st.key) || typeof st.value !== 'string' || st.value.length > 4000)
          return bad('إعداد غير مسموح');
      const meRow = await one('SELECT * FROM users WHERE id=?', [user.id]);
      const curToken = (req.headers.cookie || '').match(/sudfa_session=([a-f0-9]+)/);
      // ---- one transaction: all or nothing, errors are never swallowed ----
      try {
        await withTransaction(async () => {
          for (const t of ['room_messages','room_invites','room_members','room_kicks','rooms',
            'notifications','xp_events','achievements','warnings','friendships','icebreakers',
            'translations','messages','conv_reads','queue','blocks','reports','conversations',
            'ads','audit_logs','settings'])
            await exec(`DELETE FROM ${t}`);
          if (curToken) await run('DELETE FROM sessions WHERE token_hash<>?', [sha(curToken[1])]);
          else await exec('DELETE FROM sessions');
          await run('DELETE FROM users WHERE id<>?', [user.id]);
          const insertRows = async (table, rows, cols) => {
            for (const r of rows) {
              const vals = cols.map(c => { const k = c.replace(/"/g, '');
                return r[k] === undefined ? null : r[k]; });
              await run(`INSERT INTO ${table}(${cols.join(',')}) VALUES(${cols.map(() => '?').join(',')})`,
                vals);
            }
          };
          await insertRows('users', dump.tables.users.filter(u => u.id !== user.id),
            RESTORE_TABLES.users);
          for (const t of ['conversations','messages','reports','friendships','icebreakers',
            'rooms','room_members','room_messages','room_invites','achievements','xp_events',
            'notifications','warnings','translations','blocks','ads','audit_logs','settings'])
            await insertRows(t, dump.tables[t], RESTORE_TABLES[t]);
          if (isPG) for (const t of ['users','conversations','messages','reports','ads','audit_logs',
            'friendships','icebreakers','rooms','room_messages','room_invites','xp_events',
            'notifications','warnings'])
            await exec(`SELECT setval(pg_get_serial_sequence('${t}','id'), COALESCE((SELECT MAX(id) FROM ${t}),1))`);
        });
      } catch (e) {
        console.error('[sudfa] restore rolled back:', e.message);
        return sendJson(res, 400, { error: 'فشلت الاستعادة وتم التراجع، البيانات الحالية لم تتغير' });
      }
      await rebuildSettingsCache();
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
