'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Pool } = require('pg');

const PORT = process.env.PORT || 3000;
if (!process.env.DATABASE_URL) { console.error('Нет переменной DATABASE_URL (строка подключения к Postgres)'); process.exit(1); }

// кто видит вкладку Admin (можно переопределить переменной ADMIN_IDS через запятую)
const ADMINS = new Set(String(process.env.ADMIN_IDS || '460128395').split(',').map(Number));

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
pool.on('error', e => console.error('База:', e.message));
const q = async (sql, params) => (await pool.query(sql, params)).rows;

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, login TEXT UNIQUE NOT NULL, password TEXT NOT NULL, nickname TEXT NOT NULL,
    avatar TEXT, avatar_v INTEGER NOT NULL DEFAULT 0, name_changed_at TIMESTAMPTZ)`,
  `CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
  `CREATE TABLE IF NOT EXISTS messages (
    id SERIAL PRIMARY KEY, from_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    to_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    body TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
  `CREATE INDEX IF NOT EXISTS messages_from ON messages (from_id, to_id, id)`,
  `CREATE INDEX IF NOT EXISTS messages_to ON messages (to_id, from_id, id)`,
  `ALTER TABLE users ADD COLUMN IF NOT EXISTS verified BOOLEAN NOT NULL DEFAULT false`,
  `ALTER TABLE users ADD COLUMN IF NOT EXISTS banned BOOLEAN NOT NULL DEFAULT false`
];

const sha = s => crypto.createHash('sha256').update(s).digest('hex');

class ApiError extends Error { constructor(status, message) { super(message); this.status = status; } }
const fail = (status, message) => { throw new ApiError(status, message); };

function cleanName(raw) {
  const n = String(raw || '').replace(/[✓✔✅☑]/g, '').replace(/[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e]/g, '').replace(/\s+/g, ' ').trim();
  if ([...n].length < 2 || [...n].length > 32) fail(400, 'Никнейм: от 2 до 32 символов');
  return n;
}

// ---------- пользователи и сессии ----------
const USER_COLS = `id, nickname, (avatar IS NOT NULL) AS has_avatar, avatar_v, verified, banned`;
const pub = u => u.banned
  ? { id: u.id, nickname: 'АККАУНТ ЗАБЛОКИРОВАН', avatar: null, banned: true, verified: false }
  : { id: u.id, nickname: u.nickname, avatar: u.has_avatar ? `/api/avatar/${u.id}?v=${u.avatar_v}` : null, banned: false, verified: u.verified };

async function me(userId) {
  const [u] = await q(`SELECT ${USER_COLS},
    (extract(epoch from name_changed_at + interval '7 days') * 1000)::float8 AS next_name FROM users WHERE id=$1`, [userId]);
  if (!u) fail(401, 'Войди заново');
  return { ...pub(u), admin: ADMINS.has(u.id), nextNameChange: u.next_name && u.next_name > Date.now() ? u.next_name : null };
}

const cookie = (req, value, age) =>
  `xrai=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${age}` + (req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '');
const readCookie = (req, name) => (new RegExp('(?:^|;\\s*)' + name + '=([a-f0-9]{64})').exec(req.headers.cookie || '') || [])[1];
const newToken = () => crypto.randomBytes(32).toString('hex');

async function startSession(req, res, userId) {
  const token = newToken();
  await q(`INSERT INTO sessions (token, user_id) VALUES ($1,$2)`, [sha(token), userId]);
  res.setHeader('Set-Cookie', cookie(req, token, 60 * 60 * 24 * 90));
}

// ---------- пароли и защита от подбора ----------
const scrypt = require('util').promisify(crypto.scrypt);
async function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  return salt + ':' + (await scrypt(password, salt, 32)).toString('hex');
}
async function checkPassword(password, stored) {
  const hash = await hashPassword(password, stored.split(':')[0]);
  return crypto.timingSafeEqual(Buffer.from(hash), Buffer.from(stored));
}

const tries = new Map(); // ключ -> времена попыток за последние 15 минут
function limit(key, max) {
  const now = Date.now();
  const list = (tries.get(key) || []).filter(t => now - t < 15 * 60000);
  if (list.length >= max) fail(429, 'Слишком много попыток. Подожди 15 минут');
  list.push(now); tries.set(key, list);
}

// ---------- живые обновления (Server-Sent Events) ----------
const streams = new Map(); // userId -> Set(res)
function push(userId, event) {
  for (const res of streams.get(userId) || []) res.write(`data: ${JSON.stringify(event)}\n\n`);
}
setInterval(() => { for (const set of streams.values()) for (const res of set) res.write(': ping\n\n'); }, 25000).unref();

const MSG_COLS = `id, from_id AS "from", to_id AS "to", body AS text, (extract(epoch from created_at) * 1000)::float8 AS time`;

// ---------- API ----------
async function readBody(req) {
  if (!String(req.headers['content-type']).startsWith('application/json')) fail(415, 'Нужен JSON');
  let size = 0; const chunks = [];
  for await (const c of req) { size += c.length; if (size > 300000) fail(413, 'Слишком большой файл'); chunks.push(c); }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')) || {}; } catch { fail(400, 'Неверный запрос'); }
}

async function api(req, res, url) {
  const route = req.method + ' ' + url.pathname;
  const body = req.method === 'POST' ? await readBody(req) : {};

  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();

  if (route === 'POST /api/register') {
    const login = String(body.login || '').trim().toLowerCase();
    const password = String(body.password || '');
    if (!/^[a-z0-9_]{3,20}$/.test(login)) fail(400, 'Логин: 3–20 символов, латинские буквы, цифры и _');
    if (password.length < 8 || password.length > 100) fail(400, 'Пароль: не короче 8 символов');
    const nickname = cleanName(body.nickname);
    limit('new ' + ip, 5);
    const hash = await hashPassword(password);
    let user;
    for (let i = 0; i < 5 && !user; i++) {
      [user] = await q(`INSERT INTO users (id, login, password, nickname) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING RETURNING id`,
        [crypto.randomInt(100000000, 1000000000), login, hash, nickname]);
      if (!user && (await q(`SELECT 1 AS x FROM users WHERE login=$1`, [login])).length) fail(409, 'Этот логин уже занят');
    }
    if (!user) fail(500, 'Не получилось создать аккаунт');
    await startSession(req, res, user.id);
    return { ok: true };
  }

  if (route === 'POST /api/login') {
    const login = String(body.login || '').trim().toLowerCase().slice(0, 20);
    const password = String(body.password || '').slice(0, 100);
    limit('ip ' + ip, 30);
    limit('login ' + login, 10);
    const [u] = await q(`SELECT id, password FROM users WHERE login=$1`, [login]);
    if (!u || !(await checkPassword(password, u.password))) fail(400, 'Неверный логин или пароль');
    tries.delete('login ' + login);
    await startSession(req, res, u.id);
    return { ok: true };
  }

  // дальше — только для вошедших
  const token = readCookie(req, 'xrai');
  const [session] = token ? await q(`SELECT s.user_id, u.banned FROM sessions s JOIN users u ON u.id = s.user_id
    WHERE s.token=$1 AND s.created_at > now() - interval '90 days'`, [sha(token)]) : [];
  if (!session) fail(401, 'Войди заново');
  const uid = session.user_id;

  if (route === 'GET /api/me') return me(uid);
  // заблокированному доступны только профиль, обновления и выход
  if (session.banned && route !== 'GET /api/events' && route !== 'POST /api/logout') fail(403, 'Твой аккаунт заблокирован');

  if (route === 'POST /api/admin') {
    if (!ADMINS.has(uid)) fail(403, 'Только для администрации');
    const actions = {
      verify: ['verified', true, 'Галочка выдана'], unverify: ['verified', false, 'Галочка убрана'],
      ban: ['banned', true, 'Заблокирован'], unban: ['banned', false, 'Разблокирован']
    };
    if (!Object.hasOwn(actions, body.action)) fail(400, 'Неизвестное действие');
    const [column, value, label] = actions[body.action];
    const id = Number(body.id);
    if (!/^\d{9}$/.test(String(body.id))) fail(400, 'ID состоит из 9 цифр');
    if (body.action === 'ban' && ADMINS.has(id)) fail(400, 'Администратора заблокировать нельзя');
    const [u] = await q(`UPDATE users SET ${column}=$1 WHERE id=$2 RETURNING id, nickname`, [value, id]);
    if (!u) fail(404, 'Пользователя с таким ID нет');
    for (const userId of streams.keys()) push(userId, { type: 'refresh' });
    return { message: `${label}: ${u.nickname} (ID ${u.id})` };
  }

  if (route === 'GET /api/user') {
    const [u] = await q(`SELECT ${USER_COLS} FROM users WHERE id=$1`, [Number(url.searchParams.get('id')) | 0]);
    if (!u) fail(404, 'Пользователь не найден');
    return pub(u);
  }

  if (route === 'GET /api/events') {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache, no-transform', 'X-Accel-Buffering': 'no' });
    res.write(': ok\n\n');
    if (!streams.has(uid)) streams.set(uid, new Set());
    streams.get(uid).add(res);
    req.on('close', () => { const s = streams.get(uid); if (s) { s.delete(res); if (!s.size) streams.delete(uid); } });
    return null;
  }

  if (route === 'POST /api/logout') {
    await q(`DELETE FROM sessions WHERE token=$1`, [sha(token)]);
    res.setHeader('Set-Cookie', cookie(req, '', 0));
    return { ok: true };
  }

  if (route === 'POST /api/nickname') {
    const nickname = cleanName(body.nickname);
    const current = await me(uid);
    if (nickname === current.nickname) return current;
    const [ok] = await q(`UPDATE users SET nickname=$1, name_changed_at=now() WHERE id=$2
      AND (name_changed_at IS NULL OR name_changed_at < now() - interval '7 days') RETURNING id`, [nickname, uid]);
    if (!ok) fail(429, 'Никнейм можно менять только раз в неделю');
    return me(uid);
  }

  if (route === 'POST /api/avatar') {
    const a = body.image;
    if (a !== null && !(typeof a === 'string' && a.length < 250000 && /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(a))) fail(400, 'Нужна фотография');
    await q(`UPDATE users SET avatar=$1, avatar_v=avatar_v+1 WHERE id=$2`, [a, uid]);
    return me(uid);
  }

  if (route === 'POST /api/delete') {
    const partners = await q(`SELECT DISTINCT CASE WHEN from_id=$1 THEN to_id ELSE from_id END AS id FROM messages WHERE from_id=$1 OR to_id=$1`, [uid]);
    await q(`DELETE FROM users WHERE id=$1`, [uid]); // сообщения и сессии удаляются вместе с ним
    partners.forEach(p => push(p.id, { type: 'gone', id: uid }));
    for (const r of streams.get(uid) || []) r.end();
    res.setHeader('Set-Cookie', cookie(req, '', 0));
    return { ok: true };
  }

  const avatar = /^\/api\/avatar\/(\d{9})$/.exec(url.pathname);
  if (req.method === 'GET' && avatar) {
    const [u] = await q(`SELECT avatar FROM users WHERE id=$1 AND NOT banned`, [Number(avatar[1])]);
    if (!u || !u.avatar) fail(404, 'Нет фото');
    res.writeHead(200, { 'Content-Type': 'image/jpeg', 'Cache-Control': 'private, no-cache' });
    res.end(Buffer.from(u.avatar.split(',')[1], 'base64'));
    return null;
  }

  if (route === 'GET /api/search') {
    const text = (url.searchParams.get('q') || '').trim().slice(0, 32);
    if (!text) return [];
    const like = '%' + text.replace(/[\\%_]/g, '\\$&') + '%';
    return (await q(`SELECT ${USER_COLS} FROM users WHERE nickname ILIKE $1 AND id<>$2 AND NOT banned ORDER BY length(nickname), nickname LIMIT 30`, [like, uid])).map(pub);
  }

  if (route === 'GET /api/chats') {
    const rows = await q(`SELECT u.id, u.nickname, (u.avatar IS NOT NULL) AS has_avatar, u.avatar_v, u.verified, u.banned,
        m.from_id, m.body, (extract(epoch from m.created_at) * 1000)::float8 AS time
      FROM (SELECT DISTINCT ON (partner) partner, id FROM (
              SELECT id, CASE WHEN from_id=$1 THEN to_id ELSE from_id END AS partner FROM messages WHERE from_id=$1 OR to_id=$1
            ) x ORDER BY partner, id DESC) last
      JOIN messages m ON m.id = last.id JOIN users u ON u.id = last.partner
      ORDER BY m.id DESC`, [uid]);
    return rows.map(r => ({ user: pub(r), last: { text: r.body.slice(0, 100), time: r.time, mine: r.from_id === uid } }));
  }

  if (route === 'GET /api/messages') {
    const other = Number(url.searchParams.get('with')) | 0;
    return (await q(`SELECT * FROM (SELECT ${MSG_COLS} FROM messages
      WHERE (from_id=$1 AND to_id=$2) OR (from_id=$2 AND to_id=$1) ORDER BY id DESC LIMIT 200) t ORDER BY id`, [uid, other]));
  }

  if (route === 'POST /api/messages') {
    const to = Number(body.to) | 0;
    const text = String(body.text || '').trim();
    if (!text || text.length > 2000) fail(400, 'Сообщение: от 1 до 2000 символов');
    const [u] = await q(`SELECT banned FROM users WHERE id=$1`, [to]);
    if (!u || to === uid) fail(404, 'Пользователь не найден');
    if (u.banned) fail(403, 'Этот аккаунт заблокирован, ему нельзя написать');
    const [m] = await q(`INSERT INTO messages (from_id, to_id, body) VALUES ($1,$2,$3) RETURNING ${MSG_COLS}`, [uid, to, text]);
    push(to, { type: 'message', message: m });
    push(uid, { type: 'message', message: m });
    return m;
  }

  fail(404, 'Не найдено');
}

const FILES = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/style.css': ['style.css', 'text/css; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8']
};

const server = http.createServer(async (req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Security-Policy', "default-src 'self'; img-src 'self' data: blob:; frame-ancestors 'none'");
  try {
    const url = new URL(req.url, 'http://localhost');
    if (url.pathname.startsWith('/api/')) {
      const data = await api(req, res, url);
      if (data !== null) { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(data)); }
      return;
    }
    const file = FILES[url.pathname];
    if (!file) { res.writeHead(404); return res.end('Not found'); }
    res.writeHead(200, { 'Content-Type': file[1], 'Cache-Control': 'no-cache' });
    res.end(fs.readFileSync(path.join(__dirname, file[0])));
  } catch (e) {
    if (!(e instanceof ApiError)) console.error(e);
    if (res.headersSent) return res.end();
    res.writeHead(e.status || 500, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: e instanceof ApiError ? e.message : 'Ошибка сервера' }));
  }
});

(async () => {
  for (const sql of SCHEMA) await pool.query(sql);
  server.listen(PORT, () => console.log(`X-Rai Mobile: порт ${PORT}`));
})().catch(e => { console.error('Не удалось запустить:', e.message); process.exit(1); });
