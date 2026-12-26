'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Pool } = require('pg');

const PORT = process.env.PORT || 3000;
const CLIENT_ID = process.env.YANDEX_CLIENT_ID;
const CLIENT_SECRET = process.env.YANDEX_CLIENT_SECRET;
const BASE_URL = (process.env.BASE_URL || process.env.RENDER_EXTERNAL_URL || `http://localhost:${PORT}`).replace(/\/+$/, '');
const REDIRECT_URI = BASE_URL + '/auth/callback';

for (const name of ['DATABASE_URL', 'YANDEX_CLIENT_ID', 'YANDEX_CLIENT_SECRET']) {
  if (!process.env[name]) { console.error('Нет переменной ' + name); process.exit(1); }
}

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
pool.on('error', e => console.error('База:', e.message));
const q = async (sql, params) => (await pool.query(sql, params)).rows;

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, yandex_id TEXT UNIQUE NOT NULL, nickname TEXT NOT NULL,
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
  `CREATE TABLE IF NOT EXISTS signups (
    token TEXT PRIMARY KEY, yandex_id TEXT NOT NULL, expires_at TIMESTAMPTZ NOT NULL)`
];

const sha = s => crypto.createHash('sha256').update(s).digest('hex');

class ApiError extends Error { constructor(status, message) { super(message); this.status = status; } }
const fail = (status, message) => { throw new ApiError(status, message); };

function cleanName(raw) {
  const n = String(raw || '').replace(/[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e]/g, '').replace(/\s+/g, ' ').trim();
  if ([...n].length < 2 || [...n].length > 32) fail(400, 'Никнейм: от 2 до 32 символов');
  return n;
}

// ---------- пользователи и сессии ----------
const USER_COLS = `id, nickname, (avatar IS NOT NULL) AS has_avatar, avatar_v`;
const pub = u => ({ id: u.id, nickname: u.nickname, avatar: u.has_avatar ? `/api/avatar/${u.id}?v=${u.avatar_v}` : null });

async function me(userId) {
  const [u] = await q(`SELECT ${USER_COLS},
    (extract(epoch from name_changed_at + interval '7 days') * 1000)::float8 AS next_name FROM users WHERE id=$1`, [userId]);
  if (!u) fail(401, 'Войди заново');
  return { ...pub(u), nextNameChange: u.next_name && u.next_name > Date.now() ? u.next_name : null };
}

const secure = BASE_URL.startsWith('https:') ? '; Secure' : '';
const cookie = (name, value, age, sameSite = 'Strict') => `${name}=${value}; HttpOnly; SameSite=${sameSite}; Path=/; Max-Age=${age}${secure}`;
const readCookie = (req, name) => (new RegExp('(?:^|;\\s*)' + name + '=([a-f0-9]{64})').exec(req.headers.cookie || '') || [])[1];
const newToken = () => crypto.randomBytes(32).toString('hex');

async function login(res, userId) {
  const token = newToken();
  await q(`INSERT INTO sessions (token, user_id) VALUES ($1,$2)`, [sha(token), userId]);
  res.setHeader('Set-Cookie', [cookie('xrai', token, 60 * 60 * 24 * 90), cookie('xrai_new', '', 0)]);
}

// ---------- вход через Яндекс ID ----------
function redirect(res, location) { res.writeHead(302, { Location: location, 'Cache-Control': 'no-store' }); res.end(); }

async function yandexId(code) {
  const tokenRes = await fetch('https://oauth.yandex.ru/token', {
    method: 'POST', signal: AbortSignal.timeout(15000),
    body: new URLSearchParams({ grant_type: 'authorization_code', code, client_id: CLIENT_ID, client_secret: CLIENT_SECRET })
  });
  const token = await tokenRes.json();
  if (!token.access_token) throw new Error('Яндекс не выдал токен: ' + token.error);
  const infoRes = await fetch('https://login.yandex.ru/info?format=json', {
    signal: AbortSignal.timeout(15000), headers: { Authorization: 'OAuth ' + token.access_token }
  });
  const info = await infoRes.json();
  if (!info.id) throw new Error('Яндекс не вернул id пользователя');
  return String(info.id);
}

async function auth(req, res, url) {
  if (url.pathname === '/auth/yandex') {
    // state защищает от подмены входа
    const state = newToken();
    res.setHeader('Set-Cookie', cookie('xrai_state', state, 600, 'Lax'));
    return redirect(res, 'https://oauth.yandex.ru/authorize?' + new URLSearchParams(
      { response_type: 'code', client_id: CLIENT_ID, redirect_uri: REDIRECT_URI, state }));
  }
  const code = url.searchParams.get('code');
  if (!code || url.searchParams.get('state') !== readCookie(req, 'xrai_state')) return redirect(res, '/?error=login');
  try {
    const yid = await yandexId(code);
    const [u] = await q(`SELECT id FROM users WHERE yandex_id=$1`, [yid]);
    if (u) await login(res, u.id);
    else {
      // новый человек: 10 минут на выбор никнейма
      const signup = newToken();
      await q(`DELETE FROM signups WHERE expires_at < now()`);
      await q(`INSERT INTO signups (token, yandex_id, expires_at) VALUES ($1,$2, now() + interval '10 minutes')`, [sha(signup), yid]);
      res.setHeader('Set-Cookie', cookie('xrai_new', signup, 600));
    }
    redirect(res, u ? '/' : '/?signup=1');
  } catch (e) {
    console.error(e.message);
    redirect(res, '/?error=login');
  }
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

  if (route === 'POST /api/register') {
    const nickname = cleanName(body.nickname);
    const signup = readCookie(req, 'xrai_new');
    const [s] = signup ? await q(`SELECT yandex_id FROM signups WHERE token=$1 AND expires_at > now()`, [sha(signup)]) : [];
    if (!s) fail(400, 'Время вышло. Войди через Яндекс ещё раз');
    let user;
    for (let i = 0; i < 5 && !user; i++) {
      [user] = await q(`INSERT INTO users (id, yandex_id, nickname) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING RETURNING id`,
        [crypto.randomInt(100000000, 1000000000), s.yandex_id, nickname]);
    }
    if (!user) fail(409, 'Не получилось создать аккаунт. Попробуй войти ещё раз');
    await q(`DELETE FROM signups WHERE yandex_id=$1`, [s.yandex_id]);
    await login(res, user.id);
    return { ok: true };
  }

  // дальше — только для вошедших
  const token = readCookie(req, 'xrai');
  const [session] = token ? await q(`SELECT user_id FROM sessions WHERE token=$1 AND created_at > now() - interval '90 days'`, [sha(token)]) : [];
  if (!session) fail(401, 'Войди заново');
  const uid = session.user_id;

  if (route === 'GET /api/me') return me(uid);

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
    res.setHeader('Set-Cookie', cookie('xrai', '', 0));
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
    res.setHeader('Set-Cookie', cookie('xrai', '', 0));
    return { ok: true };
  }

  const avatar = /^\/api\/avatar\/(\d{9})$/.exec(url.pathname);
  if (req.method === 'GET' && avatar) {
    const [u] = await q(`SELECT avatar FROM users WHERE id=$1`, [Number(avatar[1])]);
    if (!u || !u.avatar) fail(404, 'Нет фото');
    res.writeHead(200, { 'Content-Type': 'image/jpeg', 'Cache-Control': 'private, max-age=31536000' });
    res.end(Buffer.from(u.avatar.split(',')[1], 'base64'));
    return null;
  }

  if (route === 'GET /api/search') {
    const text = (url.searchParams.get('q') || '').trim().slice(0, 32);
    if (!text) return [];
    const like = '%' + text.replace(/[\\%_]/g, '\\$&') + '%';
    return (await q(`SELECT ${USER_COLS} FROM users WHERE nickname ILIKE $1 AND id<>$2 ORDER BY length(nickname), nickname LIMIT 30`, [like, uid])).map(pub);
  }

  if (route === 'GET /api/chats') {
    const rows = await q(`SELECT u.id, u.nickname, (u.avatar IS NOT NULL) AS has_avatar, u.avatar_v,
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
    const [u] = await q(`SELECT id FROM users WHERE id=$1`, [to]);
    if (!u || to === uid) fail(404, 'Пользователь не найден');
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
    if (url.pathname === '/auth/yandex' || url.pathname === '/auth/callback') return await auth(req, res, url);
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
  server.listen(PORT, () => console.log(`X-Rai Mobile: порт ${PORT}, Redirect URI: ${REDIRECT_URI}`));
})().catch(e => { console.error('Не удалось запустить:', e.message); process.exit(1); });
