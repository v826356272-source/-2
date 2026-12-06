'use strict';
// Сервер казино «Золотой туз»: аккаунты, баланс, выдача фишек по нику.
// Запуск: node server.js   (нужен Node.js 18+, внешние пакеты не нужны)
// Переменные окружения: PORT, DATA_DIR (папка для db.json), ADMIN_PASSWORD (пароль gladiator69)

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const ADMIN_NICK = 'gladiator69';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
if (!ADMIN_PASSWORD || ADMIN_PASSWORD.length < 8) {
  console.error('Задайте переменную окружения ADMIN_PASSWORD (минимум 8 символов).');
  process.exit(1);
}
const DAY = 864e5;

// ---------- База (один JSON-файл) ----------
fs.mkdirSync(DATA_DIR, { recursive: true });
const mk = o => Object.assign(Object.create(null), o || {});
let db = { users: {}, sessions: {} };
try { db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); } catch (e) {}
db.users = mk(db.users);
db.sessions = mk(db.sessions);

let saveTimer = null;
function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    const tmp = DB_FILE + '.tmp';
    fs.writeFile(tmp, JSON.stringify(db), err => { if (!err) fs.rename(tmp, DB_FILE, () => {}); });
  }, 300);
}

// ---------- Пароли ----------
const hash = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString('hex');
function makeUser(nick, pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  return { nick, salt, hash: hash(pw, salt), data: {}, ts: 0, pending: 0, created: Date.now() };
}
function checkPw(u, pw) {
  const a = Buffer.from(hash(pw, u.salt), 'hex'), b = Buffer.from(u.hash, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// Админ-аккаунт создаётся при старте; сменить пароль можно через ADMIN_PASSWORD
{
  const old = db.users[ADMIN_NICK];
  if (!old || !checkPw(old, ADMIN_PASSWORD)) {
    const u = makeUser(ADMIN_NICK, ADMIN_PASSWORD);
    if (old) { u.data = old.data; u.ts = old.ts; u.pending = old.pending; }
    db.users[ADMIN_NICK] = u;
    save();
  }
}

// ---------- Защита от подбора пароля ----------
const fails = new Map();
const ipOf = req => (String(req.headers['x-forwarded-for'] || '').split(',')[0].trim()) || req.socket.remoteAddress || '?';
const limited = ip => { const f = fails.get(ip); return !!f && f.n >= 10 && Date.now() - f.t < 600000; };
function addFail(ip) {
  const f = fails.get(ip);
  if (!f || Date.now() - f.t > 600000) fails.set(ip, { n: 1, t: Date.now() }); else f.n++;
}

// ---------- Вспомогательное ----------
function send(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
}
function readBody(req) {
  return new Promise((ok, no) => {
    let s = '';
    req.on('data', c => { s += c; if (s.length > 20000) { no(new Error('big')); req.destroy(); } });
    req.on('end', () => { try { ok(s ? JSON.parse(s) : {}); } catch (e) { no(new Error('bad json')); } });
  });
}
function newSession(key) {
  const now = Date.now();
  for (const t in db.sessions) if (db.sessions[t].exp < now) delete db.sessions[t];
  const token = crypto.randomBytes(24).toString('hex');
  db.sessions[token] = { k: key, exp: now + 30 * DAY };
  save();
  return token;
}
function authUser(req) {
  const m = /^Bearer ([a-f0-9]{48})$/.exec(req.headers.authorization || '');
  const s = m && db.sessions[m[1]];
  if (!s || s.exp < Date.now() || !db.users[s.k]) return null;
  return { token: m[1], key: s.k, user: db.users[s.k] };
}
function cleanData(d) {
  const o = {};
  if (!d || typeof d !== 'object') return o;
  const num = (v, max) => { v = Number(v); return Number.isFinite(v) && v >= 0 && v <= max ? v : null; };
  const bal = num(d.bal, 1e12), xp = num(d.xp, 1e12), daily = num(d.daily, 4e12);
  if (bal !== null) o.bal = bal;
  if (xp !== null) o.xp = xp;
  if (daily !== null) o.daily = daily;
  try {
    const s = typeof d.st === 'string' ? JSON.parse(d.st) : d.st;
    if (s && typeof s === 'object') {
      const r = num(s.r, 1e9), b = num(s.b, 1e12);
      if (r !== null && b !== null) o.st = { r, b };
    }
  } catch (e) {}
  return o;
}
const NICK_RE = /^[\p{L}\p{N}_]{3,16}$/u;
const session = (key, user, token) => ({ token, nick: user.nick, admin: key === ADMIN_NICK, data: user.data, ts: user.ts });

// ---------- API ----------
async function api(req, res, name) {
  const ip = ipOf(req);
  let b = {};
  if (req.method === 'POST' || req.method === 'PUT') b = await readBody(req);

  if (name === 'register' && req.method === 'POST') {
    if (limited(ip)) return send(res, 429, { error: 'Слишком много попыток, подождите 10 минут' });
    const nick = String(b.nick || '').trim(), pw = String(b.password || '');
    if (!NICK_RE.test(nick)) return send(res, 400, { error: 'Ник: 3–16 символов, буквы, цифры и _' });
    if (pw.length < 4 || pw.length > 100) return send(res, 400, { error: 'Пароль: минимум 4 символа' });
    const key = nick.toLowerCase();
    if (db.users[key]) { addFail(ip); return send(res, 409, { error: 'Такой ник уже занят' }); }
    const u = makeUser(nick, pw);
    db.users[key] = u;
    return send(res, 200, session(key, u, newSession(key)));
  }

  if (name === 'login' && req.method === 'POST') {
    if (limited(ip)) return send(res, 429, { error: 'Слишком много попыток, подождите 10 минут' });
    const key = String(b.nick || '').trim().toLowerCase(), u = db.users[key];
    if (!u || !checkPw(u, String(b.password || ''))) { addFail(ip); return send(res, 401, { error: 'Неверный ник или пароль' }); }
    return send(res, 200, session(key, u, newSession(key)));
  }

  const a = authUser(req);
  if (!a) return send(res, 401, { error: 'Нужно войти' });
  const { user, key } = a;

  if (name === 'me' && req.method === 'GET')
    return send(res, 200, { nick: user.nick, admin: key === ADMIN_NICK, data: user.data, ts: user.ts, pending: user.pending });

  if (name === 'data' && req.method === 'PUT') {
    user.data = Object.assign(user.data || {}, cleanData(b.data));
    user.ts = Date.now();
    save();
    return send(res, 200, { ts: user.ts });
  }

  if (name === 'claim' && req.method === 'POST') {
    const amount = user.pending || 0;
    user.pending = 0;
    if (amount) save();
    return send(res, 200, { amount });
  }

  if (name === 'logout' && req.method === 'POST') {
    delete db.sessions[a.token];
    save();
    return send(res, 200, { ok: true });
  }

  // ----- Только администратор -----
  if (name.startsWith('admin/')) {
    if (key !== ADMIN_NICK) return send(res, 403, { error: 'Нет доступа' });

    if (name === 'admin/users' && req.method === 'GET') {
      const users = Object.keys(db.users).sort().map(k => {
        const u = db.users[k];
        return { nick: u.nick, bal: Math.floor(u.data && u.data.bal !== undefined ? u.data.bal : 1000), xp: Math.floor((u.data && u.data.xp) || 0), pending: u.pending || 0 };
      });
      return send(res, 200, { users });
    }

    if (name === 'admin/give' && req.method === 'POST') {
      const t = db.users[String(b.nick || '').trim().toLowerCase()];
      const n = Math.floor(Number(b.amount));
      if (!t) return send(res, 404, { error: 'Игрок не найден' });
      if (!(n > 0 && n <= 1e9)) return send(res, 400, { error: 'Сумма: от 1 до 1 000 000 000' });
      t.pending = Math.min((t.pending || 0) + n, 1e12);
      save();
      return send(res, 200, { ok: true, nick: t.nick });
    }

    if (name === 'admin/delete' && req.method === 'POST') {
      const k = String(b.nick || '').trim().toLowerCase();
      if (k === ADMIN_NICK) return send(res, 400, { error: 'Админа удалить нельзя' });
      if (!db.users[k]) return send(res, 404, { error: 'Игрок не найден' });
      delete db.users[k];
      for (const t in db.sessions) if (db.sessions[t].k === k) delete db.sessions[t];
      save();
      return send(res, 200, { ok: true });
    }
  }
  return send(res, 404, { error: 'Не найдено' });
}

// ---------- HTTP ----------
http.createServer(async (req, res) => {
  try {
    const url = (req.url || '/').split('?')[0];
    if (url.startsWith('/api/')) return await api(req, res, url.slice(5));
    if (url === '/health') { res.writeHead(200); return res.end('ok'); }
    if (url === '/' || url === '/index.html') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-cache' });
      return res.end(fs.readFileSync(path.join(__dirname, 'index.html')));
    }
    res.writeHead(404); res.end('Not found');
  } catch (e) {
    if (!res.headersSent) send(res, 400, { error: 'Некорректный запрос' }); else res.end();
  }
}).listen(PORT, () => console.log('Казино запущено: http://localhost:' + PORT));
