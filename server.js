'use strict';
require('dotenv').config();
const path = require('path');
const fs = require('fs');
const express = require('express');
const helmet = require('helmet');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');
const { rateLimit } = require('express-rate-limit');

const app = express();
const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });
if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  if (process.env.NODE_ENV === 'production') throw new Error('Set SESSION_SECRET to a random string of at least 32 characters.');
  process.env.SESSION_SECRET = 'local-development-only-secret-change-before-deploy-123456';
}
const db = new Database(path.join(DATA_DIR, 'planner.sqlite'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
 CREATE TABLE IF NOT EXISTS users (
   id INTEGER PRIMARY KEY AUTOINCREMENT,
   username TEXT NOT NULL UNIQUE,
   password_hash TEXT NOT NULL,
   created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
 );
 CREATE TABLE IF NOT EXISTS planner_state (
   user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
   state_json TEXT NOT NULL,
   updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
 );
 CREATE TABLE IF NOT EXISTS work_sessions (
   id TEXT PRIMARY KEY,
   user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
   kind TEXT NOT NULL,
   task TEXT NOT NULL,
   started_at TEXT NOT NULL,
   ended_at TEXT NOT NULL,
   duration_seconds INTEGER NOT NULL,
   completed INTEGER NOT NULL DEFAULT 1,
   created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
 );
 CREATE INDEX IF NOT EXISTS idx_sessions_user_start ON work_sessions(user_id, started_at DESC);
 CREATE TABLE IF NOT EXISTS reminders (
   id TEXT PRIMARY KEY,
   user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
   title TEXT NOT NULL,
   note TEXT NOT NULL DEFAULT '',
   remind_at TEXT NOT NULL,
   repeat_rule TEXT NOT NULL DEFAULT 'none',
   done INTEGER NOT NULL DEFAULT 0,
   notified_at TEXT,
   created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
 );
 CREATE INDEX IF NOT EXISTS idx_reminders_due ON reminders(user_id, remind_at, done, notified_at);
`);

const bootstrapUsername = process.env.ADMIN_USERNAME;
const bootstrapPassword = process.env.ADMIN_PASSWORD;
if (!bootstrapUsername || !bootstrapPassword || bootstrapPassword.length < 12) {
  throw new Error('Set ADMIN_USERNAME and ADMIN_PASSWORD (at least 12 characters) in your private environment variables.');
}
const hash = bcrypt.hashSync(bootstrapPassword, 12);
const firstAccount = db.prepare('SELECT id FROM users ORDER BY id LIMIT 1').get();
if (!firstAccount) {
  db.prepare('INSERT INTO users(username,password_hash) VALUES(?,?)').run(bootstrapUsername, hash);
} else {
  db.prepare('UPDATE users SET username=?,password_hash=? WHERE id=?').run(bootstrapUsername, hash, firstAccount.id);
  db.prepare('DELETE FROM users WHERE id<>?').run(firstAccount.id);
}

app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false }));
app.use(express.json({ limit: '2mb' }));
app.use(session({
  store: new SQLiteStore({ db: 'sessions.sqlite', dir: DATA_DIR, concurrentDB: true }),
  name: 'ds90.sid', secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 1000 * 60 * 60 * 24 * 14 }
}));
if (process.env.NODE_ENV === 'production') app.set('trust proxy', 1);
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: 'draft-7', legacyHeaders: false });
const requireAuth = (req, res, next) => req.session.userId ? next() : res.status(401).json({ error: 'برای این کار ابتدا وارد حساب شو.' });
const emailOk = v => typeof v === 'string' && v.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);

app.get('/api/health', (_req, res) => res.json({ ok: true }));
app.post('/api/login', authLimiter, async (req, res) => {
  const username = String(req.body.username || '').trim();
  const password = req.body.password;
  if (!username || typeof password !== 'string') return res.status(400).json({ error: 'نام کاربری یا رمز عبور معتبر نیست.' });
  const user = db.prepare('SELECT id,username,password_hash FROM users WHERE username=?').get(username);
  if (!user || !(await bcrypt.compare(password, user.password_hash))) return res.status(401).json({ error: 'نام کاربری یا رمز عبور اشتباه است.' });
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: 'ورود انجام نشد.' });
    req.session.userId = user.id;
    res.json({ ok: true, user: { username: user.username } });
  });
});
app.post('/api/logout', (req, res) => req.session.destroy(() => { res.clearCookie('ds90.sid'); res.json({ ok: true }); }));
app.get('/api/me', (req, res) => {
  if (!req.session.userId) return res.json({ user: null });
  const user = db.prepare('SELECT username FROM users WHERE id=?').get(req.session.userId);
  res.json({ user: user ? { username: user.username } : null });
});
app.get('/api/state', requireAuth, (req, res) => {
  const row = db.prepare('SELECT state_json,updated_at FROM planner_state WHERE user_id=?').get(req.session.userId);
  res.json({ state: row ? JSON.parse(row.state_json) : null, updatedAt: row?.updated_at || null });
});
app.put('/api/state', requireAuth, (req, res) => {
  const state = req.body?.state;
  if (!state || typeof state !== 'object' || Array.isArray(state)) return res.status(400).json({ error: 'ساختار اطلاعات معتبر نیست.' });
  const json = JSON.stringify(state);
  if (json.length > 1_500_000) return res.status(413).json({ error: 'حجم اطلاعات بیش از حد مجاز است.' });
  db.prepare(`INSERT INTO planner_state(user_id,state_json,updated_at) VALUES(?,?,CURRENT_TIMESTAMP)
    ON CONFLICT(user_id) DO UPDATE SET state_json=excluded.state_json,updated_at=CURRENT_TIMESTAMP`).run(req.session.userId, json);
  res.json({ ok: true, updatedAt: new Date().toISOString() });
});
app.post('/api/sessions', requireAuth, (req, res) => {
  const x = req.body || {};
  if (typeof x.id !== 'string' || typeof x.startedAt !== 'string' || typeof x.endedAt !== 'string' || !Number.isFinite(+x.durationSeconds) || +x.durationSeconds < 0 || +x.durationSeconds > 86400) return res.status(400).json({ error: 'اطلاعات بازه کاری معتبر نیست.' });
  db.prepare(`INSERT OR REPLACE INTO work_sessions(id,user_id,kind,task,started_at,ended_at,duration_seconds,completed)
    VALUES(?,?,?,?,?,?,?,?)`).run(x.id, req.session.userId, String(x.kind || 'کار'), String(x.task || '').slice(0,300), x.startedAt, x.endedAt, Math.round(+x.durationSeconds), x.completed === false ? 0 : 1);
  res.status(201).json({ ok: true });
});
app.get('/api/sessions', requireAuth, (req, res) => {
  const rows = db.prepare('SELECT id,kind,task,started_at AS startedAt,ended_at AS endedAt,duration_seconds AS durationSeconds,completed FROM work_sessions WHERE user_id=? ORDER BY started_at DESC LIMIT 1000').all(req.session.userId);
  res.json({ sessions: rows.map(x => ({ ...x, completed: !!x.completed })) });
});

app.get('/api/reminders', requireAuth, (req, res) => {
  const rows = db.prepare(`SELECT id,title,note,remind_at AS remindAt,repeat_rule AS repeatRule,done,notified_at AS notifiedAt
    FROM reminders WHERE user_id=? ORDER BY done ASC, remind_at ASC LIMIT 500`).all(req.session.userId);
  res.json({ reminders: rows.map(x => ({ ...x, done: !!x.done })) });
});
app.post('/api/reminders', requireAuth, (req, res) => {
  const x = req.body || {};
  const at = new Date(x.remindAt);
  if (typeof x.title !== 'string' || !x.title.trim() || !Number.isFinite(at.getTime())) return res.status(400).json({ error: 'عنوان و تاریخ یادآور را درست وارد کن.' });
  const repeat = ['none','daily','weekly'].includes(x.repeatRule) ? x.repeatRule : 'none';
  const id = require('crypto').randomUUID();
  db.prepare('INSERT INTO reminders(id,user_id,title,note,remind_at,repeat_rule) VALUES(?,?,?,?,?,?)')
    .run(id, req.session.userId, x.title.trim().slice(0,160), String(x.note || '').slice(0,1000), at.toISOString(), repeat);
  res.status(201).json({ ok: true, id });
});
app.patch('/api/reminders/:id', requireAuth, (req, res) => {
  const x = req.body || {};
  const row = db.prepare('SELECT id FROM reminders WHERE id=? AND user_id=?').get(req.params.id, req.session.userId);
  if (!row) return res.status(404).json({ error: 'یادآور پیدا نشد.' });
  if (typeof x.done === 'boolean') db.prepare('UPDATE reminders SET done=? WHERE id=? AND user_id=?').run(x.done ? 1 : 0, row.id, req.session.userId);
  res.json({ ok: true });
});
app.delete('/api/reminders/:id', requireAuth, (req, res) => {
  db.prepare('DELETE FROM reminders WHERE id=? AND user_id=?').run(req.params.id, req.session.userId);
  res.json({ ok: true });
});
app.get('/api/reminders/due', requireAuth, (req, res) => {
  const now = new Date().toISOString();
  const rows = db.prepare(`SELECT id,title,note,remind_at AS remindAt,repeat_rule AS repeatRule FROM reminders
    WHERE user_id=? AND done=0 AND notified_at IS NULL AND remind_at<=? ORDER BY remind_at ASC`).all(req.session.userId, now);
  const update = db.prepare('UPDATE reminders SET notified_at=? WHERE id=? AND user_id=?');
  const mark = db.transaction(items => items.forEach(x => update.run(now, x.id, req.session.userId)));
  mark(rows);
  for (const x of rows) {
    if (x.repeatRule === 'daily' || x.repeatRule === 'weekly') {
      const next = new Date(x.remindAt);
      if (x.repeatRule === 'daily') next.setDate(next.getDate()+1); else next.setDate(next.getDate()+7);
      db.prepare('INSERT INTO reminders(id,user_id,title,note,remind_at,repeat_rule) VALUES(?,?,?,?,?,?)')
        .run(require('crypto').randomUUID(), req.session.userId, x.title, x.note, next.toISOString(), x.repeatRule);
    }
  }
  res.json({ reminders: rows });
});

app.get('/planner.html', requireAuth, (_req, res) => res.sendFile(path.join(__dirname, 'public', 'planner.html')));
app.use(express.static(path.join(__dirname, 'public'), { extensions: ['html'], index: 'index.html' }));
app.get('*', (req, res) => { if (req.path === '/') return res.sendFile(path.join(__dirname, 'public', 'index.html')); if (req.path.endsWith('.html')) return res.redirect('/'); return res.status(404).send('Not found'); });
app.listen(PORT, () => console.log(`Planner listening on ${PORT}`));
