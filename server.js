// server.js
const express = require('express');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const sqlite3 = require('sqlite3').verbose();

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'change-me-please';
const UPLOAD_DIR = path.join(__dirname, 'uploads');
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR);

const dbFile = path.join(__dirname, 'db.sqlite');
const db = new sqlite3.Database(dbFile);

db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password TEXT,
    security TEXT
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS tracks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    name TEXT,
    filename TEXT,
    size INTEGER,
    mime TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);
});

app.use(express.json());
app.use('/uploads', express.static(UPLOAD_DIR));
app.use(express.static(path.join(__dirname, 'public')));

// minimal cookie parser for token extraction
const cookieParser = (req, res, next) => {
  const header = req.headers.cookie || '';
  const obj = {};
  header.split(';').forEach(pair => {
    const idx = pair.indexOf('=');
    if (idx > 0) {
      const k = pair.slice(0, idx).trim();
      const v = pair.slice(idx + 1).trim();
      obj[k] = decodeURIComponent(v);
    }
  });
  req.cookies = obj;
  next();
};
app.use(cookieParser);

function createToken(user) {
  return jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '7d' });
}

function authMiddleware(req, res, next) {
  const token =
    (req.cookies && req.cookies.token) ||
    (req.headers['authorization'] && req.headers['authorization'].split(' ')[1]);
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    const data = jwt.verify(token, JWT_SECRET);
    req.user = data;
    next();
  } catch (e) {
    res.status(401).json({ error: 'Invalid token' });
  }
}

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOAD_DIR),
  filename: (req, file, cb) => {
    const unique = Date.now() + '-' + Math.round(Math.random() * 1e9);
    const safe = file.originalname.replace(/[^a-z0-9.\-_ ]/gi, '_');
    cb(null, unique + '-' + safe);
  }
});
const upload = multer({ storage });

// Register
app.post('/api/register', async (req, res) => {
  const { username, password, security } = req.body;
  if (!username || !password || !security) return res.status(400).json({ error: 'Missing fields' });
  db.get('SELECT * FROM users WHERE username = ?', [username], async (err, row) => {
    if (err) return res.status(500).json({ error: 'DB' });
    if (row) return res.status(400).json({ error: 'Username exists' });
    const hashed = await bcrypt.hash(password, 10);
    db.run('INSERT INTO users (username,password,security) VALUES (?,?,?)', [username, hashed, security], function (err) {
      if (err) return res.status(500).json({ error: 'DB insert failed' });
      const user = { id: this.lastID, username };
      const token = createToken(user);
      res.setHeader('Set-Cookie', `token=${token}; HttpOnly; Path=/; Max-Age=${7 * 24 * 3600}`);
      res.json({ ok: true, user: { id: user.id, username } });
    });
  });
});

// Login
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Missing fields' });
  db.get('SELECT * FROM users WHERE username = ?', [username], async (err, row) => {
    if (err) return res.status(500).json({ error: 'DB' });
    if (!row) return res.status(400).json({ error: 'Invalid credentials' });
    const ok = await bcrypt.compare(password, row.password);
    if (!ok) return res.status(400).json({ error: 'Invalid credentials' });
    const token = createToken({ id: row.id, username: row.username });
    res.setHeader('Set-Cookie', `token=${token}; HttpOnly; Path=/; Max-Age=${7 * 24 * 3600}`);
    res.json({ ok: true, user: { id: row.id, username: row.username } });
  });
});

// Forgot -> verify security then allow reset (we do not reveal original password)
app.post('/api/forgot', (req, res) => {
  const { username, security } = req.body;
  if (!username || !security) return res.status(400).json({ error: 'Missing' });
  db.get('SELECT * FROM users WHERE username = ?', [username], (err, row) => {
    if (err) return res.status(500).json({ error: 'DB' });
    if (!row) return res.status(400).json({ error: 'No such user' });
    if (row.security === security) {
      // Instead of revealing hashed password, return init OK to allow reset
      return res.json({ ok: true, message: 'Security matches. You may reset the password using /api/reset.' });
    } else return res.status(400).json({ error: 'Security mismatch' });
  });
});

app.post('/api/reset', async (req, res) => {
  const { username, security, newPassword } = req.body;
  if (!username || !security || !newPassword) return res.status(400).json({ error: 'Missing' });
  db.get('SELECT * FROM users WHERE username = ?', [username], async (err, row) => {
    if (err) return res.status(500).json({ error: 'DB' });
    if (!row) return res.status(400).json({ error: 'No such user' });
    if (row.security === security) {
      const hashed = await bcrypt.hash(newPassword, 10);
      db.run('UPDATE users SET password = ? WHERE id = ?', [hashed, row.id], function (err) {
        if (err) return res.status(500).json({ error: 'DB update' });
        res.json({ ok: true });
      });
    } else res.status(400).json({ error: 'Security mismatch' });
  });
});

app.post('/api/logout', (req, res) => {
  res.setHeader('Set-Cookie', 'token=; HttpOnly; Path=/; Max-Age=0');
  res.json({ ok: true });
});

// Upload (authenticated)
app.post('/api/upload', authMiddleware, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file' });
  const userId = req.user.id;
  const { originalname, filename, size, mimetype } = req.file;
  db.run('INSERT INTO tracks (user_id,name,filename,size,mime) VALUES (?,?,?,?)', [userId, originalname, filename, size, mimetype], function (err) {
    if (err) return res.status(500).json({ error: 'DB insert' });
    res.json({ ok: true, id: this.lastID, track: { id: this.lastID, name: originalname, filename, size } });
  });
});

// List tracks
app.get('/api/tracks', authMiddleware, (req, res) => {
  const userId = req.user.id;
  db.all('SELECT id,name,filename,size,mime,created_at FROM tracks WHERE user_id = ? ORDER BY created_at DESC', [userId], (err, rows) => {
    if (err) return res.status(500).json({ error: 'DB' });
    const out = rows.map(r => ({ ...r, url: `/uploads/${r.filename}` }));
    res.json({ ok: true, tracks: out });
  });
});

// Delete track
app.delete('/api/tracks/:id', authMiddleware, (req, res) => {
  const id = Number(req.params.id);
  if (!id) return res.status(400).json({ error: 'Invalid id' });
  db.get('SELECT * FROM tracks WHERE id = ?', [id], (err, row) => {
    if (err) return res.status(500).json({ error: 'DB' });
    if (!row) return res.status(404).json({ error: 'Not found' });
    if (row.user_id !== req.user.id) return res.status(403).json({ error: 'Forbidden' });
    const filepath = path.join(UPLOAD_DIR, row.filename);
    fs.unlink(filepath, () => { /* ignore error */ });
    db.run('DELETE FROM tracks WHERE id = ?', [id], function (err) {
      if (err) return res.status(500).json({ error: 'DB delete' });
      res.json({ ok: true });
    });
  });
});

app.listen(PORT, () => console.log('Server listening on', PORT));
