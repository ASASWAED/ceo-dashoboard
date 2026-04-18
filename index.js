const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const Database = require('better-sqlite3');
const path = require('path');

const app = express();
const db = new Database('dashboard.db');
const SECRET = 'asaswaed_secret_2026';

app.use(cors());
app.use(express.json());
app.use(express.static('public'));

// ═══════════════════════════════════════
// DATABASE SETUP
// ═══════════════════════════════════════
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT DEFAULT 'employee',
    company TEXT DEFAULT 'asas',
    dept TEXT DEFAULT '',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    section TEXT NOT NULL,
    company TEXT DEFAULT 'asas',
    priority TEXT DEFAULT 'low',
    badge TEXT DEFAULT '',
    done INTEGER DEFAULT 0,
    assigned_to INTEGER DEFAULT NULL,
    created_by INTEGER DEFAULT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(assigned_to) REFERENCES users(id),
    FOREIGN KEY(created_by) REFERENCES users(id)
  );

  CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    message TEXT NOT NULL,
    read INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id)
  );
`);

// Create default admin if not exists
const adminExists = db.prepare('SELECT id FROM users WHERE email = ?').get('admin@asaswaed.com');
if (!adminExists) {
  const hashed = bcrypt.hashSync('admin123', 10);
  db.prepare('INSERT INTO users (name, email, password, role, company) VALUES (?, ?, ?, ?, ?)').run('وليد مسفر الوادعي', 'admin@asaswaed.com', hashed, 'admin', 'asas');
}

// ═══════════════════════════════════════
// MIDDLEWARE
// ═══════════════════════════════════════
function auth(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'غير مصرح' });
  try {
    req.user = jwt.verify(token, SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'جلسة منتهية' });
  }
}

function adminOnly(req, res, next) {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'للمدير فقط' });
  next();
}

// ═══════════════════════════════════════
// AUTH ROUTES
// ═══════════════════════════════════════
app.post('/api/login', (req, res) => {
  const { email, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user || !bcrypt.compareSync(password, user.password))
    return res.status(401).json({ error: 'بيانات خاطئة' });
  const token = jwt.sign({ id: user.id, role: user.role, name: user.name, company: user.company }, SECRET, { expiresIn: '7d' });
  res.json({ token, user: { id: user.id, name: user.name, role: user.role, company: user.company, dept: user.dept } });
});

// ═══════════════════════════════════════
// USERS (ADMIN)
// ═══════════════════════════════════════
app.get('/api/users', auth, adminOnly, (req, res) => {
  const users = db.prepare('SELECT id, name, email, role, company, dept, created_at FROM users').all();
  res.json(users);
});

app.post('/api/users', auth, adminOnly, (req, res) => {
  const { name, email, password, role, company, dept } = req.body;
  if (!name || !email || !password) return res.status(400).json({ error: 'بيانات ناقصة' });
  try {
    const hashed = bcrypt.hashSync(password, 10);
    const result = db.prepare('INSERT INTO users (name, email, password, role, company, dept) VALUES (?, ?, ?, ?, ?, ?)').run(name, email, hashed, role || 'employee', company || 'asas', dept || '');
    res.json({ id: result.lastInsertRowid, name, email, role, company, dept });
  } catch (e) {
    res.status(400).json({ error: 'الإيميل مستخدم' });
  }
});

app.delete('/api/users/:id', auth, adminOnly, (req, res) => {
  db.prepare('DELETE FROM users WHERE id = ? AND role != "admin"').run(req.params.id);
  res.json({ ok: true });
});

// ═══════════════════════════════════════
// TASKS
// ═══════════════════════════════════════
app.get('/api/tasks', auth, (req, res) => {
  let tasks;
  if (req.user.role === 'admin') {
    tasks = db.prepare(`
      SELECT t.*, u.name as assigned_name 
      FROM tasks t LEFT JOIN users u ON t.assigned_to = u.id
      ORDER BY t.created_at DESC
    `).all();
  } else {
    tasks = db.prepare(`
      SELECT t.*, u.name as assigned_name 
      FROM tasks t LEFT JOIN users u ON t.assigned_to = u.id
      WHERE t.assigned_to = ?
      ORDER BY t.created_at DESC
    `).all(req.user.id);
  }
  res.json(tasks);
});

app.post('/api/tasks', auth, adminOnly, (req, res) => {
  const { title, section, company, priority, badge, assigned_to } = req.body;
  if (!title) return res.status(400).json({ error: 'عنوان المهمة مطلوب' });
  const result = db.prepare('INSERT INTO tasks (title, section, company, priority, badge, assigned_to, created_by) VALUES (?, ?, ?, ?, ?, ?, ?)').run(title, section || 'urgent', company || 'asas', priority || 'low', badge || '', assigned_to || null, req.user.id);
  
  // Send notification if assigned
  if (assigned_to) {
    db.prepare('INSERT INTO notifications (user_id, message) VALUES (?, ?)').run(assigned_to, `تم تكليفك بمهمة جديدة: ${title}`);
  }
  res.json({ id: result.lastInsertRowid });
});

app.put('/api/tasks/:id', auth, (req, res) => {
  const task = db.prepare('SELECT * FROM tasks WHERE id = ?').get(req.params.id);
  if (!task) return res.status(404).json({ error: 'مهمة غير موجودة' });
  if (req.user.role !== 'admin' && task.assigned_to !== req.user.id)
    return res.status(403).json({ error: 'غير مصرح' });
  
  const { done, title, priority, badge, assigned_to, section } = req.body;
  db.prepare('UPDATE tasks SET done=COALESCE(?,done), title=COALESCE(?,title), priority=COALESCE(?,priority), badge=COALESCE(?,badge), assigned_to=COALESCE(?,assigned_to), section=COALESCE(?,section) WHERE id=?').run(done !== undefined ? (done ? 1 : 0) : null, title || null, priority || null, badge || null, assigned_to || null, section || null, req.params.id);
  res.json({ ok: true });
});

app.delete('/api/tasks/:id', auth, adminOnly, (req, res) => {
  db.prepare('DELETE FROM tasks WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

// ═══════════════════════════════════════
// NOTIFICATIONS
// ═══════════════════════════════════════
app.get('/api/notifications', auth, (req, res) => {
  const notifs = db.prepare('SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT 20').all(req.user.id);
  res.json(notifs);
});

app.put('/api/notifications/read', auth, (req, res) => {
  db.prepare('UPDATE notifications SET read = 1 WHERE user_id = ?').run(req.user.id);
  res.json({ ok: true });
});

// ═══════════════════════════════════════
// START
// ═══════════════════════════════════════
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`✅ السيرفر شغال على http://localhost:${PORT}`));
