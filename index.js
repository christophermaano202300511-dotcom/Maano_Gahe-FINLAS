const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const app = express();
app.use(cors());
app.use(express.json());

// ─── Database Setup (SQLite — works in StackBlitz) ────────────────────────────

const db = new Database('./smartattend.db');
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL,
    email      TEXT NOT NULL UNIQUE,
    password   TEXT NOT NULL,
    role       TEXT NOT NULL DEFAULT 'teacher' CHECK(role IN ('admin','teacher')),
    created_at TEXT DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS classes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL,
    subject    TEXT,
    teacher_id INTEGER NOT NULL,
    created_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (teacher_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS students (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id TEXT NOT NULL UNIQUE,
    first_name TEXT NOT NULL,
    last_name  TEXT NOT NULL,
    email      TEXT,
    class_id   INTEGER,
    created_at TEXT DEFAULT (datetime('now')),
    updated_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE SET NULL
  );

  CREATE TABLE IF NOT EXISTS attendance (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id  INTEGER NOT NULL,
    class_id    INTEGER NOT NULL,
    date        TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'absent'
                CHECK(status IN ('present','absent','late','excused')),
    recorded_by INTEGER NOT NULL,
    notes       TEXT,
    created_at  TEXT DEFAULT (datetime('now')),
    updated_at  TEXT DEFAULT (datetime('now')),
    UNIQUE(student_id, class_id, date),
    FOREIGN KEY (student_id)  REFERENCES students(id) ON DELETE CASCADE,
    FOREIGN KEY (class_id)    REFERENCES classes(id)  ON DELETE CASCADE,
    FOREIGN KEY (recorded_by) REFERENCES users(id)
  );
`);

// Seed default admin if none exists (password: admin123)
const adminExists = db.prepare("SELECT id FROM users WHERE role = 'admin' LIMIT 1").get();
if (!adminExists) {
  const hashed = bcrypt.hashSync('admin123', 10);
  db.prepare("INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, 'admin')")
    .run('System Admin', 'admin@smartattend.com', hashed);
  console.log('Default admin created → admin@smartattend.com / admin123');
}

// ─── Auth Middleware ──────────────────────────────────────────────────────────

const JWT_SECRET = process.env.JWT_SECRET || 'smartattend_secret_key';

const authenticate = (req, res, next) => {
  const token = req.headers['authorization']?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token provided.' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(403).json({ error: 'Invalid or expired token.' });
  }
};

const adminOnly = (req, res, next) => {
  if (req.user.role !== 'admin')
    return res.status(403).json({ error: 'Admin access required.' });
  next();
};

// ─── AUTH ROUTES ──────────────────────────────────────────────────────────────

// POST /api/auth/login
app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password)
    return res.status(400).json({ error: 'Email and password are required.' });

  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user || !bcrypt.compareSync(password, user.password))
    return res.status(401).json({ error: 'Invalid email or password.' });

  const token = jwt.sign(
    { id: user.id, email: user.email, role: user.role },
    JWT_SECRET,
    { expiresIn: '8h' }
  );

  res.json({
    message: 'Login successful.',
    token,
    user: { id: user.id, name: user.name, email: user.email, role: user.role },
  });
});

// POST /api/auth/register  (Admin only)
app.post('/api/auth/register', authenticate, adminOnly, (req, res) => {
  const { name, email, password, role } = req.body;
  if (!name || !email || !password)
    return res.status(400).json({ error: 'Name, email, and password are required.' });

  const userRole = ['admin', 'teacher'].includes(role) ? role : 'teacher';

  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (existing) return res.status(409).json({ error: 'Email already registered.' });

  const hashed = bcrypt.hashSync(password, 10);
  const result = db
    .prepare('INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)')
    .run(name, email, hashed, userRole);

  res.status(201).json({ message: 'User registered.', userId: result.lastInsertRowid });
});

// GET /api/auth/me
app.get('/api/auth/me', authenticate, (req, res) => {
  const user = db
    .prepare('SELECT id, name, email, role, created_at FROM users WHERE id = ?')
    .get(req.user.id);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  res.json(user);
});

// ─── STUDENT ROUTES ───────────────────────────────────────────────────────────

// GET /api/students?class_id=
app.get('/api/students', authenticate, (req, res) => {
  const { class_id } = req.query;
  let query = `
    SELECT s.*, c.name AS class_name
    FROM students s LEFT JOIN classes c ON s.class_id = c.id
  `;
  const params = [];
  if (class_id) { query += ' WHERE s.class_id = ?'; params.push(class_id); }
  query += ' ORDER BY s.last_name, s.first_name';

  const students = db.prepare(query).all(...params);
  res.json(students);
});

// GET /api/students/:id
app.get('/api/students/:id', authenticate, (req, res) => {
  const student = db.prepare(`
    SELECT s.*, c.name AS class_name
    FROM students s LEFT JOIN classes c ON s.class_id = c.id
    WHERE s.id = ?
  `).get(req.params.id);
  if (!student) return res.status(404).json({ error: 'Student not found.' });
  res.json(student);
});

// POST /api/students  (Admin only)
app.post('/api/students', authenticate, adminOnly, (req, res) => {
  const { student_id, first_name, last_name, email, class_id } = req.body;
  if (!student_id || !first_name || !last_name)
    return res.status(400).json({ error: 'student_id, first_name, and last_name are required.' });

  const existing = db.prepare('SELECT id FROM students WHERE student_id = ?').get(student_id);
  if (existing) return res.status(409).json({ error: 'Student ID already exists.' });

  const result = db
    .prepare('INSERT INTO students (student_id, first_name, last_name, email, class_id) VALUES (?, ?, ?, ?, ?)')
    .run(student_id, first_name, last_name, email || null, class_id || null);

  res.status(201).json({ message: 'Student created.', id: result.lastInsertRowid });
});

// PUT /api/students/:id  (Admin only)
app.put('/api/students/:id', authenticate, adminOnly, (req, res) => {
  const { id } = req.params;
  const existing = db.prepare('SELECT * FROM students WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: 'Student not found.' });

  const { student_id, first_name, last_name, email, class_id } = req.body;
  db.prepare(`
    UPDATE students SET
      student_id = ?, first_name = ?, last_name = ?,
      email = ?, class_id = ?, updated_at = datetime('now')
    WHERE id = ?
  `).run(
    student_id  ?? existing.student_id,
    first_name  ?? existing.first_name,
    last_name   ?? existing.last_name,
    email       ?? existing.email,
    class_id    ?? existing.class_id,
    id
  );
  res.json({ message: 'Student updated.' });
});

// DELETE /api/students/:id  (Admin only)
app.delete('/api/students/:id', authenticate, adminOnly, (req, res) => {
  const existing = db.prepare('SELECT id FROM students WHERE id = ?').get(req.params.id);
  if (!existing) return res.status(404).json({ error: 'Student not found.' });

  db.prepare('DELETE FROM students WHERE id = ?').run(req.params.id);
  res.json({ message: 'Student deleted.' });
});

// ─── CLASS ROUTES ─────────────────────────────────────────────────────────────

// GET /api/classes
app.get('/api/classes', authenticate, (req, res) => {
  const classes = db.prepare(`
    SELECT c.*, u.name AS teacher_name
    FROM classes c JOIN users u ON c.teacher_id = u.id
    ORDER BY c.name
  `).all();
  res.json(classes);
});

// POST /api/classes  (Admin only)
app.post('/api/classes', authenticate, adminOnly, (req, res) => {
  const { name, subject, teacher_id } = req.body;
  if (!name || !teacher_id)
    return res.status(400).json({ error: 'name and teacher_id are required.' });

  const teacher = db.prepare('SELECT id FROM users WHERE id = ? AND role = ?').get(teacher_id, 'teacher');
  if (!teacher) return res.status(404).json({ error: 'Teacher not found.' });

  const result = db
    .prepare('INSERT INTO classes (name, subject, teacher_id) VALUES (?, ?, ?)')
    .run(name, subject || null, teacher_id);

  res.status(201).json({ message: 'Class created.', id: result.lastInsertRowid });
});

// PUT /api/classes/:id  (Admin only)
app.put('/api/classes/:id', authenticate, adminOnly, (req, res) => {
  const existing = db.prepare('SELECT * FROM classes WHERE id = ?').get(req.params.id);
  if (!existing) return res.status(404).json({ error: 'Class not found.' });

  const { name, subject, teacher_id } = req.body;
  db.prepare('UPDATE classes SET name = ?, subject = ?, teacher_id = ? WHERE id = ?')
    .run(name ?? existing.name, subject ?? existing.subject, teacher_id ?? existing.teacher_id, req.params.id);

  res.json({ message: 'Class updated.' });
});

// DELETE /api/classes/:id  (Admin only)
app.delete('/api/classes/:id', authenticate, adminOnly, (req, res) => {
  const existing = db.prepare('SELECT id FROM classes WHERE id = ?').get(req.params.id);
  if (!existing) return res.status(404).json({ error: 'Class not found.' });

  db.prepare('DELETE FROM classes WHERE id = ?').run(req.params.id);
  res.json({ message: 'Class deleted.' });
});

// ─── ATTENDANCE ROUTES ────────────────────────────────────────────────────────

// POST /api/attendance  — batch mark attendance
// Body: { class_id, date, records: [{ student_id, status, notes }] }
app.post('/api/attendance', authenticate, (req, res) => {
  const { class_id, date, records } = req.body;

  if (!class_id || !date || !Array.isArray(records) || !records.length)
    return res.status(400).json({ error: 'class_id, date, and records[] are required.' });

  if (!/^\d{4}-\d{2}-\d{2}$/.test(date))
    return res.status(400).json({ error: 'Date must be YYYY-MM-DD.' });

  const validStatuses = ['present', 'absent', 'late', 'excused'];
  for (const r of records) {
    if (!r.student_id || !validStatuses.includes(r.status))
      return res.status(400).json({ error: `Each record needs student_id and status (${validStatuses.join(', ')}).` });
  }

  const cls = db.prepare('SELECT id FROM classes WHERE id = ?').get(class_id);
  if (!cls) return res.status(404).json({ error: 'Class not found.' });

  const upsert = db.prepare(`
    INSERT INTO attendance (student_id, class_id, date, status, recorded_by, notes)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(student_id, class_id, date)
    DO UPDATE SET status = excluded.status, recorded_by = excluded.recorded_by, notes = excluded.notes,
                  updated_at = datetime('now')
  `);

  const insertMany = db.transaction((recs) => {
    for (const r of recs) {
      upsert.run(r.student_id, class_id, date, r.status, req.user.id, r.notes || null);
    }
  });
  insertMany(records);

  res.status(201).json({ message: `Attendance saved for ${records.length} student(s) on ${date}.` });
});

// GET /api/attendance?class_id=&date=&student_id=
app.get('/api/attendance', authenticate, (req, res) => {
  const { class_id, date, student_id } = req.query;
  if (!class_id) return res.status(400).json({ error: 'class_id is required.' });

  let query = `
    SELECT a.id, a.date, a.status, a.notes,
           s.id         AS student_id,
           s.student_id AS student_number,
           s.first_name, s.last_name,
           u.name       AS recorded_by
    FROM attendance a
    JOIN students s ON a.student_id = s.id
    JOIN users    u ON a.recorded_by = u.id
    WHERE a.class_id = ?
  `;
  const params = [class_id];
  if (date)       { query += ' AND a.date = ?';       params.push(date); }
  if (student_id) { query += ' AND a.student_id = ?'; params.push(student_id); }
  query += ' ORDER BY a.date DESC, s.last_name, s.first_name';

  const records = db.prepare(query).all(...params);
  res.json(records);
});

// PUT /api/attendance/:id
app.put('/api/attendance/:id', authenticate, (req, res) => {
  const { status, notes } = req.body;
  const validStatuses = ['present', 'absent', 'late', 'excused'];
  if (!validStatuses.includes(status))
    return res.status(400).json({ error: `status must be one of: ${validStatuses.join(', ')}.` });

  const existing = db.prepare('SELECT id FROM attendance WHERE id = ?').get(req.params.id);
  if (!existing) return res.status(404).json({ error: 'Attendance record not found.' });

  db.prepare(`UPDATE attendance SET status = ?, notes = ?, recorded_by = ?, updated_at = datetime('now') WHERE id = ?`)
    .run(status, notes || null, req.user.id, req.params.id);

  res.json({ message: 'Attendance updated.' });
});

// ─── REPORT ROUTES ────────────────────────────────────────────────────────────

// GET /api/reports/summary?class_id=&from=&to=
app.get('/api/reports/summary', authenticate, (req, res) => {
  const { class_id, from, to } = req.query;
  if (!class_id) return res.status(400).json({ error: 'class_id is required.' });

  let attendanceFilter = 'AND a.class_id = @class_id';
  if (from) attendanceFilter += ' AND a.date >= @from';
  if (to)   attendanceFilter += ' AND a.date <= @to';

  const rows = db.prepare(`
    SELECT
      s.id            AS student_id,
      s.student_id    AS student_number,
      s.first_name,
      s.last_name,
      COUNT(a.id)                                      AS total_days,
      SUM(CASE WHEN a.status = 'present' THEN 1 ELSE 0 END) AS present,
      SUM(CASE WHEN a.status = 'absent'  THEN 1 ELSE 0 END) AS absent,
      SUM(CASE WHEN a.status = 'late'    THEN 1 ELSE 0 END) AS late,
      SUM(CASE WHEN a.status = 'excused' THEN 1 ELSE 0 END) AS excused,
      ROUND(
        CAST(SUM(CASE WHEN a.status = 'present' THEN 1 ELSE 0 END) AS REAL)
        / NULLIF(COUNT(a.id), 0) * 100, 2
      ) AS attendance_rate
    FROM students s
    LEFT JOIN attendance a ON a.student_id = s.id ${attendanceFilter}
    WHERE s.class_id = @class_id
    GROUP BY s.id
    ORDER BY s.last_name, s.first_name
  `).all({ class_id, from: from || null, to: to || null });

  res.json({ class_id, from: from || null, to: to || null, students: rows });
});

// GET /api/reports/daily?class_id=&date=
app.get('/api/reports/daily', authenticate, (req, res) => {
  const { class_id, date } = req.query;
  if (!class_id || !date) return res.status(400).json({ error: 'class_id and date are required.' });

  const cls = db.prepare(`
    SELECT c.id, c.name, c.subject, u.name AS teacher
    FROM classes c JOIN users u ON c.teacher_id = u.id WHERE c.id = ?
  `).get(class_id);
  if (!cls) return res.status(404).json({ error: 'Class not found.' });

  const records = db.prepare(`
    SELECT s.student_id AS student_number, s.first_name, s.last_name,
           COALESCE(a.status, 'not recorded') AS status,
           a.notes
    FROM students s
    LEFT JOIN attendance a
      ON a.student_id = s.id AND a.class_id = ? AND a.date = ?
    WHERE s.class_id = ?
    ORDER BY s.last_name, s.first_name
  `).all(class_id, date, class_id);

  const summary = records.reduce((acc, r) => {
    acc[r.status] = (acc[r.status] || 0) + 1;
    return acc;
  }, {});

  res.json({ class: cls, date, summary, records });
});

// GET /api/reports/student/:id?from=&to=
app.get('/api/reports/student/:id', authenticate, (req, res) => {
  const { from, to } = req.query;
  const student = db.prepare('SELECT id, student_id, first_name, last_name FROM students WHERE id = ?')
    .get(req.params.id);
  if (!student) return res.status(404).json({ error: 'Student not found.' });

  let query = `
    SELECT a.date, c.name AS class_name, a.status, a.notes, u.name AS recorded_by
    FROM attendance a
    JOIN classes c ON a.class_id = c.id
    JOIN users   u ON a.recorded_by = u.id
    WHERE a.student_id = ?
  `;
  const params = [req.params.id];
  if (from) { query += ' AND a.date >= ?'; params.push(from); }
  if (to)   { query += ' AND a.date <= ?'; params.push(to); }
  query += ' ORDER BY a.date DESC';

  const records = db.prepare(query).all(...params);

  const totals = records.reduce(
    (acc, r) => { acc[r.status] = (acc[r.status] || 0) + 1; return acc; },
    { present: 0, absent: 0, late: 0, excused: 0 }
  );

  res.json({ student, from: from || null, to: to || null, totals, records });
});

// ─── USER MANAGEMENT ROUTES (Admin only) ─────────────────────────────────────

// GET /api/users
app.get('/api/users', authenticate, adminOnly, (req, res) => {
  const users = db.prepare(
    'SELECT id, name, email, role, created_at FROM users ORDER BY created_at DESC'
  ).all();
  res.json(users);
});

// GET /api/users/:id
app.get('/api/users/:id', authenticate, adminOnly, (req, res) => {
  const user = db.prepare(
    'SELECT id, name, email, role, created_at FROM users WHERE id = ?'
  ).get(req.params.id);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  res.json(user);
});

// PUT /api/users/:id
app.put('/api/users/:id', authenticate, adminOnly, (req, res) => {
  const existing = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id);
  if (!existing) return res.status(404).json({ error: 'User not found.' });

  const { name, email, password, role } = req.body;
  const hashed = password ? bcrypt.hashSync(password, 10) : existing.password;

  db.prepare('UPDATE users SET name = ?, email = ?, password = ?, role = ? WHERE id = ?')
    .run(
      name  ?? existing.name,
      email ?? existing.email,
      hashed,
      role  ?? existing.role,
      req.params.id
    );
  res.json({ message: 'User updated.' });
});

// DELETE /api/users/:id
app.delete('/api/users/:id', authenticate, adminOnly, (req, res) => {
  if (parseInt(req.params.id) === req.user.id)
    return res.status(400).json({ error: 'Cannot delete your own account.' });

  const existing = db.prepare('SELECT id FROM users WHERE id = ?').get(req.params.id);
  if (!existing) return res.status(404).json({ error: 'User not found.' });

  db.prepare('DELETE FROM users WHERE id = ?').run(req.params.id);
  res.json({ message: 'User deleted.' });
});

// ─── Health Check ─────────────────────────────────────────────────────────────

app.get('/', (req, res) => {
  res.json({ message: 'SmartAttend API is running', version: '1.0' });
});

app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ error: 'Internal server error', message: err.message });
});

// ─── Start ────────────────────────────────────────────────────────────────────

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`SmartAttend running → http://localhost:${PORT}`);
  console.log(`Default login: admin@smartattend.com / admin123`);
});