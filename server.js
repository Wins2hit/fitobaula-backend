
require('dotenv').config();
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const { parse } = require('csv-parse/sync');
const { Parser } = require('json2csv');
const { z } = require('zod');
const db = require('./database');
const { sendMail } = require('./mailer');

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret';

app.use(helmet({ crossOriginResourcePolicy: false }));
app.use(cors());
app.use(express.json({ limit: '2mb' }));

/* ---- uploads folder ---- */
const DATA_DIR = process.env.DATA_DIR || __dirname;
const UPLOAD_DIR = path.join(DATA_DIR, 'uploads');
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR);

const storage = multer.diskStorage({
  destination: (_, __, cb) => cb(null, UPLOAD_DIR),
  filename: (_, file, cb) => {
    const ext = path.extname(file.originalname);
    cb(null, `${Date.now()}-${Math.random().toString(36).slice(2)}${ext}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 3 * 1024 * 1024 },
  fileFilter: (_, file, cb) => {
    if (/image\/(jpeg|png|webp|jpg)/.test(file.mimetype)) cb(null, true);
    else cb(new Error('Only image files allowed'));
  }
});

app.use('/uploads', express.static(UPLOAD_DIR));

/* ---- rate limit on login ---- */
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  message: { error: 'Too many login attempts, try again later' }
});

/* ---- auth middleware ---- */
function auth(req, res, next) {
  const header = req.headers.authorization;
  if (!header) return res.status(401).json({ error: 'No token provided' });
  const token = header.split(' ')[1];
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid token' });
  }
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role))
      return res.status(403).json({ error: `Access denied: ${roles.join('/')} only` });
    next();
  };
}

/* ---- helpers ---- */
const SUBJECTS = ['math','english','science','history','geography','computer','physics','biology'];

function totalOf(m) {
  return SUBJECTS.reduce((s, k) => s + (m[k] || 0), 0);
}
function avgOf(m) {
  return totalOf(m) / SUBJECTS.length;
}
function letterGrade(avg) {
  if (avg >= 80) return 'A';
  if (avg >= 70) return 'B';
  if (avg >= 60) return 'C';
  if (avg >= 50) return 'D';
  return 'F';
}

/* ================= AUTH ROUTES ================= */
const registerSchema = z.object({
  fullname: z.string().min(2),
  email: z.string().email(),
  password: z.string().min(4),
  role: z.enum(['teacher','student','admin','parent']),
  student_code: z.string().optional().nullable(),
  parent_of: z.string().optional().nullable()
});

app.post('/api/register', async (req, res) => {
  try {
    const data = registerSchema.parse(req.body);
    const hash = await bcrypt.hash(data.password, 10);
    const stmt = db.prepare(
      `INSERT INTO users (fullname, email, password, role, student_code, parent_of)
       VALUES (?, ?, ?, ?, ?, ?)`
    );
    const result = stmt.run(
      data.fullname,
      data.email.toLowerCase(),
      hash,
      data.role,
      data.student_code || null,
      data.parent_of || null
    );

    sendMail(
      data.email.toLowerCase(),
      'Welcome to Fitobaula Combined School Portal',
      `<p>Hi ${data.fullname},</p><p>Your <b>${data.role}</b> account has been created.</p>`
    );

    res.json({ message: 'Account created', userId: Number(result.lastInsertRowid) });
  } catch (err) {
    if (err.name === 'ZodError')
      return res.status(400).json({ error: err.errors[0].message });
    res.status(400).json({ error: 'Email already exists or invalid data' });
  }
});

app.post('/api/login', loginLimiter, (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'All fields required' });

  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email.toLowerCase());
  if (!user) return res.status(400).json({ error: 'Invalid credentials' });

  const ok = bcrypt.compareSync(password, user.password);
  if (!ok) return res.status(400).json({ error: 'Invalid credentials' });

  const token = jwt.sign(
    {
      id: user.id, role: user.role, fullname: user.fullname,
      email: user.email, student_code: user.student_code, parent_of: user.parent_of
    },
    JWT_SECRET,
    { expiresIn: '7d' }
  );

  res.json({
    token,
    role: user.role,
    fullname: user.fullname,
    email: user.email,
    photo: user.photo,
    student_code: user.student_code,
    parent_of: user.parent_of
  });
});

app.get('/api/me', auth, (req, res) => {
  const u = db.prepare(
    'SELECT id,fullname,email,role,student_code,parent_of,photo FROM users WHERE id=?'
  ).get(req.user.id);
  res.json(u);
});

app.put('/api/change-password', auth, async (req, res) => {
  const { oldPassword, newPassword } = req.body;
  if (!oldPassword || !newPassword || newPassword.length < 4)
    return res.status(400).json({ error: 'Invalid passwords' });

  const u = db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
  if (!bcrypt.compareSync(oldPassword, u.password))
    return res.status(400).json({ error: 'Old password incorrect' });

  const hash = await bcrypt.hash(newPassword, 10);
  db.prepare('UPDATE users SET password=? WHERE id=?').run(hash, req.user.id);
  res.json({ message: 'Password changed' });
});

app.put('/api/profile', auth, (req, res) => {
  const { fullname } = req.body;
  if (!fullname) return res.status(400).json({ error: 'Name required' });
  db.prepare('UPDATE users SET fullname=? WHERE id=?').run(fullname, req.user.id);
  res.json({ message: 'Profile updated' });
});

app.post('/api/profile/photo', auth, upload.single('photo'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file' });
  db.prepare('UPDATE users SET photo=? WHERE id=?').run(req.file.filename, req.user.id);
  res.json({ message: 'Photo updated', photo: req.file.filename });
});

/* ================= ADMIN: USERS ================= */
app.get('/api/admin/users', auth, requireRole('admin'), (req, res) => {
  const rows = db.prepare(
    'SELECT id,fullname,email,role,student_code,parent_of,created_at FROM users ORDER BY role,fullname'
  ).all();
  res.json(rows);
});

app.post('/api/admin/reset-password/:id', auth, requireRole('admin'), async (req, res) => {
  const { newPassword } = req.body;
  if (!newPassword || newPassword.length < 4)
    return res.status(400).json({ error: 'Password too short' });
  const hash = await bcrypt.hash(newPassword, 10);
  db.prepare('UPDATE users SET password=? WHERE id=?').run(hash, req.params.id);
  res.json({ message: 'Password reset' });
});

app.delete('/api/admin/users/:id', auth, requireRole('admin'), (req, res) => {
  if (Number(req.params.id) === req.user.id)
    return res.status(400).json({ error: 'Cannot delete yourself' });
  db.prepare('DELETE FROM users WHERE id=?').run(req.params.id);
  res.json({ message: 'User deleted' });
});

/* ================= STUDENTS ================= */
app.post('/api/students', auth, requireRole('teacher','admin'), (req, res) => {
  const { admission_no, name, sex, age, grade } = req.body;
  if (!admission_no || !name || !sex || !age || !grade)
    return res.status(400).json({ error: 'All fields required' });

  try {
    const r = db.prepare(
      `INSERT INTO students (admission_no, name, sex, age, grade)
       VALUES (?, ?, ?, ?, ?)`
    ).run(admission_no, name, sex, age, grade);
    res.json({ message: 'Student added', id: Number(r.lastInsertRowid) });
  } catch (e) {
    res.status(400).json({ error: 'Admission number already exists' });
  }
});

app.get('/api/students', auth, requireRole('teacher','admin'), (req, res) => {
  const { q, grade } = req.query;
  let sql = 'SELECT * FROM students WHERE 1=1';
  const params = [];
  if (q) {
    sql += ' AND (name LIKE ? OR admission_no LIKE ?)';
    params.push(`%${q}%`, `%${q}%`);
  }
  if (grade) {
    sql += ' AND grade = ?';
    params.push(grade);
  }
  sql += ' ORDER BY name';
  const rows = db.prepare(sql).all(...params);
  res.json(rows);
});

app.put('/api/students/:id', auth, requireRole('teacher','admin'), (req, res) => {
  const { name, sex, age, grade, remarks } = req.body;
  try {
    db.prepare(
      `UPDATE students SET name=?, sex=?, age=?, grade=?, remarks=? WHERE id=?`
    ).run(name, sex, age, grade, remarks || '', req.params.id);
    res.json({ message: 'Student updated' });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

app.delete('/api/students/:id', auth, requireRole('teacher','admin'), (req, res) => {
  db.prepare('DELETE FROM students WHERE id=?').run(req.params.id);
  res.json({ message: 'Student deleted' });
});

app.post('/api/students/:id/photo', auth, requireRole('teacher','admin'),
  upload.single('photo'), (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'No file' });
    db.prepare('UPDATE students SET photo=? WHERE id=?').run(req.file.filename, req.params.id);
    res.json({ message: 'Photo saved', photo: req.file.filename });
  });

/* ================= MARKS ================= */
app.post('/api/marks', auth, requireRole('teacher','admin'), (req, res) => {
  const {
    student_id, term, year,
    math, english, science, history, geography, computer, physics, biology
  } = req.body;

  if (!student_id || !term || !year)
    return res.status(400).json({ error: 'student_id, term, year required' });

  const existing = db.prepare(
    'SELECT id FROM marks WHERE student_id=? AND term=? AND year=?'
  ).get(student_id, term, year);

  if (existing) {
    db.prepare(
      `UPDATE marks SET math=?, english=?, science=?, history=?,
       geography=?, computer=?, physics=?, biology=? WHERE id=?`
    ).run(math, english, science, history, geography, computer, physics, biology, existing.id);
  } else {
    db.prepare(
      `INSERT INTO marks
       (student_id, term, year, math, english, science, history, geography, computer, physics, biology)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(student_id, term, year, math, english, science, history, geography, computer, physics, biology);
  }
  res.json({ message: 'Marks saved' });
});

app.get('/api/marks/:student_id', auth, (req, res) => {
  const { term, year } = req.query;
  let sql = 'SELECT * FROM marks WHERE student_id=?';
  const params = [req.params.student_id];
  if (term) { sql += ' AND term=?'; params.push(term); }
  if (year) { sql += ' AND year=?'; params.push(year); }
  sql += ' ORDER BY year DESC, term DESC';
  const rows = db.prepare(sql).all(...params);
  res.json(rows);
});

/* ================= STUDENT SELF VIEW ================= */
app.get('/api/my-record', auth, requireRole('student'), (req, res) => {
  const code = req.user.student_code;
  if (!code) return res.status(404).json({ error: 'No admission number linked to your account' });

  const student = db.prepare('SELECT * FROM students WHERE admission_no=?').get(code);
  if (!student) return res.status(404).json({ error: 'No record found' });

  const marks = db.prepare(
    'SELECT * FROM marks WHERE student_id=? ORDER BY year DESC, term DESC'
  ).all(student.id);

  const att = db.prepare(
    `SELECT COUNT(*) as total,
      SUM(CASE WHEN status='present' THEN 1 ELSE 0 END) as present
     FROM attendance WHERE student_id=?`
  ).get(student.id);

  const peers = db.prepare('SELECT id FROM students WHERE grade=?').all(student.grade);
  const latest = marks[0];
  let rank = null;
  const total_in_grade = peers.length;

  if (latest) {
    const scores = peers.map(p => {
      const m = db.prepare(
        'SELECT * FROM marks WHERE student_id=? AND term=? AND year=?'
      ).get(p.id, latest.term, latest.year);
      return m ? totalOf(m) : -1;
    }).filter(s => s >= 0);
    scores.sort((a, b) => b - a);
    rank = scores.indexOf(totalOf(latest)) + 1;
  }

  res.json({
    student,
    marks,
    attendance: {
      total: att.total || 0,
      present: att.present || 0,
      percentage: att.total ? Math.round((att.present / att.total) * 100) : 0
    },
    rank: rank ? { position: rank, of: total_in_grade } : null
  });
});

/* ================= PARENT PORTAL ================= */
app.get('/api/parent/children', auth, requireRole('parent'), (req, res) => {
  const codes = (req.user.parent_of || '').split(',').map(s => s.trim()).filter(Boolean);
  if (!codes.length) return res.json([]);

  const results = codes.map(code => {
    const student = db.prepare('SELECT * FROM students WHERE admission_no=?').get(code);
    if (!student) return { admission_no: code, missing: true };
    const marks = db.prepare(
      'SELECT * FROM marks WHERE student_id=? ORDER BY year DESC, term DESC'
    ).all(student.id);
    return { student, marks };
  });
  res.json(results);
});

/* ================= ATTENDANCE ================= */
app.post('/api/attendance', auth, requireRole('teacher','admin'), (req, res) => {
  const { student_id, date, status } = req.body;
  if (!student_id || !date || !status)
    return res.status(400).json({ error: 'All fields required' });

  const existing = db.prepare(
    'SELECT id FROM attendance WHERE student_id=? AND date=?'
  ).get(student_id, date);

  if (existing) {
    db.prepare('UPDATE attendance SET status=? WHERE id=?').run(status, existing.id);
  } else {
    db.prepare(
      'INSERT INTO attendance (student_id, date, status) VALUES (?, ?, ?)'
    ).run(student_id, date, status);
  }
  res.json({ message: 'Attendance saved' });
});

app.get('/api/attendance/:student_id', auth, (req, res) => {
  const rows = db.prepare(
    'SELECT * FROM attendance WHERE student_id=? ORDER BY date DESC LIMIT 30'
  ).all(req.params.student_id);
  res.json(rows);
});

/* ================= STATS / RANKING ================= */
app.get('/api/stats/class-average', auth, requireRole('teacher','admin'), (req, res) => {
  const { grade, term, year } = req.query;
  const students = db.prepare('SELECT id FROM students WHERE grade=?').all(grade);
  const results = { grade, term, year, subjects: {}, overall: 0, count: students.length };

  SUBJECTS.forEach(s => results.subjects[s] = 0);
  let overallSum = 0, count = 0;

  students.forEach(st => {
    const m = db.prepare(
      'SELECT * FROM marks WHERE student_id=? AND term=? AND year=?'
    ).get(st.id, term, year);
    if (!m) return;
    count++;
    SUBJECTS.forEach(s => results.subjects[s] += m[s] || 0);
    overallSum += totalOf(m);
  });

  if (count) {
    SUBJECTS.forEach(s => results.subjects[s] = +(results.subjects[s] / count).toFixed(1));
    results.overall = +(overallSum / count).toFixed(1);
  }
  res.json(results);
});

app.get('/api/stats/rank/:student_id', auth, (req, res) => {
  const st = db.prepare('SELECT * FROM students WHERE id=?').get(req.params.student_id);
  if (!st) return res.status(404).json({ error: 'Not found' });

  const latest = db.prepare(
    'SELECT * FROM marks WHERE student_id=? ORDER BY year DESC, term DESC LIMIT 1'
  ).get(st.id);
  if (!latest) return res.json({ rank: null });

  const peers = db.prepare('SELECT id FROM students WHERE grade=?').all(st.grade);
  const scores = peers.map(p => {
    const m = db.prepare(
      'SELECT * FROM marks WHERE student_id=? AND term=? AND year=?'
    ).get(p.id, latest.term, latest.year);
    return m ? totalOf(m) : -1;
  }).filter(s => s >= 0).sort((a, b) => b - a);

  res.json({
    rank: scores.indexOf(totalOf(latest)) + 1,
    of: scores.length,
    term: latest.term,
    year: latest.year
  });
});

/* ================= CSV IMPORT / EXPORT ================= */
app.post('/api/students/import', auth, requireRole('teacher','admin'),
  upload.single('file'), (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'No file uploaded' });

    try {
      const content = fs.readFileSync(req.file.path, 'utf-8');
      const rows = parse(content, { columns: true, skip_empty_lines: true });

      const stmt = db.prepare(
        `INSERT OR IGNORE INTO students (admission_no, name, sex, age, grade)
         VALUES (?, ?, ?, ?, ?)`
      );

      let added = 0;
      rows.forEach(r => {
        try {
          stmt.run(r.admission_no, r.name, r.sex, Number(r.age), r.grade);
          added++;
        } catch {}
      });

      fs.unlinkSync(req.file.path);
      res.json({ message: `Imported ${added} students` });
    } catch (e) {
      res.status(400).json({ error: 'Invalid CSV' });
    }
  });

app.get('/api/export/csv', auth, requireRole('teacher','admin'), (req, res) => {
  const students = db.prepare('SELECT * FROM students ORDER BY name').all();
  const fields = ['admission_no','name','sex','age','grade','remarks'];
  const parser = new Parser({ fields });
  const csv = parser.parse(students);
  res.header('Content-Type', 'text/csv');
  res.attachment('fitobaula-students.csv');
  res.send(csv);
});

/* ================= REPORT CARD EMAIL ================= */
app.post('/api/notify-results/:student_id', auth, requireRole('teacher','admin'), (req, res) => {
  const st = db.prepare('SELECT * FROM students WHERE id=?').get(req.params.student_id);
  if (!st) return res.status(404).json({ error: 'Not found' });

  const user = db.prepare('SELECT email FROM users WHERE student_code=?').get(st.admission_no);
  if (!user) return res.status(400).json({ error: 'No student account linked' });

  sendMail(
    user.email,
    'Your results are ready — Fitobaula Combined School',
    `<p>Hi ${st.name},</p><p>Your latest results have been published. Please log in to view them.</p>`
  );
  res.json({ message: 'Notification queued' });
});

/* ================= START ================= */
app.listen(PORT, () => {
  console.log(`🚀 Server running at http://localhost:${PORT}`);
});