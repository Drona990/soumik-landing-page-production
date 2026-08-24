const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const validator = require('validator');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const geoip = require('geoip-lite');
const UAParser = require('ua-parser-js');

const app = express();
const PORT = process.env.PORT || 3000;
require('dotenv').config();

app.set('trust proxy', 1);

const ADMIN_API_KEY = process.env.ADMIN_API_KEY || 'Soumik_Super_Key_2026';
const JWT_SECRET = process.env.JWT_SECRET || ADMIN_API_KEY || 'Soumik_Nutrition_Secret_2026';

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '50kb' }));
app.use(express.urlencoded({ extended: true, limit: '50kb' }));
app.use(cors({ origin: process.env.ALLOWED_ORIGIN || '*', methods: ['GET', 'POST'] }));

// Rate Limiters
const consultLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: { success: false, error: 'Too many requests. Please try after 15 minutes.' }
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: { success: false, error: 'Too many login attempts. Please try after 15 minutes.' }
});

// SQLite DB Initialization
const dataDir = path.join(__dirname, 'data');
if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true });

const db = new sqlite3.Database(path.join(dataDir, 'clinic.db'));

db.serialize(() => {
  // 1. Admins Table
  db.run(`
    CREATE TABLE IF NOT EXISTS admins (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      username TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      doctor_name TEXT NOT NULL,
      created_at TEXT NOT NULL
    )
  `);

  // 2. Patient Consultations Table
  db.run(`
    CREATE TABLE IF NOT EXISTS appointments (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      patient_name TEXT NOT NULL,
      phone TEXT NOT NULL,
      health_condition TEXT NOT NULL,
      consult_mode TEXT NOT NULL,
      notes TEXT,
      ip_address TEXT,
      created_at TEXT NOT NULL
    )
  `);

  // 3. Visitor Tracking Table
  db.run(`
    CREATE TABLE IF NOT EXISTS site_visitors (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ip_address TEXT,
      city TEXT,
      region TEXT,
      country TEXT,
      device_type TEXT,
      browser TEXT,
      referrer TEXT,
      visit_date TEXT,
      created_at TEXT
    )
  `);

  // Seed Default Dietitian Account (User: soumik / Pass: Nutrition@2026)
  db.get(`SELECT COUNT(*) as count FROM admins`, [], (err, row) => {
    if (!err && row.count === 0) {
      const defaultHash = bcrypt.hashSync('Nutrition@2026', 10);
      const istTime = new Date().toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' });
      db.run(
        `INSERT INTO admins (id, username, password_hash, doctor_name, created_at) VALUES (1, 'soumik', ?, 'Dt. Soumik Agasti', ?)`,
        [defaultHash, istTime]
      );
    }
  });
});

// Automatic Visitor Telemetry
app.use((req, res, next) => {
  if (req.method === 'GET' && (req.path === '/' || req.path === '/index.html')) {
    const rawIp = req.headers['x-forwarded-for'] || req.socket.remoteAddress || '';
    const userIp = String(rawIp).split(',')[0].trim();

    const geo = geoip.lookup(userIp);
    const city = geo ? geo.city : 'India / Local';
    const region = geo ? geo.region : 'Odisha / Local';
    const country = geo ? geo.country : 'IN';

    const parser = new UAParser(req.headers['user-agent']);
    const deviceType = parser.getDevice().type || 'Mobile/Desktop';
    const browser = parser.getBrowser().name || 'Browser';
    const referrer = req.headers['referer'] || 'Instagram / Direct';

    const todayDate = new Date().toLocaleDateString('en-CA', { timeZone: 'Asia/Kolkata' });
    const istTime = new Date().toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' });

    db.run(
      `INSERT INTO site_visitors (ip_address, city, region, country, device_type, browser, referrer, visit_date, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [userIp, city, region, country, deviceType, browser, referrer, todayDate, istTime]
    );
  }
  next();
});

app.use(express.static(path.join(__dirname, 'public')));

// Middleware: Admin JWT Verify
function authenticateAdmin(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ success: false, error: 'Unauthorized session' });
  }

  const token = authHeader.split(' ')[1];
  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err) return res.status(401).json({ success: false, error: 'Session expired' });
    req.admin = decoded;
    next();
  });
}

// POST: Public Appointment Booking API
app.post('/api/appointment', consultLimiter, (req, res) => {
  let { name, phone, condition, mode, notes } = req.body;

  if (!name || !phone || !condition) {
    return res.status(400).json({ success: false, error: 'Please provide name, phone and primary health goal.' });
  }

  name = validator.escape(validator.trim(String(name))).substring(0, 100);
  phone = validator.escape(validator.trim(String(phone))).substring(0, 20);
  condition = validator.escape(validator.trim(String(condition))).substring(0, 100);
  mode = mode ? validator.escape(validator.trim(String(mode))).substring(0, 50) : 'Online Consultation';
  notes = notes ? validator.escape(validator.trim(String(notes))).substring(0, 1000) : 'None';

  const istTimestamp = new Date().toLocaleString('en-IN', {
    timeZone: 'Asia/Kolkata',
    year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: true
  });

  const rawIp = req.headers['x-forwarded-for'] || req.socket.remoteAddress || '';
  const userIp = String(rawIp).split(',')[0].trim().substring(0, 45);

  const sql = `INSERT INTO appointments (patient_name, phone, health_condition, consult_mode, notes, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`;

  db.run(sql, [name, phone, condition, mode, notes, userIp, istTimestamp], function(err) {
    if (err) return res.status(500).json({ success: false, error: 'Failed to record appointment request.' });
    return res.status(200).json({
      success: true,
      message: 'Consultation request received! Dt. Soumik Agasti will connect with you on WhatsApp/Call shortly.'
    });
  });
});

// POST: Dietitian / Admin Login
app.post('/api/admin/login', authLimiter, (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ success: false, error: 'Username & Password required' });
  }

  const cleanUser = validator.trim(String(username));

  db.get(`SELECT * FROM admins WHERE username = ?`, [cleanUser], (err, admin) => {
    if (err || !admin) return res.status(401).json({ success: false, error: 'Invalid credentials' });

    const isMatch = bcrypt.compareSync(String(password), admin.password_hash);
    if (!isMatch) return res.status(401).json({ success: false, error: 'Invalid credentials' });

    const token = jwt.sign(
      { id: admin.id, username: admin.username, doctor_name: admin.doctor_name },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    return res.status(200).json({
      success: true,
      token,
      doctor: { username: admin.username, name: admin.doctor_name }
    });
  });
});

// GET: All Appointments (Protected)
app.get('/api/admin/appointments', authenticateAdmin, (req, res) => {
  db.all(`SELECT * FROM appointments ORDER BY id DESC`, [], (err, rows) => {
    if (err) return res.status(500).json({ success: false, error: err.message });
    return res.status(200).json({ success: true, count: rows.length, data: rows });
  });
});

// GET: Telemetry & Analytics Graph Data (Protected)
app.get('/api/admin/analytics', authenticateAdmin, (req, res) => {
  const todayDate = new Date().toLocaleDateString('en-CA', { timeZone: 'Asia/Kolkata' });

  db.get(
    `SELECT COUNT(*) as total_all, SUM(CASE WHEN visit_date = ? THEN 1 ELSE 0 END) as total_today FROM site_visitors`,
    [todayDate],
    (err, counts) => {
      if (err) return res.status(500).json({ success: false, error: err.message });

      db.all(
        `SELECT visit_date as label, COUNT(*) as count 
         FROM site_visitors 
         WHERE visit_date >= date('now', '-7 days') 
         GROUP BY visit_date 
         ORDER BY visit_date ASC`,
        [],
        (errD, dayData) => {
          db.all(
            `SELECT strftime('%Y-%m', visit_date) as label, COUNT(*) as count 
             FROM site_visitors 
             GROUP BY label 
             ORDER BY label ASC 
             LIMIT 6`,
            [],
            (errM, monthData) => {
              db.all(
                `SELECT city, region, device_type, referrer, created_at 
                 FROM site_visitors 
                 ORDER BY id DESC 
                 LIMIT 25`,
                [],
                (err2, recentLogs) => {
                  return res.status(200).json({
                    success: true,
                    today_visitors: counts ? (counts.total_today || 0) : 0,
                    total_visitors: counts ? (counts.total_all || 0) : 0,
                    days: dayData || [],
                    months: monthData || [],
                    recent_locations: recentLogs || []
                  });
                }
              );
            }
          );
        }
      );
    }
  );
});

app.listen(PORT, () => console.log(`Beyond Blood Sugar Clinic Portal active on http://localhost:${PORT}`));