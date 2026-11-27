
import express from "express";
import bcrypt from "bcryptjs";
import Database from "better-sqlite3";
import session from "express-session";
import rateLimit from "express-rate-limit";
import path from "node:path";

const app = express();
const PORT = process.env.PORT || 3000;

const db = new Database("users.db");

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  )
`);

app.use(express.json({ limit: "10kb" }));

app.use(session({
  secret: process.env.SESSION_SECRET || "temporary-demo-secret-change-this",
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "strict",
    secure: process.env.NODE_ENV === "production",
    maxAge: 24 * 60 * 60 * 1000
  }
}));

app.use(express.static("public"));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: true,
  legacyHeaders: false
});

app.use("/api", authLimiter);

// إنشاء حساب
app.post("/api/register", async (req, res) => {
  try {
    const email = String(req.body.email || "")
      .trim()
      .toLowerCase();

    const password = String(req.body.password || "");

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({
        message: "البريد الإلكتروني غير صحيح"
      });
    }

    if (password.length < 8 || password.length > 72) {
      return res.status(400).json({
        message: "كلمة المرور يجب أن تكون 8 أحرف على الأقل"
      });
    }

    const hash = await bcrypt.hash(password, 12);

    const insert = db.prepare(`
      INSERT INTO users (email, password_hash)
      VALUES (?, ?)
    `);

    insert.run(email, hash);

    req.session.user = { email };

    res.json({
      message: "تم إنشاء الحساب بنجاح",
      email
    });

  } catch (err) {
    if (err.code === "SQLITE_CONSTRAINT_UNIQUE") {
      return res.status(409).json({
        message: "هذا البريد مسجل مسبقاً"
      });
    }

    res.status(500).json({
      message: "حدث خطأ في الخادم"
    });
  }
});

// تسجيل الدخول
app.post("/api/login", async (req, res) => {
  try {
    const email = String(req.body.email || "")
      .trim()
      .toLowerCase();

    const password = String(req.body.password || "");

    const user = db.prepare(`
      SELECT * FROM users WHERE email = ?
    `).get(email);

    if (!user) {
      return res.status(401).json({
        message: "البريد أو كلمة المرور غير صحيحة"
      });
    }

    const valid = await bcrypt.compare(
      password,
      user.password_hash
    );

    if (!valid) {
      return res.status(401).json({
        message: "البريد أو كلمة المرور غير صحيحة"
      });
    }

    req.session.user = { email: user.email };

    res.json({
      message: "تم تسجيل الدخول بنجاح",
      email: user.email
    });

  } catch {
    res.status(500).json({
      message: "حدث خطأ في الخادم"
    });
  }
});

// معرفة الحساب المتصل
app.get("/api/me", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({
      message: "غير مسجل الدخول"
    });
  }

  res.json({ email: req.session.user.email });
});

// تسجيل الخروج
app.post("/api/logout", (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("connect.sid");
    res.json({ message: "تم تسجيل الخروج" });
  });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Server running on port ${PORT}`);
});
