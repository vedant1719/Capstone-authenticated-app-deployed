require("dotenv").config();

const express = require("express");
const path = require("path");
const helmet = require("helmet");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const rateLimit = require("express-rate-limit");

const app = express();
const PORT = process.env.PORT || 3000;
const isProduction = process.env.NODE_ENV === "production";

if (!process.env.DATABASE_URL) {
  console.error("Missing DATABASE_URL. Copy .env.example to .env and add your PostgreSQL connection string.");
  process.exit(1);
}
if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  console.error("SESSION_SECRET must be set and contain at least 32 characters.");
  process.exit(1);
}

// Validate the database URL early so a typo such as @base:5432 is easier to diagnose.
let databaseUrl;
try {
  databaseUrl = new URL(process.env.DATABASE_URL);
  if (!["postgres:", "postgresql:"].includes(databaseUrl.protocol)) {
    throw new Error("DATABASE_URL must start with postgres:// or postgresql://");
  }
  if (!databaseUrl.hostname || !databaseUrl.pathname || databaseUrl.pathname === "/") {
    throw new Error("DATABASE_URL must include a PostgreSQL host and database name.");
  }
} catch (error) {
  console.error("Invalid DATABASE_URL:", error.message);
  console.error("Check .env. For local PostgreSQL, use postgresql://postgres:YOUR_PASSWORD@localhost:5432/secure_space");
  process.exit(1);
}

const isLocalDatabase = ["localhost", "127.0.0.1", "::1"].includes(databaseUrl.hostname);
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  // Local PostgreSQL normally uses no TLS. Hosted providers generally require TLS.
  ssl: isLocalDatabase ? false : { rejectUnauthorized: false },
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

app.set("trust proxy", 1);
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "https://fonts.googleapis.com", "'unsafe-inline'"],
      fontSrc: ["'self'", "https://fonts.gstatic.com", "data:"],
      scriptSrc: ["'self'"],
      imgSrc: ["'self'", "data:"],
      connectSrc: ["'self'"]
    }
  }
}));
app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));

app.use(session({
  store: new PgSession({
    pool,
    tableName: "user_sessions",
    createTableIfMissing: true
  }),
  name: "secure_space_sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: isProduction,
    sameSite: "lax",
    maxAge: 1000 * 60 * 60 * 24 * 7
  }
}));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many attempts. Please wait 15 minutes and try again." }
});

function cleanString(value) {
  return typeof value === "string" ? value.trim() : "";
}

function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 254;
}

function csrfCheck(req, res, next) {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return next();
  const token = req.get("x-csrf-token");
  if (!req.session.csrfToken || token !== req.session.csrfToken) {
    return res.status(403).json({ error: "Security token invalid. Refresh the page and try again." });
  }
  next();
}

function requireAuth(req, res, next) {
  if (!req.session.user) return res.status(401).json({ error: "Please sign in to continue." });
  next();
}

function issueCsrf(req) {
  if (!req.session.csrfToken) {
    req.session.csrfToken = require("crypto").randomBytes(32).toString("hex");
  }
  return req.session.csrfToken;
}

app.get("/api/session", (req, res) => {
  res.set("Cache-Control", "no-store");
  res.json({
    authenticated: Boolean(req.session.user),
    user: req.session.user || null,
    csrfToken: issueCsrf(req)
  });
});

app.post("/api/auth/register", authLimiter, csrfCheck, async (req, res, next) => {
  try {
    const name = cleanString(req.body.name);
    const email = cleanString(req.body.email).toLowerCase();
    const password = typeof req.body.password === "string" ? req.body.password : "";
    if (name.length < 2 || name.length > 60) return res.status(400).json({ error: "Name must be between 2 and 60 characters." });
    if (!validEmail(email)) return res.status(400).json({ error: "Enter a valid email address." });
    if (password.length < 8 || password.length > 72) return res.status(400).json({ error: "Password must be 8–72 characters." });

    const passwordHash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      "INSERT INTO users (name, email, password_hash) VALUES ($1, $2, $3) RETURNING id, name, email, created_at",
      [name, email, passwordHash]
    );
    req.session.regenerate(err => {
      if (err) return next(err);
      req.session.user = result.rows[0];
      req.session.csrfToken = require("crypto").randomBytes(32).toString("hex");
      req.session.save(saveErr => {
        if (saveErr) return next(saveErr);
        res.status(201).json({ user: req.session.user, csrfToken: req.session.csrfToken });
      });
    });
  } catch (error) {
    if (error.code === "23505") return res.status(409).json({ error: "An account with this email already exists." });
    next(error);
  }
});

app.post("/api/auth/login", authLimiter, csrfCheck, async (req, res, next) => {
  try {
    const email = cleanString(req.body.email).toLowerCase();
    const password = typeof req.body.password === "string" ? req.body.password : "";
    if (!validEmail(email) || !password) return res.status(400).json({ error: "Enter your email and password." });

    const result = await pool.query(
      "SELECT id, name, email, password_hash, created_at FROM users WHERE email = $1",
      [email]
    );
    const user = result.rows[0];
    const matches = user ? await bcrypt.compare(password, user.password_hash) : false;
    if (!matches) return res.status(401).json({ error: "Incorrect email or password." });

    req.session.regenerate(err => {
      if (err) return next(err);
      req.session.user = { id: user.id, name: user.name, email: user.email, created_at: user.created_at };
      req.session.csrfToken = require("crypto").randomBytes(32).toString("hex");
      req.session.save(saveErr => {
        if (saveErr) return next(saveErr);
        res.json({ user: req.session.user, csrfToken: req.session.csrfToken });
      });
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/auth/logout", csrfCheck, (req, res, next) => {
  req.session.destroy(err => {
    if (err) return next(err);
    res.clearCookie("secure_space_sid", { httpOnly: true, secure: isProduction, sameSite: "lax" });
    res.json({ message: "Signed out successfully." });
  });
});

// All task routes require a valid session. Every SQL query is scoped to req.session.user.id.
app.get("/api/tasks", requireAuth, async (req, res, next) => {
  try {
    const result = await pool.query(
      "SELECT id, title, description, completed, created_at FROM tasks WHERE user_id = $1 ORDER BY created_at DESC",
      [req.session.user.id]
    );
    res.set("Cache-Control", "no-store");
    res.json(result.rows);
  } catch (error) { next(error); }
});

app.post("/api/tasks", requireAuth, csrfCheck, async (req, res, next) => {
  try {
    const title = cleanString(req.body.title);
    const description = cleanString(req.body.description);
    if (title.length < 2 || title.length > 100) return res.status(400).json({ error: "Task title must be between 2 and 100 characters." });
    if (description.length > 500) return res.status(400).json({ error: "Description must be 500 characters or fewer." });

    const result = await pool.query(
      "INSERT INTO tasks (user_id, title, description) VALUES ($1, $2, $3) RETURNING id, title, description, completed, created_at",
      [req.session.user.id, title, description]
    );
    res.status(201).json(result.rows[0]);
  } catch (error) { next(error); }
});

app.patch("/api/tasks/:id", requireAuth, csrfCheck, async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id < 1) return res.status(400).json({ error: "Invalid task ID." });
    const fields = [];
    const values = [];
    let index = 1;

    if (Object.hasOwn(req.body, "title")) {
      const title = cleanString(req.body.title);
      if (title.length < 2 || title.length > 100) return res.status(400).json({ error: "Task title must be between 2 and 100 characters." });
      fields.push(`title = $${index++}`); values.push(title);
    }
    if (Object.hasOwn(req.body, "description")) {
      const description = cleanString(req.body.description);
      if (description.length > 500) return res.status(400).json({ error: "Description must be 500 characters or fewer." });
      fields.push(`description = $${index++}`); values.push(description);
    }
    if (Object.hasOwn(req.body, "completed")) {
      if (typeof req.body.completed !== "boolean") return res.status(400).json({ error: "Completed must be true or false." });
      fields.push(`completed = $${index++}`); values.push(req.body.completed);
    }
    if (!fields.length) return res.status(400).json({ error: "No valid fields supplied." });

    values.push(id, req.session.user.id);
    const result = await pool.query(
      `UPDATE tasks SET ${fields.join(", ")} WHERE id = $${index++} AND user_id = $${index} RETURNING id, title, description, completed, created_at`,
      values
    );
    if (!result.rows.length) return res.status(404).json({ error: "Task not found." });
    res.json(result.rows[0]);
  } catch (error) { next(error); }
});

app.delete("/api/tasks/:id", requireAuth, csrfCheck, async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id < 1) return res.status(400).json({ error: "Invalid task ID." });
    const result = await pool.query("DELETE FROM tasks WHERE id = $1 AND user_id = $2 RETURNING id", [id, req.session.user.id]);
    if (!result.rows.length) return res.status(404).json({ error: "Task not found." });
    res.json({ message: "Task deleted." });
  } catch (error) { next(error); }
});

app.use(express.static(path.join(__dirname, "public")));
app.get("*", (req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

app.use((err, req, res, next) => {
  console.error(err);
  if (res.headersSent) return next(err);
  res.status(500).json({ error: "An unexpected server error occurred." });
});

async function start() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      name VARCHAR(60) NOT NULL,
      email VARCHAR(254) NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS tasks (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title VARCHAR(100) NOT NULL,
      description VARCHAR(500) NOT NULL DEFAULT '',
      completed BOOLEAN NOT NULL DEFAULT FALSE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS tasks_user_id_idx ON tasks(user_id);
  `);
  app.listen(PORT, () => console.log(`Secure Space running on port ${PORT}`));
}

start().catch(error => {
  console.error("Could not connect to PostgreSQL or initialize schema:", error.message);
  process.exit(1);
});