
const express = require("express");
const http = require("http");
const { Server } = require("socket.io");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const path = require("path");

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: "*" }
});

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
const DATABASE_URL = process.env.DATABASE_URL;

if (!JWT_SECRET || !DATABASE_URL) {
  console.error("JWT_SECRET va DATABASE_URL sozlanmagan!");
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: DATABASE_URL?.includes("localhost")
    ? false
    : { rejectUnauthorized: false }
});

async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      phone VARCHAR(20) UNIQUE NOT NULL,
      name VARCHAR(50) NOT NULL,
      username VARCHAR(30) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS messages (
      id SERIAL PRIMARY KEY,
      sender_id INTEGER REFERENCES users(id),
      receiver_id INTEGER REFERENCES users(id),
      message TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);
}

function auth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : "";

  if (!token) {
    return res.status(401).json({ error: "Kirish talab qilinadi" });
  }

  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: "Token yaroqsiz yoki muddati tugagan" });
  }
}

// Ro'yxatdan o'tish
app.post("/api/register", async (req, res) => {
  try {
    const { phone, name, username, password } = req.body;

    if (!phone || !name || !username || !password) {
      return res.status(400).json({ error: "Barcha maydonlarni to'ldiring" });
    }

    if (!/^\+[1-9]\d{7,14}$/.test(phone)) {
      return res.status(400).json({
        error: "Telefon raqamini xalqaro formatda kiriting"
      });
    }

    if (!/^[a-zA-Z0-9_]{3,30}$/.test(username)) {
      return res.status(400).json({
        error: "Username 3-30 belgi, faqat harf, raqam va _"
      });
    }

    if (String(password).length < 8) {
      return res.status(400).json({
        error: "Parol kamida 8 belgidan iborat bo'lsin"
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO users (phone, name, username, password_hash)
       VALUES ($1, $2, $3, $4)
       RETURNING id, name, username`,
      [phone, name.trim(), username.toLowerCase(), passwordHash]
    );

    const user = result.rows[0];
    const token = jwt.sign(
      { id: user.id, username: user.username },
      JWT_SECRET,
      { expiresIn: "7d" }
    );

    res.status(201).json({ user, token });
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        error: "Telefon raqami yoki username band"
      });
    }

    console.error(error);
    res.status(500).json({ error: "Server xatoligi" });
  }
});

// Tizimga kirish
app.post("/api/login", async (req, res) => {
  try {
    const { phone, password } = req.body;

    const result = await pool.query(
      "SELECT * FROM users WHERE phone = $1",
      [phone]
    );

    const user = result.rows[0];

    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({
        error: "Telefon raqami yoki parol noto'g'ri"
      });
    }

    const token = jwt.sign(
      { id: user.id, username: user.username },
      JWT_SECRET,
      { expiresIn: "7d" }
    );

    res.json({
      token,
      user: {
        id: user.id,
        name: user.name,
        username: user.username
      }
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Server xatoligi" });
  }
});

// Profil
app.get("/api/me", auth, async (req, res) => {
  const result = await pool.query(
    "SELECT id, name, username FROM users WHERE id = $1",
    [req.user.id]
  );

  if (!result.rows.length) {
    return res.status(404).json({ error: "Foydalanuvchi topilmadi" });
  }

  res.json(result.rows[0]);
});

// Telefon raqami orqali do'st qidirish
app.get("/api/search", auth, async (req, res) => {
  try {
    const phone = String(req.query.phone || "");

    if (!/^\+[1-9]\d{7,14}$/.test(phone)) {
      return res.status(400).json({ error: "Raqam formatini tekshiring" });
    }

    const result = await pool.query(
      `SELECT id, name, username
       FROM users
       WHERE phone = $1 AND id != $2
       LIMIT 1`,
      [phone, req.user.id]
    );

    res.json(result.rows[0] || null);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Qidiruv xatoligi" });
  }
});

// Chat tarixini olish
app.get("/api/messages/:userId", auth, async (req, res) => {
  try {
    const otherId = Number(req.params.userId);

    if (!Number.isInteger(otherId) || otherId < 1) {
      return res.status(400).json({ error: "Noto'g'ri foydalanuvchi" });
    }

    const result = await pool.query(
      `SELECT id, sender_id, receiver_id, message, created_at
       FROM messages
       WHERE (sender_id = $1 AND receiver_id = $2)
          OR (sender_id = $2 AND receiver_id = $1)
       ORDER BY created_at ASC
       LIMIT 200`,
      [req.user.id, otherId]
    );

    res.json(result.rows);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Xabarlarni olishda xatolik" });
  }
});

// Socket.IO autentifikatsiya
io.use((socket, next) => {
  try {
    const token = socket.handshake.auth?.token;

    if (!token) return next(new Error("Kirish talab qilinadi"));

    socket.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    next(new Error("Autentifikatsiya xatoligi"));
  }
});

const onlineUsers = new Map();

io.on("connection", (socket) => {
  const userId = socket.user.id;
  onlineUsers.set(userId, socket.id);

  socket.join(`user:${userId}`);

  socket.on("private-message", async (data, callback) => {
    try {
      const receiverId = Number(data?.receiverId);
      const message = String(data?.message || "").trim();

      if (
        !Number.isInteger(receiverId) ||
        receiverId < 1 ||
        receiverId === userId ||
        !message ||
        message.length > 4000
      ) {
        return callback?.({ error: "Xabar noto'g'ri" });
      }

      const exists = await pool.query(
        "SELECT id FROM users WHERE id = $1",
        [receiverId]
      );

      if (!exists.rows.length) {
        return callback?.({ error: "Foydalanuvchi topilmadi" });
      }

      const result = await pool.query(
        `INSERT INTO messages (sender_id, receiver_id, message)
         VALUES ($1, $2, $3)
         RETURNING id, sender_id, receiver_id, message, created_at`,
        [userId, receiverId, message]
      );

      const savedMessage = result.rows[0];

      io.to(`user:${receiverId}`).emit("new-message", savedMessage);
      socket.emit("new-message", savedMessage);

      callback?.({ success: true, message: savedMessage });
    } catch (error) {
      console.error(error);
      callback?.({ error: "Xabar yuborilmadi" });
    }
  });

  socket.on("disconnect", () => {
    if (onlineUsers.get(userId) === socket.id) {
      onlineUsers.delete(userId);
    }
  });
});

app.get("/health", (req, res) => {
  res.json({ status: "ok", app: "ShaxaGram" });
});

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

async function start() {
  await initDatabase();
  server.listen(PORT, () => {
    console.log(`ShaxaGram server ${PORT} portda ishga tushdi`);
  });
}

start().catch((error) => {
  console.error("Server ishga tushmadi:", error);
  process.exit(1);
});
