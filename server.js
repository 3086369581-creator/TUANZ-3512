require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const nodemailer = require("nodemailer");
const multer = require("multer");
const helmet = require("helmet");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const DATA = path.join(ROOT, "data");
const UPLOADS = path.join(ROOT, "uploads");
fs.mkdirSync(DATA, { recursive: true });
fs.mkdirSync(UPLOADS, { recursive: true });

if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.includes("replace-this")) {
  console.warn("WARNING: Set a unique SESSION_SECRET in .env before public deployment.");
}
const db = new Database(path.join(DATA, "mytube.sqlite"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 email TEXT NOT NULL UNIQUE COLLATE NOCASE,
 password_hash TEXT NOT NULL,
 verified INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS verification_codes (
 email TEXT PRIMARY KEY COLLATE NOCASE,
 code_hash TEXT NOT NULL,
 expires_at INTEGER NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS media (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id),
 filename TEXT NOT NULL,
 original_name TEXT NOT NULL,
 mime TEXT NOT NULL,
 size INTEGER NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS messages (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id),
 body TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS code_snippets (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id),
 title TEXT NOT NULL,
 code TEXT NOT NULL,
 updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);

app.use(helmet({ crossOriginResourcePolicy: { policy: "same-site" } }));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: DATA }),
  secret: process.env.SESSION_SECRET || "local-development-only-change-me",
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 7 * 24 * 60 * 60 * 1000 }
}));
app.use(express.static(path.join(ROOT, "public")));
app.use("/uploads", express.static(UPLOADS, { fallthrough: false, setHeaders(res) {
  res.setHeader("X-Content-Type-Options", "nosniff");
}}));

const emailPattern = /^[A-Z0-9._%+-]+@qq\.com$/i;
const requireAuth = (req, res, next) => req.session.user ? next() : res.status(401).json({ error: "请先登录" });
const clean = (s, max=200) => String(s || "").trim().slice(0, max);
const transporter = (process.env.QQ_MAIL_USER && process.env.QQ_MAIL_AUTH_CODE)
  ? nodemailer.createTransport({ host: "smtp.qq.com", port: 465, secure: true,
      auth: { user: process.env.QQ_MAIL_USER, pass: process.env.QQ_MAIL_AUTH_CODE } })
  : null;

app.get("/api/me", (req,res) => res.json({ user: req.session.user || null }));

app.post("/api/register", async (req,res) => {
  try {
    const email = clean(req.body.email, 254).toLowerCase();
    const password = String(req.body.password || "");
    if (!emailPattern.test(email)) return res.status(400).json({error:"请使用 @qq.com 邮箱注册"});
    if (password.length < 8 || password.length > 72) return res.status(400).json({error:"密码长度须为 8–72 个字符"});
    if (db.prepare("SELECT id FROM users WHERE email=?").get(email)) return res.status(409).json({error:"该邮箱已注册，请直接登录"});
    const requireVerify = String(process.env.REQUIRE_EMAIL_VERIFICATION || "true").toLowerCase() !== "false";
    if (requireVerify && !transporter) return res.status(503).json({error:"网站尚未配置 QQ 邮箱 SMTP。管理员需要先配置 .env 邮箱授权码。"});
    const hash = await bcrypt.hash(password, 12);
    db.prepare("INSERT INTO users(email,password_hash,verified) VALUES(?,?,?)").run(email, hash, requireVerify ? 0 : 1);
    if (requireVerify) {
      const code = String(crypto.randomInt(100000, 1000000));
      const codeHash = crypto.createHash("sha256").update(code).digest("hex");
      db.prepare(`INSERT INTO verification_codes(email,code_hash,expires_at,attempts) VALUES(?,?,?,0)
        ON CONFLICT(email) DO UPDATE SET code_hash=excluded.code_hash,expires_at=excluded.expires_at,attempts=0`)
        .run(email, codeHash, Date.now() + 10*60*1000);
      try {
        await transporter.sendMail({ from: process.env.QQ_MAIL_USER, to: email, subject: "MyTube 邮箱验证码",
          text: `你的 MyTube 注册验证码是：${code}\n验证码 10 分钟内有效。若不是本人操作，请忽略此邮件。` });
      } catch (e) {
        db.prepare("DELETE FROM users WHERE email=?").run(email);
        db.prepare("DELETE FROM verification_codes WHERE email=?").run(email);
        console.error("Mail send failed:", e.message);
        return res.status(502).json({error:"验证码邮件发送失败，请检查管理员的 QQ 邮箱 SMTP 配置"});
      }
      return res.json({needsVerification:true,message:"验证码已发送到你的 QQ 邮箱，请输入验证码。"});
    }
    res.json({needsVerification:false,message:"注册成功，现在可以登录。"});
  } catch(e) { console.error(e); res.status(500).json({error:"注册失败"}); }
});

app.post("/api/verify", (req,res) => {
  const email = clean(req.body.email,254).toLowerCase();
  const code = clean(req.body.code,6);
  const row = db.prepare("SELECT * FROM verification_codes WHERE email=?").get(email);
  if (!row || row.expires_at < Date.now() || row.attempts >= 5) return res.status(400).json({error:"验证码已过期或尝试次数过多，请重新注册"});
  const hash = crypto.createHash("sha256").update(code).digest("hex");
  if (!/^\d{6}$/.test(code) || hash !== row.code_hash) {
    db.prepare("UPDATE verification_codes SET attempts=attempts+1 WHERE email=?").run(email);
    return res.status(400).json({error:"验证码不正确"});
  }
  db.prepare("UPDATE users SET verified=1 WHERE email=?").run(email);
  db.prepare("DELETE FROM verification_codes WHERE email=?").run(email);
  res.json({message:"邮箱验证成功，请登录。"});
});

app.post("/api/login", async (req,res) => {
  const email = clean(req.body.email,254).toLowerCase();
  const password = String(req.body.password || "");
  const user = db.prepare("SELECT * FROM users WHERE email=?").get(email);
  if (!user || !(await bcrypt.compare(password,user.password_hash))) return res.status(401).json({error:"邮箱或密码错误"});
  if (!user.verified) return res.status(403).json({error:"请先完成 QQ 邮箱验证"});
  req.session.regenerate(err => {
    if (err) return res.status(500).json({error:"登录失败"});
    req.session.user = { id:user.id, email:user.email };
    res.json({user:req.session.user});
  });
});
app.post("/api/logout", (req,res) => req.session.destroy(() => res.json({message:"已退出登录"})));

const maxMB = Math.max(1, Number(process.env.MAX_UPLOAD_MB || 500));
const storage = multer.diskStorage({
  destination: (_req,_file,cb) => cb(null,UPLOADS),
  filename: (_req,file,cb) => cb(null, crypto.randomUUID() + path.extname(file.originalname).toLowerCase().slice(0,10))
});
const upload = multer({ storage, limits:{fileSize:maxMB*1024*1024,files:1},
  fileFilter: (_req,file,cb) => {
    const ok = file.mimetype.startsWith("image/") || file.mimetype.startsWith("video/");
    cb(ok ? null : new Error("只允许上传图片或视频"), ok);
  }
});
app.post("/api/upload", requireAuth, (req,res) => {
  upload.single("file")(req,res,err => {
    if (err) return res.status(400).json({error:err.message || "上传失败"});
    if (!req.file) return res.status(400).json({error:"请选择文件"});
    const info = db.prepare("INSERT INTO media(user_id,filename,original_name,mime,size) VALUES(?,?,?,?,?)")
      .run(req.session.user.id, req.file.filename, path.basename(req.file.originalname).slice(0,255), req.file.mimetype, req.file.size);
    res.json({id:info.lastInsertRowid,message:"上传成功"});
  });
});
app.get("/api/media", requireAuth, (_req,res) => {
  const rows = db.prepare(`SELECT media.id,media.user_id,users.email,media.filename,media.original_name,media.mime,media.size,media.created_at
    FROM media JOIN users ON users.id=media.user_id ORDER BY media.id DESC`).all();
  res.json(rows.map(x=>({...x,url:"/uploads/"+encodeURIComponent(x.filename)})));
});
app.delete("/api/media/:id", requireAuth, (req,res) => {
  const row = db.prepare("SELECT * FROM media WHERE id=?").get(Number(req.params.id));
  if (!row) return res.status(404).json({error:"内容不存在"});
  if (row.user_id !== req.session.user.id) return res.status(403).json({error:"只能删除自己上传的内容"});
  db.prepare("DELETE FROM media WHERE id=?").run(row.id);
  fs.unlink(path.join(UPLOADS,row.filename),()=>{});
  res.json({message:"已删除"});
});

app.get("/api/messages", requireAuth, (req,res) => {
  const after = Math.max(0, Number(req.query.after || 0));
  const rows = db.prepare(`SELECT messages.id,messages.user_id,users.email,messages.body,messages.created_at
    FROM messages JOIN users ON users.id=messages.user_id WHERE messages.id>? ORDER BY messages.id ASC LIMIT 200`).all(after);
  res.json(rows);
});
app.post("/api/messages", requireAuth, (req,res) => {
  const body = clean(req.body.body,2000);
  if (!body) return res.status(400).json({error:"消息不能为空"});
  const r = db.prepare("INSERT INTO messages(user_id,body) VALUES(?,?)").run(req.session.user.id,body);
  res.json({id:r.lastInsertRowid});
});

app.get("/api/codes", requireAuth, (req,res) => res.json(
  db.prepare("SELECT id,title,code,updated_at FROM code_snippets WHERE user_id=? ORDER BY id DESC").all(req.session.user.id)
));
app.post("/api/codes", requireAuth, (req,res) => {
  const title=clean(req.body.title,120)||"未命名代码";
  const code=String(req.body.code||"").slice(0,200000);
  const id=Number(req.body.id||0);
  if (id) {
    const r=db.prepare("UPDATE code_snippets SET title=?,code=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=?")
      .run(title,code,id,req.session.user.id);
    if (!r.changes) return res.status(404).json({error:"代码不存在"});
    return res.json({id});
  }
  const r=db.prepare("INSERT INTO code_snippets(user_id,title,code) VALUES(?,?,?)").run(req.session.user.id,title,code);
  res.json({id:r.lastInsertRowid});
});
app.delete("/api/codes/:id", requireAuth, (req,res) => {
  const r=db.prepare("DELETE FROM code_snippets WHERE id=? AND user_id=?").run(Number(req.params.id),req.session.user.id);
  res.json({deleted:!!r.changes});
});

app.get("*", (_req,res) => res.sendFile(path.join(ROOT,"public","index.html")));
app.use((err,_req,res,_next) => { console.error(err); res.status(500).json({error:"服务器内部错误"}); });
app.listen(PORT, () => console.log(`MyTube running at http://localhost:${PORT}`));
