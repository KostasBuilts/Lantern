// Authentication: accounts with roles, browser sessions (cookie), personal API keys for the
// gateway (Bearer), and the sensor's ingest token. Only hashes of passwords, session tokens
// and keys are stored.
//   user     AI gateway only (and their own prompts and keys)
//   analyst  + dashboard, alerts, read-only policy
//   admin    + policy changes, accounts
import { randomBytes, scrypt, timingSafeEqual, createHash } from "node:crypto";
import { promisify } from "node:util";
import { readFileSync, writeFileSync, existsSync, unlinkSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { Router } from "express";
import { db, DB_PATH, audit } from "./db.js";

export const ROLES = ["user", "analyst", "admin"];
const rank = (role) => ROLES.indexOf(role);
const scryptAsync = promisify(scrypt);
const sha256 = (s) => createHash("sha256").update(s).digest("hex");
const now = () => new Date().toISOString();

const COOKIE = "lantern_session";
const SESSION_HOURS = +process.env.LANTERN_SESSION_HOURS || 12;
const SECURE_COOKIE = process.env.LANTERN_COOKIE_SECURE === "1";   // set when served over HTTPS
const DATA_DIR = dirname(DB_PATH);
export const MIN_PASSWORD = 10;

// ---------- passwords ----------
export async function hashPassword(pw) {
  const salt = randomBytes(16);
  const key = await scryptAsync(pw, salt, 64);
  return `scrypt$${salt.toString("base64")}$${key.toString("base64")}`;
}
async function verifyPassword(pw, stored) {
  const [alg, salt, hash] = String(stored).split("$");
  if (alg !== "scrypt" || !salt || !hash) return false;
  const want = Buffer.from(hash, "base64");
  const got = await scryptAsync(String(pw), Buffer.from(salt, "base64"), want.length);
  return timingSafeEqual(got, want);
}
// Compared against for unknown usernames, so a wrong name takes as long as a wrong password.
const DUMMY_HASH = await hashPassword(randomBytes(12).toString("hex"));
export const tempPassword = () => randomBytes(12).toString("base64url");

// ---------- accounts ----------
const USERNAME = /^[a-z0-9][a-z0-9._@-]{1,63}$/;
export class AuthError extends Error { constructor(msg, status = 400) { super(msg); this.status = status; } }

function checkPassword(pw) {
  if (typeof pw !== "string" || pw.length < MIN_PASSWORD) throw new AuthError(`The password needs at least ${MIN_PASSWORD} characters.`);
  if (pw.length > 200) throw new AuthError("The password is too long (200 characters at most).");
}
export const getAccount = (username) => db.prepare(`SELECT * FROM accounts WHERE username=?`).get(String(username || "").toLowerCase());
const publicAccount = (a) => a && { username: a.username, role: a.role, team: a.team, must_change: !!a.must_change,
  disabled: !!a.disabled, created: a.created, last_login: a.last_login };
const activeAdmins = () => db.prepare(`SELECT COUNT(*) c FROM accounts WHERE role='admin' AND disabled=0`).get().c;

export function listAccounts() {
  return db.prepare(`SELECT a.*, (SELECT COUNT(*) FROM api_keys k WHERE k.username=a.username) keys
                     FROM accounts a ORDER BY a.username`).all().map((a) => ({ ...publicAccount(a), keys: a.keys }));
}

export async function createAccount({ username, role = "user", team = null, password = null }) {
  username = String(username || "").trim().toLowerCase();
  if (!USERNAME.test(username)) throw new AuthError("Usernames use 2–64 letters, digits, dots, dashes or @, starting with a letter or digit.");
  if (!ROLES.includes(role)) throw new AuthError(`Role must be one of: ${ROLES.join(", ")}.`);
  if (getAccount(username)) throw new AuthError(`An account named ${username} already exists.`, 409);
  const temp = password == null;
  if (temp) password = tempPassword(); else checkPassword(password);
  db.prepare(`INSERT INTO accounts (username, role, team, pw_hash, must_change, created) VALUES (?,?,?,?,?,?)`)
    .run(username, role, team ? String(team).slice(0, 60) : null, await hashPassword(password), temp ? 1 : 0, now());
  return { account: publicAccount(getAccount(username)), password: temp ? password : undefined };
}

export function updateAccount(username, { role, team, disabled }) {
  const a = getAccount(username);
  if (!a) throw new AuthError("No such account.", 404);
  if (role !== undefined && !ROLES.includes(role)) throw new AuthError(`Role must be one of: ${ROLES.join(", ")}.`);
  const losingAdmin = a.role === "admin" && !a.disabled && ((role && role !== "admin") || disabled);
  if (losingAdmin && activeAdmins() <= 1) throw new AuthError("This is the last active admin account. Make another admin first.", 409);
  db.prepare(`UPDATE accounts SET role=COALESCE(?,role), team=?, disabled=COALESCE(?,disabled) WHERE username=?`)
    .run(role ?? null, team === undefined ? a.team : (team ? String(team).slice(0, 60) : null),
      disabled === undefined ? null : (disabled ? 1 : 0), a.username);
  if (disabled) db.prepare(`DELETE FROM sessions WHERE username=?`).run(a.username);
  return publicAccount(getAccount(a.username));
}

export function deleteAccount(username) {
  const a = getAccount(username);
  if (!a) throw new AuthError("No such account.", 404);
  if (a.role === "admin" && !a.disabled && activeAdmins() <= 1) throw new AuthError("This is the last active admin account.", 409);
  db.prepare(`DELETE FROM accounts WHERE username=?`).run(a.username);    // sessions and keys go with it
}

// Sets a password and signs the account out everywhere (except keepSession, the caller's own).
export async function setPassword(username, password, { temporary = false, keepSession = null } = {}) {
  const a = getAccount(username);
  if (!a) throw new AuthError("No such account.", 404);
  checkPassword(password);
  db.prepare(`UPDATE accounts SET pw_hash=?, must_change=? WHERE username=?`).run(await hashPassword(password), temporary ? 1 : 0, a.username);
  db.prepare(`DELETE FROM sessions WHERE username=? AND token_hash IS NOT ?`).run(a.username, keepSession ? sha256(keepSession) : null);
  if (!temporary) try { unlinkSync(join(DATA_DIR, "initial-admin-password.txt")); } catch {}
}

// First start: create an admin. LANTERN_ADMIN_PASSWORD sets the password; otherwise a random one is
// written to the data folder and the log, and must be changed at first sign-in.
export async function ensureAdmin() {
  if (activeAdmins() > 0) return;
  const username = (process.env.LANTERN_ADMIN_USER || "admin").toLowerCase();
  const given = process.env.LANTERN_ADMIN_PASSWORD;
  if (getAccount(username)) {                      // exists but is disabled or demoted: restore it
    db.prepare(`UPDATE accounts SET role='admin', disabled=0 WHERE username=?`).run(username);
    console.log(`[auth] no active admin: restored admin rights to ${username}`);
    return;
  }
  const { password } = await createAccount({ username, role: "admin", password: given || null });
  if (given) { console.log(`[auth] created admin account "${username}" (password from LANTERN_ADMIN_PASSWORD)`); return; }
  const file = join(DATA_DIR, "initial-admin-password.txt");
  try { writeFileSync(file, password + "\n", { mode: 0o600 }); } catch {}
  console.log(`[auth] created admin account "${username}" with temporary password: ${password}`);
  console.log(`[auth] (also saved in ${file}; you must change it at first sign-in)`);
}

// ---------- sessions ----------
function createSession(username) {
  const token = randomBytes(32).toString("base64url");
  const expires = new Date(Date.now() + SESSION_HOURS * 3600_000).toISOString();
  db.prepare(`INSERT INTO sessions (token_hash, username, created, expires) VALUES (?,?,?,?)`).run(sha256(token), username, now(), expires);
  return { token, expires };
}
function sessionAccount(token) {
  return db.prepare(`SELECT a.* FROM sessions s JOIN accounts a ON a.username=s.username
                     WHERE s.token_hash=? AND s.expires>? AND a.disabled=0`).get(sha256(token), now());
}
function readCookie(req, name) {
  for (const part of (req.headers.cookie || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return decodeURIComponent(part.slice(i + 1).trim());
  }
  return null;
}
function setCookie(req, res, token, maxAgeSec) {
  const secure = SECURE_COOKIE || req.secure ? "; Secure" : "";
  res.append("Set-Cookie", `${COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSec}${secure}`);
}

// ---------- API keys ----------
export function createKey(username, label) {
  const key = "lk_" + randomBytes(24).toString("base64url");
  db.prepare(`INSERT INTO api_keys (username, key_hash, prefix, label, created) VALUES (?,?,?,?,?)`)
    .run(username, sha256(key), key.slice(0, 9), String(label || "").trim().slice(0, 60) || null, now());
  return key;                                       // shown once; only the hash is kept
}
export const listKeys = (username) =>
  db.prepare(`SELECT id, prefix, label, created, last_used FROM api_keys WHERE username=? ORDER BY id DESC`).all(username);
export const revokeKey = (username, id) => db.prepare(`DELETE FROM api_keys WHERE username=? AND id=?`).run(username, +id).changes > 0;
function keyAccount(key) {
  const row = db.prepare(`SELECT a.*, k.id key_id, k.last_used FROM api_keys k JOIN accounts a ON a.username=k.username
                          WHERE k.key_hash=? AND a.disabled=0`).get(sha256(key));
  if (row && (!row.last_used || Date.now() - Date.parse(row.last_used) > 60_000))   // at most one write a minute per key
    db.prepare(`UPDATE api_keys SET last_used=? WHERE id=?`).run(now(), row.key_id);
  return row;
}

// ---------- ingest token (sensor -> /ingest) ----------
// LANTERN_INGEST_TOKEN, or a random token kept in LANTERN_INGEST_TOKEN_FILE (default: next to the
// database), created on first start. docker-compose shares that file with the sensor.
let INGEST_TOKEN = null;
export function ingestToken() {
  if (INGEST_TOKEN) return INGEST_TOKEN;
  if (process.env.LANTERN_INGEST_TOKEN) return (INGEST_TOKEN = process.env.LANTERN_INGEST_TOKEN);
  const file = process.env.LANTERN_INGEST_TOKEN_FILE || join(DATA_DIR, "ingest.token");
  if (existsSync(file)) INGEST_TOKEN = readFileSync(file, "utf8").trim();
  if (!INGEST_TOKEN) {
    INGEST_TOKEN = randomBytes(32).toString("base64url");
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, INGEST_TOKEN + "\n", { mode: 0o600 });
    console.log(`[auth] created ingest token in ${file}`);
  }
  return INGEST_TOKEN;
}
const bearerOf = (req) => /^Bearer\s+(\S+)$/i.exec(req.get("authorization") || "")?.[1] || null;
const sameSecret = (a, b) => { const x = sha256(String(a)), y = sha256(String(b)); return timingSafeEqual(Buffer.from(x), Buffer.from(y)); };

export function requireIngestToken(req, res, next) {
  const t = bearerOf(req);
  if (t && sameSecret(t, ingestToken())) return next();
  res.status(401).json({ error: "ingest token required (Authorization: Bearer <token>)" });
}

// ---------- middleware ----------
// Who is calling: an API key (Authorization: Bearer lk_...) or a session cookie.
export function authenticate(req, _res, next) {
  req.account = null;
  const bearer = bearerOf(req);
  if (bearer) { req.account = keyAccount(bearer) || null; req.authBy = "key"; return next(); }
  const token = readCookie(req, COOKIE);
  if (token) { req.account = sessionAccount(token) || null; req.authBy = "session"; req.sessionToken = token; }
  next();
}

// Cookies are SameSite=Strict; on top of that, a browser request that changes something must come from this site.
function crossSite(req) {
  if (req.authBy !== "session" || ["GET", "HEAD", "OPTIONS"].includes(req.method)) return false;
  const origin = req.get("origin");
  if (!origin) return false;
  try { return new URL(origin).host !== req.get("host"); } catch { return true; }
}

// requireRole("analyst"): signed in, at least that role, and not holding a temporary password.
export const requireRole = (role, { allowTemporary = false } = {}) => (req, res, next) => {
  if (!req.account) return res.status(401).json({ error: "Sign in required.", login: "/login.html" });
  if (crossSite(req)) return res.status(403).json({ error: "Cross-site request refused." });
  if (req.account.must_change && !allowTemporary)
    return res.status(403).json({ error: "Change your temporary password first.", change_password: true });
  if (rank(req.account.role) < rank(role)) return res.status(403).json({ error: `This needs the ${role} role.` });
  next();
};
export const hasRole = (account, role) => !!account && rank(account.role) >= rank(role);

// HTML pages: send visitors who are not signed in (or lack the role) to the right place.
export const PAGE_ROLES = { "/": "analyst", "/index.html": "analyst", "/policy.html": "analyst",
  "/users.html": "admin", "/gateway.html": "user" };
export function guardPage(req, res, next) {
  const need = PAGE_ROLES[req.path];
  if (!need) return next();
  const back = encodeURIComponent(req.originalUrl);
  if (!req.account) return res.redirect(302, `/login.html?next=${back}`);
  if (req.account.must_change) return res.redirect(302, `/login.html?change=1&next=${back}`);
  if (!hasRole(req.account, need)) return res.redirect(302, hasRole(req.account, "analyst") ? "/" : "/gateway.html");
  next();
}

// ---------- sign-in routes (/auth) ----------
// Failed sign-ins per client address: 10 in 15 minutes, then wait.
const failures = new Map();
const WINDOW_MS = 15 * 60_000, MAX_FAILS = 10;
function tooMany(ip) {
  const f = failures.get(ip);
  if (f && Date.now() - f.first > WINDOW_MS) { failures.delete(ip); return false; }
  return f && f.count >= MAX_FAILS;
}
function failed(ip) {
  const f = failures.get(ip);
  if (!f || Date.now() - f.first > WINDOW_MS) failures.set(ip, { first: Date.now(), count: 1 }); else f.count++;
  if (failures.size > 10_000) failures.delete(failures.keys().next().value);   // bounded memory
}
const meOf = (a) => ({ username: a.username, role: a.role, team: a.team, must_change: !!a.must_change });

export const auth = Router();

auth.post("/login", async (req, res) => {
  const ip = req.ip;
  if (tooMany(ip)) return res.status(429).json({ error: "Too many failed sign-ins. Try again in 15 minutes." });
  const { username, password } = req.body || {};
  const a = getAccount(username);
  const ok = await verifyPassword(String(password || ""), a?.pw_hash || DUMMY_HASH);
  if (!a || !ok || a.disabled) {
    failed(ip);
    audit(String(username || "").slice(0, 64), "login.failed", null, { ip });
    return res.status(401).json({ error: "Wrong username or password." });
  }
  failures.delete(ip);
  const { token } = createSession(a.username);
  db.prepare(`UPDATE accounts SET last_login=? WHERE username=?`).run(now(), a.username);
  audit(a.username, "login", null, { ip });
  setCookie(req, res, token, SESSION_HOURS * 3600);
  res.json(meOf(a));
});

auth.post("/logout", (req, res) => {
  if (req.sessionToken) db.prepare(`DELETE FROM sessions WHERE token_hash=?`).run(sha256(req.sessionToken));
  setCookie(req, res, "", 0);
  res.json({ ok: true });
});

auth.get("/me", requireRole("user", { allowTemporary: true }), (req, res) => res.json(meOf(req.account)));

auth.post("/password", requireRole("user", { allowTemporary: true }), async (req, res) => {
  const { current, password } = req.body || {};
  const a = getAccount(req.account.username);
  if (!(await verifyPassword(String(current || ""), a.pw_hash))) return res.status(400).json({ error: "The current password is wrong." });
  if (current === password) return res.status(400).json({ error: "Choose a password different from the current one." });
  try {
    await setPassword(a.username, password, { keepSession: req.authBy === "session" ? req.sessionToken : null });
  } catch (e) { return res.status(e.status || 400).json({ error: e.message }); }
  audit(a.username, "password.change", a.username);
  res.json(meOf(getAccount(a.username)));
});

// Drop expired sign-in failure records (called hourly).
export function pruneFailures() {
  for (const [ip, f] of failures) if (Date.now() - f.first > WINDOW_MS) failures.delete(ip);
}
