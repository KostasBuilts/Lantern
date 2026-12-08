// Account management (admins) and each user's own API keys.
import { Router } from "express";
import { db, audit } from "./db.js";
import { requireRole, listAccounts, createAccount, updateAccount, deleteAccount, setPassword,
  tempPassword, createKey, listKeys, revokeKey } from "./auth.js";

export const accounts = Router();
const admin = requireRole("admin");
const me = requireRole("user");

// Turn AuthError (and other thrown errors) into a JSON answer.
const handle = (fn) => async (req, res) => {
  try { await fn(req, res); } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
};

// ---------- the caller's own API keys (for the gateway from code) ----------
accounts.get("/me/keys", me, (req, res) => res.json(listKeys(req.account.username)));
accounts.post("/me/keys", me, (req, res) => {
  if (listKeys(req.account.username).length >= 20) return res.status(400).json({ error: "20 keys at most. Revoke one first." });
  const key = createKey(req.account.username, req.body?.label);
  audit(req.account.username, "key.create", req.account.username, { label: req.body?.label || null });
  res.status(201).json({ key, note: "Copy it now: Lantern shows a key only once." });
});
accounts.delete("/me/keys/:id", me, (req, res) => {
  if (!revokeKey(req.account.username, req.params.id)) return res.status(404).json({ error: "No such key." });
  audit(req.account.username, "key.revoke", req.account.username, { id: +req.params.id });
  res.json({ ok: true });
});

// ---------- accounts (admins) ----------
accounts.get("/accounts", admin, (_req, res) => res.json(listAccounts()));

accounts.post("/accounts", admin, handle(async (req, res) => {
  const { username, role, team } = req.body || {};
  const r = await createAccount({ username, role, team });          // always a temporary password
  audit(req.account.username, "account.create", r.account.username, { role: r.account.role, team: r.account.team });
  res.status(201).json(r);
}));

accounts.patch("/accounts/:username", admin, handle((req, res) => {
  const { role, team, disabled } = req.body || {};
  if (req.params.username === req.account.username && (disabled || (role && role !== "admin")))
    return res.status(400).json({ error: "You can't disable or demote your own account." });
  const a = updateAccount(req.params.username, { role, team, disabled });
  audit(req.account.username, "account.update", a.username, { role, team, disabled });
  res.json(a);
}));

accounts.post("/accounts/:username/reset-password", admin, handle(async (req, res) => {
  const password = tempPassword();
  await setPassword(req.params.username, password, { temporary: true });
  audit(req.account.username, "account.reset_password", req.params.username);
  res.json({ password, note: "Give this temporary password to the user. They must change it when they sign in." });
}));

accounts.delete("/accounts/:username", admin, handle((req, res) => {
  if (req.params.username === req.account.username) return res.status(400).json({ error: "You can't delete your own account." });
  deleteAccount(req.params.username);
  audit(req.account.username, "account.delete", req.params.username);
  res.json({ ok: true });
}));

// ---------- audit log (admins) ----------
accounts.get("/audit", admin, (req, res) => {
  const limit = Math.min(Math.max(+req.query.limit || 100, 1), 500);
  const where = req.query.action ? "WHERE action LIKE ?" : "";
  const args = req.query.action ? [String(req.query.action) + "%", limit] : [limit];
  res.json(db.prepare(`SELECT * FROM audit ${where} ORDER BY id DESC LIMIT ?`).all(...args)
    .map((r) => ({ ...r, detail: r.detail ? JSON.parse(r.detail) : null })));
});
