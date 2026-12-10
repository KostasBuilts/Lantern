// SQLite storage (Node 22 built-in node:sqlite). One writer; WAL for concurrent reads.
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
export const DB_PATH = process.env.LANTERN_DB || join(here, "lantern.db");

export const db = new DatabaseSync(DB_PATH);

export function initDb() {
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS events (
      id        INTEGER PRIMARY KEY AUTOINCREMENT,
      ts        TEXT NOT NULL,
      src       TEXT NOT NULL,
      host      TEXT NOT NULL,
      user      TEXT NOT NULL,
      team      TEXT,
      kind      TEXT NOT NULL,
      app       TEXT,
      score     REAL DEFAULT 0,
      risk      INTEGER DEFAULT 0,          -- 0-100, rules + LLM
      tier      TEXT,
      action    TEXT,
      cls       TEXT,                 -- event class (shadow_domain, local_ai, ...)
      weight    REAL DEFAULT 0,       -- risk weight contributed
      detail    TEXT,                 -- JSON string
      created   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
    );
    CREATE INDEX IF NOT EXISTS ix_events_user ON events(user, ts);
    CREATE INDEX IF NOT EXISTS ix_events_host ON events(host, ts);
    CREATE INDEX IF NOT EXISTS ix_events_ts   ON events(ts);

    CREATE TABLE IF NOT EXISTS apps (
      name        TEXT PRIMARY KEY,
      category    TEXT,
      sanctioned  INTEGER DEFAULT 0,
      first_seen  TEXT,
      last_seen   TEXT,
      event_count INTEGER DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS alerts (
      id        INTEGER PRIMARY KEY AUTOINCREMENT,
      ts        TEXT NOT NULL,
      host      TEXT,
      user      TEXT,
      team      TEXT,
      tier      TEXT,
      action    TEXT,
      severity  TEXT,                 -- good|warning|serious|critical
      risk      INTEGER DEFAULT 0,
      reason    TEXT,
      app       TEXT,
      event_id  INTEGER,
      ack       INTEGER DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS ix_alerts_ts ON alerts(ts);

    -- Sign-in accounts. role: user (AI gateway only) < analyst (dashboard) < admin (policy, accounts).
    CREATE TABLE IF NOT EXISTS accounts (
      username    TEXT PRIMARY KEY,
      role        TEXT NOT NULL,
      team        TEXT,
      pw_hash     TEXT NOT NULL,
      must_change INTEGER NOT NULL DEFAULT 0,   -- temporary password: change it at next sign-in
      disabled    INTEGER NOT NULL DEFAULT 0,
      created     TEXT NOT NULL,
      last_login  TEXT
    );
    -- Only SHA-256 hashes of session tokens and API keys are stored.
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      username   TEXT NOT NULL REFERENCES accounts(username) ON DELETE CASCADE,
      created    TEXT NOT NULL,
      expires    TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS api_keys (
      id        INTEGER PRIMARY KEY AUTOINCREMENT,
      username  TEXT NOT NULL REFERENCES accounts(username) ON DELETE CASCADE,
      key_hash  TEXT NOT NULL UNIQUE,
      prefix    TEXT NOT NULL,                  -- first characters, to recognise a key in the list
      label     TEXT,
      created   TEXT NOT NULL,
      last_used TEXT
    );
    -- Who changed what: sign-ins, accounts, keys, policy.
    CREATE TABLE IF NOT EXISTS audit (
      id     INTEGER PRIMARY KEY AUTOINCREMENT,
      ts     TEXT NOT NULL,
      actor  TEXT,
      action TEXT NOT NULL,
      target TEXT,
      detail TEXT
    );
    CREATE INDEX IF NOT EXISTS ix_audit_ts ON audit(ts);

    -- Hosts the proxy treats specially, beyond the category lists: blocked (quarantined automatically
    -- or by an analyst) or allowed (released by an analyst).
    CREATE TABLE IF NOT EXISTS proxy_hosts (
      host    TEXT PRIMARY KEY,
      status  TEXT NOT NULL,                    -- blocked | allowed
      source  TEXT NOT NULL,                    -- auto | <username>
      reason  TEXT,
      created TEXT NOT NULL,
      updated TEXT NOT NULL
    );
  `);
  // Databases created before team/risk existed: add the columns (fails harmlessly if present).
  for (const sql of ["ALTER TABLE events ADD COLUMN team TEXT", "ALTER TABLE events ADD COLUMN risk INTEGER DEFAULT 0",
    "ALTER TABLE alerts ADD COLUMN team TEXT", "ALTER TABLE alerts ADD COLUMN risk INTEGER DEFAULT 0"]) {
    try { db.exec(sql); } catch { /* column exists */ }
  }
}

// Prepared statements (built after initDb).
let S;
export function prepare() {
  S = {
    insertEvent: db.prepare(`INSERT INTO events (ts,src,host,user,team,kind,app,score,risk,tier,action,cls,weight,detail)
                             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`),
    upsertApp: db.prepare(`
      INSERT INTO apps (name,category,sanctioned,first_seen,last_seen,event_count)
      VALUES (@name,@category,@sanctioned,@ts,@ts,1)
      ON CONFLICT(name) DO UPDATE SET
        last_seen=@ts, event_count=event_count+1,
        category=COALESCE(apps.category,@category),
        sanctioned=@sanctioned`),
    insertAlert: db.prepare(`INSERT INTO alerts (ts,host,user,team,tier,action,severity,risk,reason,app,event_id)
                             VALUES (?,?,?,?,?,?,?,?,?,?,?)`),
    recentAlert: db.prepare(`SELECT 1 FROM alerts WHERE user=? AND app=? AND reason=? AND ts>=? LIMIT 1`),
  };
  return S;
}
export function stmts() { return S; }

// Delete events and alerts older than the retention period, and expired sessions.
export function purgeOld(retentionDays) {
  const now = new Date().toISOString();
  db.prepare(`DELETE FROM sessions WHERE expires < ?`).run(now);
  if (!(retentionDays > 0)) return;
  const cutoff = new Date(Date.now() - retentionDays * 86400_000).toISOString();
  const e = db.prepare(`DELETE FROM events WHERE ts < ?`).run(cutoff).changes;
  const a = db.prepare(`DELETE FROM alerts WHERE ts < ?`).run(cutoff).changes;
  if (e || a) console.log(`[retention] deleted ${e} events and ${a} alerts older than ${retentionDays} days`);
}

export function audit(actor, action, target = null, detail = null) {
  db.prepare(`INSERT INTO audit (ts, actor, action, target, detail) VALUES (?,?,?,?,?)`)
    .run(new Date().toISOString(), actor ?? null, action, target, detail == null ? null : JSON.stringify(detail));
}
