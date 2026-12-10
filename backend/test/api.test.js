// End to end over HTTP: starts the real server on a temporary database and config copy.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { startServer, client as makeClient } from "./helpers.js";

let srv, B, dir;
before(async () => { srv = await startServer(); B = srv.base; dir = srv.dir; });
after(() => srv?.stop());
const client = () => makeClient(B);

test("nothing is open without signing in", async () => {
  const c = client();
  for (const p of ["/api/stats", "/api/policy", "/api/settings", "/api/accounts", "/gateway/v1/models"])
    assert.equal((await c("GET", p)).status, 401, p);
  const page = await c("GET", "/");
  assert.equal(page.status, 302);
  assert.match(page.location, /^\/login\.html\?next=/);
  assert.equal((await c("GET", "/login.html")).status, 200);
  assert.equal((await c("GET", "/health")).status, 200);
});

test("the sensor needs the ingest token", async () => {
  const ev = { ts: new Date().toISOString(), src: "net", host: "10.0.0.31", user: "10.0.0.31", kind: "tls", detail: { sni: "chatgpt.com" } };
  const c = client();
  assert.equal((await c("POST", "/ingest", ev)).status, 401);
  const token = readFileSync(join(dir, "ingest.token"), "utf8").trim();
  const ok = await c("POST", "/ingest", ev, { authorization: `Bearer ${token}` });
  assert.equal(ok.status, 202);
  assert.equal(ok.data.accepted, 1);
});

test("accounts, roles, temporary passwords, API keys and the gateway", async () => {
  const admin = client();
  assert.equal((await admin("POST", "/auth/login", { username: "admin", password: "wrong" })).status, 401);
  const me = await admin("POST", "/auth/login", { username: "admin", password: "admin-password-1" });
  assert.equal(me.data.role, "admin");
  assert.equal((await admin("GET", "/api/stats")).status, 200);
  assert.equal((await admin("POST", "/api/alerts/1/ack", {}, { origin: "http://evil.example" })).status, 403);

  const made = await admin("POST", "/api/accounts", { username: "eleni.g", role: "user" });
  assert.equal(made.status, 201);
  const emp = client();
  await emp("POST", "/auth/login", { username: "eleni.g", password: made.data.password });
  assert.equal((await emp("GET", "/gateway/v1/models")).data.change_password, true);   // temporary password first
  assert.equal((await emp("POST", "/auth/password", { current: made.data.password, password: "short" })).status, 400);
  assert.equal((await emp("POST", "/auth/password", { current: made.data.password, password: "eleni-password-1" })).status, 200);
  assert.equal((await emp("GET", "/api/stats")).status, 403);                         // users don't see the dashboard
  assert.equal((await emp("GET", "/")).location, "/gateway.html");

  const key = (await emp("POST", "/api/me/keys", { label: "laptop" })).data.key;
  const anon = client();
  const r = await anon("POST", "/gateway/v1/chat/completions", { model: "gpt-4o-mini", user: "someone-else", messages: [
    { role: "user", content: "Our client Maria Karras is upset" }, { role: "assistant", content: "ok" },
    { role: "user", content: "Write to Karras today" }] }, { authorization: `Bearer ${key}` });
  assert.equal(r.data.lantern.action, "redact");
  assert.equal(r.data.lantern.sent_prompt, "Write to [PERSON-1] today");
  const ev = (await admin("GET", "/api/events?kind=prompt&limit=1")).data[0];
  assert.equal(ev.user, "eleni.g");                                                    // from the key, not the request
  const row = (await admin("GET", "/api/users")).data.find((u) => u.user === "eleni.g");
  assert.equal(row.team, "Sales");                                                     // from config/directory.yaml

  assert.equal((await admin("PATCH", "/api/accounts/eleni.g", { disabled: true })).status, 200);
  assert.equal((await anon("GET", "/gateway/v1/models", undefined, { authorization: `Bearer ${key}` })).status, 401);
  assert.equal((await admin("PATCH", "/api/accounts/admin", { role: "user" })).status, 400);   // can't demote yourself
});

test("the policy page saves valid changes and keeps the YAML comments", async () => {
  const admin = client();
  await admin("POST", "/auth/login", { username: "admin", password: "admin-password-1" });
  const s = (await admin("GET", "/api/settings")).data;
  const bad = await admin("PUT", "/api/settings", { base_version: s.version, policy: { risk_actions: { warn: 60, redact: 50, block: 80 } } });
  assert.equal(bad.status, 400);
  assert.equal(bad.data.errors[0].path, "risk_actions");

  const terms = { ...s.policy.sensitive_terms, CLIENT: [...s.policy.sensitive_terms.CLIENT, "Contoso"] };
  const ok = await admin("PUT", "/api/settings", { base_version: s.version,
    policy: { ...s.policy, risk_actions: { warn: 25, redact: 50, block: 75 }, sensitive_terms: terms } });
  assert.equal(ok.status, 200, JSON.stringify(ok.data));
  assert.equal(ok.data.version, s.version + 1);
  const yaml = readFileSync(join(dir, "config", "policy.yaml"), "utf8");
  assert.match(yaml, /block: 75/);
  assert.match(yaml, /Contoso/);
  assert.match(yaml, /# Greek social security number/);                              // comments survive

  // A domain list saved from the page keeps the comment on an item that stays.
  const cats = { ...s.indicators.categories, chat_ui: [...s.indicators.categories.chat_ui, "chat.mistral.ai"] };
  const v2 = await admin("PUT", "/api/settings", { base_version: ok.data.version, indicators: { ...s.indicators, categories: cats } });
  assert.equal(v2.status, 200, JSON.stringify(v2.data));
  const ind = readFileSync(join(dir, "config", "indicators.yaml"), "utf8");
  assert.match(ind, /deepseek\.com\s+# www\. and the landing page/);
  assert.match(ind, /chat\.mistral\.ai/);

  const stale = await admin("PUT", "/api/settings", { base_version: s.version, policy: {} });   // an old version
  assert.equal(stale.status, 409);
  const tried = await admin("POST", "/api/settings/try", { text: "Email Contoso", model: "gpt-4o-mini", policy: {} });
  assert.equal(tried.data.redacted, "Email [CLIENT-1]");
});
