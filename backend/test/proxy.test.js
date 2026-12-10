// The proxy as a gate: block lists, quarantine, Squid's refusal log, and inline inspection over ICAP.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import dgram from "node:dgram";
import { gzipSync } from "node:zlib";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { startServer, client } from "./helpers.js";

let srv, admin, ingestToken;
before(async () => {
  srv = await startServer();
  admin = client(srv.base);
  await admin("POST", "/auth/login", { username: "admin", password: "admin-password-1" });
  ingestToken = readFileSync(join(srv.dir, "ingest.token"), "utf8").trim();
});
after(() => srv?.stop());
const lists = (name) => readFileSync(join(srv.dir, "lists", name), "utf8");
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------- ICAP client ----------
const CRLF = "\r\n";
function icap(httpHead, body, icapHeaders = {}) {
  const head = httpHead.split("\n").join(CRLF) + CRLF + CRLF;
  const enc = body == null ? `req-hdr=0, null-body=${Buffer.byteLength(head)}` : `req-hdr=0, req-body=${Buffer.byteLength(head)}`;
  const icapHead = [`REQMOD icap://127.0.0.1:${srv.ports.icap}/reqmod ICAP/1.0`, `Host: 127.0.0.1`, `Encapsulated: ${enc}`,
    "Allow: 204", "X-Client-IP: 10.0.0.21", ...Object.entries(icapHeaders).map(([k, v]) => `${k}: ${v}`)].join(CRLF) + CRLF + CRLF;
  const b = body == null ? Buffer.alloc(0) : Buffer.isBuffer(body) ? body : Buffer.from(body);
  const msg = Buffer.concat([Buffer.from(icapHead + head), body == null ? Buffer.alloc(0)
    : Buffer.concat([Buffer.from(b.length.toString(16) + CRLF), b, Buffer.from(CRLF + "0" + CRLF + CRLF)])]);
  return new Promise((resolve, reject) => {
    const s = net.connect(srv.ports.icap, "127.0.0.1", () => s.write(msg));
    let buf = Buffer.alloc(0);
    s.on("data", (d) => {
      buf = Buffer.concat([buf, d]);
      const text = buf.toString("latin1");
      const done = /^ICAP\/1.0 204/.test(text) ? text.includes(CRLF + CRLF) : text.endsWith("0" + CRLF + CRLF);
      if (done) { s.end(); resolve(parseResponse(buf)); }
    });
    s.on("error", reject);
    setTimeout(() => { s.destroy(); reject(new Error("ICAP timeout: " + buf.toString("latin1"))); }, 5000);
  });
}
function parseResponse(buf) {
  const text = buf.toString("latin1"), status = +text.slice(9, 12);
  if (status === 204) return { status };
  const icapEnd = text.indexOf(CRLF + CRLF) + 4;
  const httpEnd = text.indexOf(CRLF + CRLF, icapEnd) + 4;
  const http = text.slice(icapEnd, httpEnd);
  let rest = buf.subarray(Buffer.byteLength(text.slice(0, httpEnd), "latin1")), body = [];
  for (;;) {
    const i = rest.indexOf(CRLF), n = parseInt(rest.subarray(0, i).toString(), 16);
    if (!n) break;
    body.push(rest.subarray(i + 2, i + 2 + n)); rest = rest.subarray(i + 2 + n + 2);
  }
  return { status, http, body: Buffer.concat(body).toString("utf8") };
}
const post = (host, path, ctype, extra = "") => `POST https://${host}${path} HTTP/1.1\nHost: ${host}\nContent-Type: ${ctype}${extra}`;

test("policy categories become the proxy's block list", () => {
  const block = lists("block_domains.txt").split("\n");
  for (const d of [".chatgpt.com", ".api.openai.com", ".openrouter.ai"]) assert.ok(block.includes(d), d);
  assert.ok(!block.includes(".huggingface.co"), "model hubs are not blocked by default");
  assert.ok(!block.some((d) => d.includes("lantern.local")), "approved services are never blocked");
  assert.equal(lists("inspect_domains.txt").trim(), "");
});

test("a service found by its streaming pattern is quarantined, then released by an analyst", async () => {
  const alert = { event: "alert", kind: "ai_stream", ts: new Date().toISOString(), client: "10.0.0.42:51234",
    name: "llm.unknown-startup.io", server: "203.0.113.9:443", score: 0.97 };
  const r = await fetch(srv.base + "/ingest", { method: "POST", headers: { authorization: `Bearer ${ingestToken}` }, body: JSON.stringify(alert) });
  assert.equal(r.status, 202);
  assert.ok(lists("block_domains.txt").includes(".llm.unknown-startup.io"));
  const st = (await admin("GET", "/api/proxy")).data;
  const h = st.hosts.find((x) => x.host === "llm.unknown-startup.io");
  assert.equal(h.status, "blocked");
  assert.equal(h.source, "auto");
  const alerts = (await admin("GET", "/api/alerts?limit=5")).data;
  assert.match(alerts[0].reason, /blocked at the proxy until an analyst releases it/);

  await admin("PUT", "/api/proxy/hosts/llm.unknown-startup.io", { status: "allowed" });
  assert.ok(!lists("block_domains.txt").includes("unknown-startup"));
  // released stays released: the next detection does not block it again
  await fetch(srv.base + "/ingest", { method: "POST", headers: { authorization: `Bearer ${ingestToken}` }, body: JSON.stringify(alert) });
  assert.ok(!lists("block_domains.txt").includes("unknown-startup"));
});

test("Squid's refusals show up as blocked attempts", async () => {
  const sock = dgram.createSocket("udp4");
  const line = `${Math.floor(Date.now() / 1000)} 10.0.0.31 TCP_DENIED/403 CONNECT chatgpt.com:443\n`;
  await new Promise((r) => sock.send(line, srv.ports.log, "127.0.0.1", r));
  sock.close();
  await wait(200);
  const ev = (await admin("GET", "/api/events?kind=proxy_block&limit=1")).data[0];
  assert.equal(ev.app, "chatgpt.com");
  assert.equal(ev.action, "block");
  assert.equal(ev.user, "eleni.g");                                   // the directory maps 10.0.0.31
});

test("ICAP: answers Squid's OPTIONS", async () => {
  const res = await new Promise((resolve) => {
    const s = net.connect(srv.ports.icap, "127.0.0.1", () => s.write(`OPTIONS icap://x/reqmod ICAP/1.0${CRLF}Host: x${CRLF}Encapsulated: null-body=0${CRLF}${CRLF}`));
    s.on("data", (d) => { s.end(); resolve(d.toString()); });
  });
  assert.match(res, /^ICAP\/1.0 200 OK/);
  assert.match(res, /Methods: REQMOD/);
  assert.match(res, /Allow: 204/);
});

test("ICAP: harmless prompts and page loads pass untouched", async () => {
  assert.equal((await icap("GET https://chatgpt.com/ HTTP/1.1\nHost: chatgpt.com", null)).status, 204);
  const body = JSON.stringify({ model: "gpt-4o-mini", messages: [{ role: "user", content: "How do I sort a list in Python?" }] });
  assert.equal((await icap(post("api.openai.com", "/v1/chat/completions", "application/json"), body)).status, 204);
});

test("ICAP: a prompt with a secret is refused before it leaves", async () => {
  const body = JSON.stringify({ model: "gpt-4o-mini", messages: [{ role: "user", content: "Why does this fail? api_key='sk-proj-a8Kd93LmQz71XbVn20PqRs5TuWy4'" }] });
  const r = await icap(post("api.openai.com", "/v1/chat/completions", "application/json"), body);
  assert.equal(r.status, 200);
  assert.match(r.http, /^HTTP\/1.1 403/);
  assert.match(JSON.parse(r.body).error.message, /Lantern blocked this request/);
});

test("ICAP: names and IBANs are removed and the request goes on (ChatGPT web format)", async () => {
  const body = JSON.stringify({ action: "next", conversation_id: "6b1f0c2e-4d7a-4a8e-9f00-1c2d3e4f5a6b",
    messages: [{ id: "a1", author: { role: "user" }, content: { content_type: "text",
      parts: ["Γράψε email στον Γιώργο Παπαδόπουλο για την πληρωμή στο IBAN GR1601101250000000012300695"] } }], model: "auto" });
  const r = await icap(post("chatgpt.com", "/backend-api/conversation", "application/json"), body);
  assert.equal(r.status, 200);
  assert.match(r.http, /^POST https:\/\/chatgpt.com\/backend-api\/conversation/);
  const sent = JSON.parse(r.body);
  assert.equal(sent.messages[0].content.parts[0], "Γράψε email στον [PERSON-1] για την πληρωμή στο IBAN [IBAN-1]");
  assert.equal(sent.conversation_id, "6b1f0c2e-4d7a-4a8e-9f00-1c2d3e4f5a6b");   // IDs untouched
  assert.match(r.http, new RegExp(`Content-Length: ${Buffer.byteLength(r.body)}`));
  const ev = (await admin("GET", "/api/events?kind=prompt&limit=1")).data[0];
  assert.equal(ev.src, "proxy");
  assert.equal(ev.app, "chatgpt.com");
  assert.equal(ev.action, "redact");
});

test("ICAP: compressed and form-encoded bodies are read too", async () => {
  const json = JSON.stringify({ model: "claude-sonnet", system: "be brief", messages: [{ role: "user", content: "Email our client Maria Georgiou" }] });
  const r = await icap(post("api.anthropic.com", "/v1/messages", "application/json", "\nContent-Encoding: gzip"), gzipSync(json));
  assert.equal(JSON.parse(r.body).messages[0].content, "Email our client [PERSON-1]");
  assert.doesNotMatch(r.http, /Content-Encoding/i);

  const form = new URLSearchParams({ "f.req": JSON.stringify([[["Call Maria Lopez about IBAN GR1601101250000000012300695"]]]), at: "xyz" });
  const f = await icap(post("gemini.google.com", "/_/BardChatUi/data/x", "application/x-www-form-urlencoded"), form.toString());
  const sent = new URLSearchParams(f.body);
  assert.equal(JSON.parse(sent.get("f.req"))[0][0][0], "Call [PERSON-1] about IBAN [IBAN-1]");
  assert.equal(sent.get("at"), "xyz");
});

test("ICAP: files Lantern can't read are refused", async () => {
  const pdf = Buffer.concat([Buffer.from("%PDF-1.7\n"), Buffer.alloc(4000, 7)]);
  const r = await icap(post("chatgpt.com", "/backend-api/files/upload", "application/pdf"), pdf);
  assert.match(r.http, /^HTTP\/1.1 403/);
  assert.match(JSON.parse(r.body).error.message, /can't read/);
});

test("monitor mode reports but never changes or refuses", async () => {
  const s = (await admin("GET", "/api/settings")).data;
  const saved = await admin("PUT", "/api/settings", { base_version: s.version, policy: { ...s.policy, proxy: { ...s.policy.proxy, mode: "monitor" } },
    indicators: s.indicators });
  assert.equal(saved.status, 200, JSON.stringify(saved.data));
  assert.equal(lists("block_domains.txt").trim(), "");
  const body = JSON.stringify({ messages: [{ role: "user", content: "key sk-proj-a8Kd93LmQz71XbVn20PqRs5TuWy4" }] });
  assert.equal((await icap(post("api.openai.com", "/v1/chat/completions", "application/json"), body)).status, 204);
  const ev = (await admin("GET", "/api/events?kind=prompt&limit=1")).data[0];
  assert.match(ev.detail.decision.explanation, /^Monitor mode, not enforced: would block/);
});
