// Lantern as the egress proxy's policy engine.
//  - ICAP (RFC 3507) on LANTERN_ICAP_PORT: Squid hands over each decrypted request to an inspected
//    AI service; Lantern reads the prompt in it and answers: pass it on, pass it on with sensitive
//    values removed, or refuse it. Nothing leaves before Lantern has answered.
//  - Squid's log of refused tunnels, over UDP on LANTERN_PROXY_LOG_PORT, so a blocked attempt shows
//    on the dashboard even for services the network sensor doesn't know by name.
//  - /api/proxy: status, analysts' block/allow decisions, the inspection certificate.
// Both listeners are for Squid only: they are not published outside the Docker network.
import net from "node:net";
import dgram from "node:dgram";
import { gunzipSync, inflateSync, brotliDecompressSync } from "node:zlib";
import { readFileSync, existsSync } from "node:fs";
import { Router } from "express";
import { decidePrompt, verdictOf } from "./risk.js";
import { processEvent } from "./engine.js";
import { matchDomain } from "./config.js";
import { requireRole } from "./auth.js";
import { proxyPolicy, proxyLists, listHosts, setHostStatus, blockedAtProxy, normHost } from "./proxy-lists.js";

const PUBLIC_URL = (process.env.LANTERN_PUBLIC_URL || "").replace(/\/$/, "");
const CA_CERT = process.env.LANTERN_PROXY_CA_CERT || "/proxy-ca/lantern-ca.crt";
const MAX_BODY = 16 * 1024 * 1024;                 // larger request bodies are refused as unreadable
const ISTAG = `"lantern-${Date.now().toString(36)}"`;
export const icapStats = { requests: 0, checked: 0, blocked: 0, redacted: 0, last: null };
const logStats = { lines: 0, blocked: 0, last: null };

// ---------- reading what a request sends ----------
// JSON fields that carry what the user typed or attached, in the request formats of the
// common AI services (OpenAI, Anthropic, ChatGPT and Claude web, ...). IDs and settings are left out.
const CONTENT_KEY = /content|text|prompt|input|query|question|message|instruction|system|parts|attachment/i;
const SETTING_KEY = /^(role|type|id|model|content_type|mime_type|status|recipient|author)$|_id$/i;   // inside content, but not typed text

// Returns { kind: json|form|text|binary|empty, fields: [{ value, set(v) }], minConf, rebuild() -> Buffer }.
export function extract(raw, ctype) {
  ctype = String(ctype || "").toLowerCase();
  const str = () => raw.toString("utf8");
  const fields = [];
  const walk = (node, inContent, all) => {
    if (Array.isArray(node)) node.forEach((v, i) => visit(node, i, v, inContent, all));
    else if (node && typeof node === "object") for (const [k, v] of Object.entries(node)) visit(node, k, v, inContent || CONTENT_KEY.test(k), all);
  };
  const visit = (parent, k, v, inContent, all) => {
    if (typeof v === "string") {
      if ((inContent || all) && v.trim() && !(typeof k === "string" && SETTING_KEY.test(k))) fields.push({ value: v, set: (x) => { parent[k] = x; } });
    }
    else walk(v, inContent, all);
  };
  if (!raw?.length) return { kind: "empty", fields, minConf: 0.5, rebuild: () => raw };

  if (ctype.includes("json") || (!ctype && /^\s*[[{]/.test(str()))) {
    try {
      const doc = JSON.parse(str());
      walk(doc, false, false);
      let minConf = 0.5;
      if (!fields.length) { walk(doc, false, true); minConf = 0.65; }   // no named fields: every string, stricter
      return { kind: "json", fields, minConf, rebuild: () => Buffer.from(JSON.stringify(doc)) };
    } catch { /* not JSON after all: read it as text below */ }
  }
  if (ctype.includes("x-www-form-urlencoded")) {
    const params = new URLSearchParams(str());
    for (const [k, v] of [...params]) {
      let doc = null;
      if (/^\s*[[{]/.test(v)) try { doc = JSON.parse(v); } catch {}
      if (doc) {                                      // e.g. Gemini's f.req: JSON inside a form field
        const before = fields.length;
        walk(doc, false, true);
        for (const f of fields.slice(before)) { const set = f.set; f.set = (x) => { set(x); params.set(k, JSON.stringify(doc)); }; }
      } else if (v.trim()) fields.push({ value: v, set: (x) => params.set(k, x) });
    }
    return { kind: "form", fields, minConf: 0.65, rebuild: () => Buffer.from(params.toString()) };
  }
  if (ctype.startsWith("multipart/")) {
    const latin = raw.toString("latin1");
    if (/filename\s*=/i.test(latin)) return { kind: "binary", fields, minConf: 0.5, rebuild: () => raw };
    return { kind: "text", fields: [{ value: str(), set: () => {} }], minConf: 0.65, rebuild: () => raw, readOnly: true };
  }
  if (ctype.startsWith("text/") || (!ctype && !/[\x00-\x08\x0e-\x1f]/.test(str().slice(0, 2000)))) {
    let text = str();
    return { kind: "text", fields: [{ value: text, set: (x) => { text = x; } }], minConf: 0.5, rebuild: () => Buffer.from(text) };
  }
  return { kind: raw.length > 1024 ? "binary" : "empty", fields, minConf: 0.5, rebuild: () => raw };
}

function decompress(body, enc) {
  enc = String(enc || "identity").toLowerCase().trim();
  if (enc === "identity" || !enc) return body;
  if (enc === "gzip" || enc === "x-gzip") return gunzipSync(body);
  if (enc === "deflate") return inflateSync(body);
  if (enc === "br") return brotliDecompressSync(body);
  throw new Error(`unknown encoding ${enc}`);
}

// Decide what happens to one decrypted request: { action: pass|replace|block, body?, message?, decision? }
export async function inspectRequest({ method, url, host, headers, body, client }) {
  const p = proxyPolicy();
  const monitor = p.mode !== "enforce";
  if (!body?.length || ["GET", "HEAD", "OPTIONS"].includes(method)) return { action: "pass" };
  let raw, ex;
  try { raw = decompress(body, headers["content-encoding"]); ex = extract(raw, headers["content-type"]); }
  catch { ex = { kind: "binary", fields: [] }; }

  const log = (verdict, preview, extra = {}) => processEvent({ ts: new Date().toISOString(), src: "proxy", host: client, user: client,
    kind: "prompt", app: host, detail: { model: host, sni: host, inspected: true, path: safePath(url), hits: verdict.hits || [],
      decision: verdict, preview: String(preview || "").slice(0, 200), ...extra } });

  if (ex.kind === "binary") {
    if (p.uploads === "allow") return { action: "pass" };
    const why = "Files and other content Lantern can't read are not allowed to this AI service. Paste the text instead.";
    const verdict = { action: monitor ? "warn" : "block", risk: 80, category: "confidential", injection: false, approved: true,
      explanation: monitor ? `Monitor mode, not enforced: would block. ${why}` : why, rule_reasons: "unreadable upload", assessed_by: "rules" };
    log(verdict, `(upload, ${body.length} bytes)`);
    return monitor ? { action: "pass" } : { action: "block", message: why };
  }
  const text = ex.fields.map((f) => f.value).join("\n");
  if (!text.trim()) return { action: "pass" };

  const d = await decidePrompt(text.slice(0, 200_000), host, { rulesOnly: true, approved: true, minConf: ex.minConf });
  const verdict = { ...verdictOf(d), hits: d.hits };
  icapStats.checked++;
  if (monitor && d.action !== "allow") {
    Object.assign(verdict, { action: "warn", explanation: `Monitor mode, not enforced: would ${d.action}. ${d.explanation}` });
    log(verdict, d.redacted);
    return { action: "pass" };
  }
  if (d.action === "block") { log(verdict, d.redacted); return { action: "block", message: d.explanation, decision: verdict }; }
  if (d.action === "redact" && !ex.readOnly) {
    for (const f of ex.fields) f.set(d.redactor(f.value, ex.minConf).text);
    log(verdict, d.redacted);
    return { action: "replace", body: ex.rebuild(), decision: verdict };
  }
  log(verdict, d.redacted);
  return { action: "pass", decision: verdict };
}
const safePath = (url) => { try { return new URL(url, "https://x").pathname.slice(0, 200); } catch { return ""; } };

// ---------- ICAP protocol ----------
const CRLF = "\r\n";
const chunked = (buf) => (buf.length ? Buffer.concat([Buffer.from(buf.length.toString(16) + CRLF), buf, Buffer.from(CRLF)]) : Buffer.alloc(0));
const END = Buffer.from("0" + CRLF + CRLF);

// Parse one ICAP message from the front of buf. Returns null if more bytes are needed.
export function parseIcap(buf) {
  const headEnd = buf.indexOf("\r\n\r\n");
  if (headEnd < 0) { if (buf.length > 65536) throw new Error("ICAP header too large"); return null; }
  const [requestLine, ...lines] = buf.subarray(0, headEnd).toString("latin1").split(CRLF);
  const [method, uri] = requestLine.split(" ");
  const headers = {};
  for (const l of lines) { const i = l.indexOf(":"); if (i > 0) headers[l.slice(0, i).trim().toLowerCase()] = l.slice(i + 1).trim(); }
  let pos = headEnd + 4;
  const enc = Object.fromEntries((headers.encapsulated || "null-body=0").split(",").map((p) => p.trim().split("=")).map(([k, v]) => [k, +v]));
  const bodyKey = ["req-body", "res-body", "null-body", "opt-body"].find((k) => k in enc);
  const hdrLen = enc[bodyKey] ?? 0;
  if (buf.length < pos + hdrLen) return null;
  const httpHead = buf.subarray(pos, pos + hdrLen).toString("latin1");
  pos += hdrLen;
  let body = null;
  if (bodyKey === "req-body" || bodyKey === "res-body") {
    const parts = [];
    let size = 0;
    for (;;) {
      const lineEnd = buf.indexOf(CRLF, pos);
      if (lineEnd < 0) return null;
      const n = parseInt(buf.subarray(pos, lineEnd).toString("latin1").split(";")[0].trim(), 16);
      if (!Number.isFinite(n)) throw new Error("bad ICAP chunk");
      if (n === 0) {                                   // last chunk, then an empty line
        if (buf.length < lineEnd + 4) return null;
        pos = lineEnd + 4;
        break;
      }
      if (buf.length < lineEnd + 2 + n + 2) return null;
      parts.push(buf.subarray(lineEnd + 2, lineEnd + 2 + n));
      size += n;
      if (size > MAX_BODY) throw new Error("request body too large");
      pos = lineEnd + 2 + n + 2;
    }
    body = Buffer.concat(parts);
  }
  return { method, uri, headers, httpHead, bodyKey, body, used: pos };
}

function parseHttpHead(head) {
  const [line, ...rest] = head.split(CRLF);
  const [method, target] = line.split(" ");
  const headers = {}, raw = [];
  for (const l of rest.filter(Boolean)) {
    raw.push(l);
    const i = l.indexOf(":");
    if (i > 0) headers[l.slice(0, i).trim().toLowerCase()] = l.slice(i + 1).trim();
  }
  let host = headers.host || "";
  try { if (/^https?:\/\//i.test(target)) host = new URL(target).host; } catch {}
  return { method, target, line, headers, raw, host: normHost(host) };
}

const icapHead = (status, encapsulated) =>
  `ICAP/1.0 ${status}${CRLF}ISTag: ${ISTAG}${CRLF}Encapsulated: ${encapsulated}${CRLF}${CRLF}`;

function blockResponse(message) {
  const gw = PUBLIC_URL ? ` Use the company AI Gateway instead: ${PUBLIC_URL}/gateway.html` : " Use the company AI Gateway instead.";
  const body = Buffer.from(JSON.stringify({ error: { type: "lantern_blocked", code: "lantern_blocked",
    message: `Lantern blocked this request: ${message}${gw}` } }));
  const http = `HTTP/1.1 403 Forbidden${CRLF}Content-Type: application/json; charset=utf-8${CRLF}Content-Length: ${body.length}${CRLF}` +
    `Cache-Control: no-store${CRLF}X-Lantern: blocked${CRLF}${CRLF}`;
  return Buffer.concat([Buffer.from(icapHead("200 OK", `res-hdr=0, res-body=${Buffer.byteLength(http, "latin1")}`) + http, "latin1"), chunked(body), END]);
}

function requestResponse(req, body, { dropEncoding = false } = {}) {
  const keep = req.raw.filter((l) => !/^(content-length|transfer-encoding)\s*:/i.test(l) && !(dropEncoding && /^content-encoding\s*:/i.test(l)));
  const head = [req.line, ...keep, `Content-Length: ${body.length}`].join(CRLF) + CRLF + CRLF;
  return Buffer.concat([Buffer.from(icapHead("200 OK", `req-hdr=0, req-body=${Buffer.byteLength(head, "latin1")}`) + head, "latin1"),
    chunked(body), END]);
}

async function handleIcap(msg, client) {
  if (msg.method === "OPTIONS") {
    return Buffer.from(`ICAP/1.0 200 OK${CRLF}Methods: REQMOD${CRLF}Service: Lantern DLP${CRLF}ISTag: ${ISTAG}${CRLF}` +
      `Allow: 204${CRLF}Options-TTL: 300${CRLF}Max-Connections: 200${CRLF}Encapsulated: null-body=0${CRLF}${CRLF}`, "latin1");
  }
  if (msg.method !== "REQMOD") return Buffer.from(`ICAP/1.0 405 Method Not Allowed${CRLF}ISTag: ${ISTAG}${CRLF}Encapsulated: null-body=0${CRLF}${CRLF}`);
  icapStats.requests++; icapStats.last = new Date().toISOString();
  const req = parseHttpHead(msg.httpHead);
  const r = await inspectRequest({ method: req.method, url: req.target, host: req.host, headers: req.headers, body: msg.body,
    client: msg.headers["x-client-ip"] || client });
  if (r.action === "block") { icapStats.blocked++; return blockResponse(r.message); }
  if (r.action === "replace") { icapStats.redacted++; return requestResponse(req, r.body, { dropEncoding: true }); }
  if (/\b204\b/.test(msg.headers.allow || "")) return Buffer.from(icapHead("204 No Content", "null-body=0"), "latin1");
  // Squid didn't offer 204: send the request back unchanged.
  if (msg.bodyKey !== "req-body") return Buffer.from(icapHead("200 OK", `req-hdr=0, null-body=${Buffer.byteLength(msg.httpHead, "latin1")}`) + msg.httpHead, "latin1");
  return Buffer.concat([Buffer.from(icapHead("200 OK", `req-hdr=0, req-body=${Buffer.byteLength(msg.httpHead, "latin1")}`) + msg.httpHead, "latin1"),
    chunked(msg.body), END]);
}

export function startIcap(port = +(process.env.LANTERN_ICAP_PORT ?? 1344)) {
  if (!port) return null;
  const server = net.createServer((sock) => {
    let buf = Buffer.alloc(0), busy = false;
    const pump = async () => {
      if (busy) return;
      busy = true;
      try {
        for (;;) {
          const msg = parseIcap(buf);
          if (!msg) break;
          buf = buf.subarray(msg.used);
          sock.write(await handleIcap(msg, sock.remoteAddress));
        }
      } catch (e) {
        // A request Lantern can't read is refused, never passed through unchecked.
        console.error("[icap]", e.message);
        sock.end(Buffer.from(`ICAP/1.0 400 Bad Request${CRLF}ISTag: ${ISTAG}${CRLF}Encapsulated: null-body=0${CRLF}${CRLF}`));
      } finally { busy = false; }
    };
    sock.on("data", (d) => { buf = Buffer.concat([buf, d]); pump(); });
    sock.on("error", () => {});
  });
  server.listen(port, () => console.log(`  icap        icap://<backend>:${port}/reqmod  (Squid inspection)`));
  return server;
}

// ---------- Squid's log of refused attempts ----------
// squid.conf: logformat lantern %ts %>a %Ss/%03>Hs %rm %ru   (sent only for hosts on Lantern's block lists)
const recent = new Map();
export function handleProxyLogLine(line) {
  const [ts, client, , method, url] = line.trim().split(/\s+/);
  if (!method || !url) return null;
  const host = normHost(method === "CONNECT" ? url : url.replace(/^[a-z]+:\/\//i, "").replace(/[/?#].*$/, ""));
  if (!blockedAtProxy(host)) return null;                      // the lists changed since: not refused by policy
  const key = `${client}|${host}`, now = Date.now();
  if (now - (recent.get(key) || 0) < 30_000) return null;      // a browser retries: one event per 30 s
  recent.set(key, now);
  if (recent.size > 5000) recent.delete(recent.keys().next().value);
  logStats.blocked++;
  const when = Number(ts) > 1e9 ? new Date(Number(ts) * 1000).toISOString() : new Date().toISOString();
  return processEvent({ ts: when, src: "proxy", host: client, user: client, kind: "proxy_block",
    detail: { sni: host, matched_category: matchDomain(host) || undefined } });
}

export function startProxyLog(port = +(process.env.LANTERN_PROXY_LOG_PORT ?? 5140)) {
  if (!port) return null;
  const sock = dgram.createSocket("udp4");
  sock.on("message", (m) => {
    logStats.last = new Date().toISOString();
    for (const line of m.toString("utf8").split("\n")) if (line.trim()) { logStats.lines++; try { handleProxyLogLine(line); } catch (e) { console.error("[proxy-log]", e.message); } }
  });
  sock.on("error", (e) => console.error("[proxy-log]", e.message));
  sock.bind(port);
  return sock;
}

// ---------- API ----------
export const proxyApi = Router();

proxyApi.get("/", requireRole("analyst"), (_req, res) => {
  const l = proxyLists();
  res.json({ policy: proxyPolicy(), hosts: listHosts(), ca: existsSync(CA_CERT),
    lists: { blocked_domains: l.block.length, blocked_addresses: l.ips.length, inspected_domains: l.inspect.length, written: l.written },
    icap: icapStats, log: logStats });
});

proxyApi.put("/hosts/:host", requireRole("analyst"), (req, res) => {
  const status = req.body?.status ?? null;
  try { setHostStatus(req.params.host, status, req.account.username, req.body?.reason || null); }
  catch (e) { return res.status(e.status || 500).json({ error: e.message }); }
  res.json({ ok: true, hosts: listHosts() });
});

// The certificate devices must trust for inspected services (public; the key never leaves the proxy).
proxyApi.get("/ca.crt", requireRole("user"), (_req, res) => {
  if (!existsSync(CA_CERT)) return res.status(404).json({ error: "The proxy has not created its certificate yet." });
  res.set({ "Content-Type": "application/x-x509-ca-cert", "Content-Disposition": 'attachment; filename="lantern-inspection-ca.crt"' });
  res.send(readFileSync(CA_CERT));
});
