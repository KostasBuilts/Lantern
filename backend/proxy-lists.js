// What the egress proxy (Squid) blocks and inspects, written as plain lists Squid reads.
// Squid keeps enforcing the last lists even if the backend is down.
//   block_domains.txt   CONNECTs refused before any byte is sent (policy categories + blocked hosts)
//   block_ips.txt       the same, for services known only by address
//   inspect_domains.txt decrypted, and each request checked by Lantern over ICAP
import { readFileSync, writeFileSync, renameSync, mkdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { isIP } from "node:net";
import { db, DB_PATH, audit } from "./db.js";
import { config, isSanctioned, matchDomain } from "./config.js";

export const LISTS_DIR = process.env.LANTERN_PROXY_LISTS_DIR || join(dirname(DB_PATH), "proxy-lists");
const state = { block: new Set(), ips: new Set(), inspect: new Set(), written: null };

export const proxyPolicy = () => ({ mode: "monitor", block: [], inspect: [], quarantine_unknown_ai: false, uploads: "block",
  ...(config.policy.proxy || {}) });
export const enforcing = () => proxyPolicy().mode === "enforce";

// "chatgpt.com:443", "[::1]:443", "Fake-LLM." -> "chatgpt.com", "::1", "fake-llm"
export function normHost(h) {
  h = String(h || "").trim().toLowerCase();
  const v6 = /^\[([^\]]+)\](?::\d+)?$/.exec(h);
  if (v6) return v6[1];
  if (!isIP(h)) h = h.replace(/:\d+$/, "");
  return h.replace(/\.$/, "");
}
const VALID_HOST = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;
export const validHost = (h) => isIP(h) > 0 || (h.length <= 253 && VALID_HOST.test(h));

export const listHosts = () => db.prepare(`SELECT * FROM proxy_hosts ORDER BY updated DESC`).all();

function compute() {
  const p = proxyPolicy(), cats = config.indicators.categories || {};
  const hosts = listHosts();
  const released = new Set(hosts.filter((h) => h.status === "allowed").map((h) => h.host));
  const block = new Set(), ips = new Set(), inspect = new Set();
  if (p.mode === "enforce") {
    for (const c of p.block || []) for (const d of cats[c] || []) if (!isSanctioned(d) && !released.has(d)) block.add(d);
    for (const h of hosts) if (h.status === "blocked") (isIP(h.host) ? ips : block).add(h.host);
  }
  for (const c of p.inspect || []) for (const d of cats[c] || []) if (!isSanctioned(d) && !block.has(d) && !released.has(d)) inspect.add(d);
  return { block, ips, inspect };
}

// Squid's domain lists reject an entry whose parent is also listed: keep the parent only.
// ".chatgpt.com" covers chatgpt.com and every subdomain; a single label ("fake-llm") is exact.
function squidDomains(set) {
  const out = [];
  for (const d of [...set].sort((a, b) => a.length - b.length)) {
    const parts = d.split(".");
    const covered = parts.some((_, i) => i > 0 && set.has(parts.slice(i).join(".")) && parts.slice(i).length > 1);
    if (!covered) out.push(d.includes(".") ? "." + d : d);
  }
  return out.sort().join("\n") + "\n";
}

function writeIfChanged(name, text) {
  const file = join(LISTS_DIR, name);
  try { if (readFileSync(file, "utf8") === text) return false; } catch {}
  writeFileSync(file + ".tmp", text);
  renameSync(file + ".tmp", file);
  return true;
}

// Recompute and write the lists (after a policy change, a quarantine, a release).
export function syncProxyLists() {
  Object.assign(state, compute());
  try {
    mkdirSync(LISTS_DIR, { recursive: true });
    const changed = [writeIfChanged("block_domains.txt", squidDomains(state.block)),
      writeIfChanged("block_ips.txt", [...state.ips].sort().join("\n") + "\n"),
      writeIfChanged("inspect_domains.txt", squidDomains(state.inspect))].some(Boolean);
    if (changed || !state.written) state.written = new Date().toISOString();
    if (changed) console.log(`[proxy] lists updated: ${state.block.size} blocked domains, ${state.ips.size} blocked addresses, ${state.inspect.size} inspected`);
  } catch (e) {
    console.error(`[proxy] can't write the proxy lists to ${LISTS_DIR}: ${e.message}`);
  }
}

// Does a host fall under a list entry (itself or a parent domain)?
function covered(set, host) {
  host = normHost(host);
  if (set.has(host)) return true;
  const parts = host.split(".");
  for (let i = 1; i < parts.length - 1; i++) if (set.has(parts.slice(i).join("."))) return true;
  return false;
}
export const blockedAtProxy = (host) => !!host && (covered(state.block, host) || state.ips.has(normHost(host)));
export const inspectedAtProxy = (host) => !!host && covered(state.inspect, host);
export const proxyLists = () => ({ ...state, block: [...state.block], ips: [...state.ips], inspect: [...state.inspect], dir: LISTS_DIR });

// A service found only by its streaming pattern: block it until an analyst decides.
// Returns true if it was newly quarantined.
export function quarantine(host, reason) {
  host = normHost(host);
  const p = proxyPolicy();
  if (!p.quarantine_unknown_ai || !validHost(host) || isSanctioned(host) || matchDomain(host)) return false;
  const now = new Date().toISOString();
  const r = db.prepare(`INSERT INTO proxy_hosts (host, status, source, reason, created, updated) VALUES (?,?,?,?,?,?)
                        ON CONFLICT(host) DO NOTHING`).run(host, "blocked", "auto", reason, now, now);
  if (!r.changes) return false;                   // already decided (blocked, or released by an analyst)
  audit("lantern", "proxy.quarantine", host, { reason });
  syncProxyLists();
  return true;
}

// An analyst's decision: "blocked", "allowed", or null to go back to the policy categories.
export function setHostStatus(host, status, actor, reason = null) {
  host = normHost(host);
  if (!validHost(host)) throw Object.assign(new Error("That is not a host name or address."), { status: 400 });
  const now = new Date().toISOString();
  if (status === null) db.prepare(`DELETE FROM proxy_hosts WHERE host=?`).run(host);
  else if (["blocked", "allowed"].includes(status))
    db.prepare(`INSERT INTO proxy_hosts (host, status, source, reason, created, updated) VALUES (?,?,?,?,?,?)
                ON CONFLICT(host) DO UPDATE SET status=excluded.status, source=excluded.source, reason=excluded.reason, updated=excluded.updated`)
      .run(host, status, actor, reason, now, now);
  else throw Object.assign(new Error("status must be blocked, allowed or null"), { status: 400 });
  audit(actor, "proxy.host", host, { status });
  syncProxyLists();
}
