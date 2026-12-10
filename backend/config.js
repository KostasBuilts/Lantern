// Loads indicators.yaml + policy.yaml and hot-reloads them on change.
import { readFileSync, watch } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import YAML from "yaml";
import { validateSettings } from "./validate.js";

const here = dirname(fileURLToPath(import.meta.url));
export const CONFIG_DIR = process.env.LANTERN_CONFIG_DIR || join(here, "..", "config");

// error: the last problem found in a YAML file ({ file, message, at }), shown on the dashboard.
const state = { indicators: {}, policy: {}, domainIndex: new Map(), sanctioned: new Set(), error: null };

function buildDomainIndex(indicators) {
  const idx = new Map();
  for (const [category, domains] of Object.entries(indicators.categories || {})) {
    for (const d of domains) idx.set(d.toLowerCase(), category);
  }
  return idx;
}

class ConfigError extends Error { constructor(file, message) { super(`${file}: ${message}`); this.file = file; this.detail = message; } }

function loadOne(name) {
  let doc;
  try { doc = YAML.parse(readFileSync(join(CONFIG_DIR, name), "utf8")); }
  catch (e) {                                       // YAML errors name the line and column
    const hint = /\t/.test(e.message) || /tab/i.test(e.message) ? "use spaces, not tabs"
      : "check the spaces at the start of that line: each level is indented 2 spaces more than its parent, and items in a list start with \"- \"";
    throw new ConfigError(name, `${e.message.split("\n")[0].replace(/:$/, "")}. Hint: ${hint}. Or make the change on the Policy page.`);
  }
  if (doc != null && (typeof doc !== "object" || Array.isArray(doc))) throw new ConfigError(name, "must be a list of settings (key: value)");
  return doc || {};
}

// Read and check all files; nothing changes unless all of them are fine.
function readAll() {
  const indicators = loadOne("indicators.yaml"), policy = loadOne("policy.yaml"), directory = loadOne("directory.yaml");
  const { errors } = validateSettings({ policy, indicators });
  if (errors.length) {
    const e = errors[0], file = e.path.startsWith("categories") || e.path === "sanctioned" ? "indicators.yaml" : "policy.yaml";
    throw new ConfigError(file, `${e.path} ${e.message}` + (errors.length > 1 ? ` (and ${errors.length - 1} more)` : ""));
  }
  if (directory.users !== undefined && !Array.isArray(directory.users)) throw new ConfigError("directory.yaml", "users must be a list");
  return { indicators, policy, directory };
}

// At startup a broken file stops Lantern with a clear message; later, a broken edit is reported
// and the last good version stays in force.
export function loadConfig() {
  apply(readAll());
  state.error = null;
  return state;
}

function apply({ indicators, policy, directory }) {
  state.indicators = indicators;
  state.policy = policy;
  state.directory = directory;
  state.domainIndex = buildDomainIndex(state.indicators);
  state.sanctioned = new Set((state.indicators.sanctioned || []).map((d) => d.toLowerCase()));
  state.people = new Map();
  for (const p of state.directory.users || []) {
    state.people.set(p.user, p);
    for (const ip of p.ips || []) state.people.set(ip, p);
  }
}

// Sensor events carry an IP, gateway events a username: both resolve to a person + team.
export function identify(userOrIp) {
  const p = state.people.get(userOrIp);
  return p ? { user: p.user, team: p.team } : { user: userOrIp, team: "unassigned" };
}

export function isApprovedModel(model, policy = state.policy) {
  const list = policy.approved_models || [];
  const m = String(model || "").toLowerCase();
  return list.some((a) => m === a.toLowerCase() || m.startsWith(a.toLowerCase() + "-"));
}

// Match a hostname against the catalog, honouring subdomains (api.x.ai matches x.ai entries too).
export function matchDomain(host) {
  if (!host) return null;
  host = host.toLowerCase().replace(/\.$/, "");
  if (state.domainIndex.has(host)) return state.domainIndex.get(host);
  const parts = host.split(".");
  for (let i = 1; i < parts.length - 1; i++) {
    const suffix = parts.slice(i).join(".");
    if (state.domainIndex.has(suffix)) return state.domainIndex.get(suffix);
  }
  return null;
}

export function isSanctioned(host) {
  if (!host) return false;
  host = host.toLowerCase().replace(/\.$/, "");
  if (state.sanctioned.has(host)) return true;
  const parts = host.split(".");
  for (let i = 1; i < parts.length - 1; i++) {
    if (state.sanctioned.has(parts.slice(i).join("."))) return true;
  }
  return false;
}

export const config = state;

// Called after every successful reload (a hand edit or a save on the Policy page).
const listeners = [];
export const onConfigReload = (fn) => listeners.push(fn);

export function reloadConfig() {
  try {
    loadConfig();
    for (const fn of listeners) try { fn(); } catch (e) { console.error("[config] after reload:", e.message); }
    return true;
  } catch (err) {
    state.error = { file: err.file || "config", message: err.detail || err.message, at: new Date().toISOString() };
    console.error(`[config] not applied, keeping the last good version: ${err.message}`);
    return false;
  }
}

export function watchConfig(onChange) {
  let timer;
  try {
    watch(CONFIG_DIR, { persistent: false }, (_e, file) => {
      if (!file || !file.endsWith(".yaml")) return;
      clearTimeout(timer);                         // editors write in several steps: wait until they finish
      timer = setTimeout(() => { if (reloadConfig()) { onChange?.(); console.log(`[config] reloaded (${file})`); } }, 200);
    });
  } catch {
    /* watch is best-effort */
  }
}
