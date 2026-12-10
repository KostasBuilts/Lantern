// The Policy page's API: read the settings, try a prompt against unsaved changes, save them.
// Saving rewrites policy.yaml / indicators.yaml in place: values change, comments and order stay,
// so people who prefer the files can keep using them.
import { Router } from "express";
import { readFileSync, writeFileSync, renameSync } from "node:fs";
import { join } from "node:path";
import YAML, { isMap, isSeq, isScalar } from "yaml";
import { config, CONFIG_DIR, reloadConfig } from "./config.js";
import { validateSettings } from "./validate.js";
import { decidePrompt, verdictOf } from "./risk.js";
import { db, audit } from "./db.js";
import { requireRole, hasRole } from "./auth.js";

export const settings = Router();
const YAML_OUT = { flowCollectionPadding: false };   // [Acme, Globex], as people write it

const POLICY_KEYS = ["risk_actions", "injection_action", "unapproved_model_bonus", "data_risk", "llm_category_risk",
  "approved_models", "sensitive_terms", "allowed_terms", "stream_score_threshold", "dedup_window_seconds",
  "risk_window_hours", "risk_at_risk", "retention_days", "category_risk", "proxy"];
const pick = (o, keys) => Object.fromEntries(keys.filter((k) => o?.[k] !== undefined).map((k) => [k, o[k]]));

function current(req) {
  return {
    version: config.policy.version ?? 0,
    can_edit: hasRole(req.account, "admin"),
    error: config.error,
    policy: pick(config.policy, POLICY_KEYS),
    indicators: { categories: config.indicators.categories || {}, sanctioned: config.indicators.sanctioned || [] },
  };
}

// Set a value inside a YAML document, keeping the comments and layout of what is already there.
function applyTo(doc, path, value) {
  const node = doc.getIn(path, true);
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    if (!isMap(node)) { doc.setIn(path, doc.createNode(value)); return; }
    for (const [k, v] of Object.entries(value)) applyTo(doc, [...path, k], v);
    for (const pair of [...node.items]) {
      const k = isScalar(pair.key) ? pair.key.value : pair.key;
      if (!(k in value)) node.delete(pair.key);
    }
    return;
  }
  if (Array.isArray(value)) {
    const flow = value.join(", ").length < 70 && (!isSeq(node) || node.flow);
    if (!isSeq(node)) { const seq = doc.createNode(value); seq.flow = flow; doc.setIn(path, seq); return; }
    // Keep the items that stay, with their comments ("- deepseek.com   # the landing page too"); add the new ones.
    const kept = new Map(node.items.filter(isScalar).map((n) => [String(n.value), n]));
    node.items = value.map((v) => kept.get(String(v)) ?? doc.createNode(v));
    node.flow = flow;
    return;
  }
  if (isScalar(node)) node.value = value; else doc.setIn(path, value);
}

// Write next to the file, then rename: the watcher never reads half a file.
function writeYaml(name, text) {
  const file = join(CONFIG_DIR, name), tmp = `${file}.${process.pid}.tmp`;
  try { writeFileSync(tmp, text); renameSync(tmp, file); }
  catch (e) {
    if (e.code === "EROFS") throw Object.assign(new Error(`The config folder is read-only. Mount it writable (see README) to save from the dashboard.`), { status: 500 });
    if (e.code === "EACCES" || e.code === "EPERM") {
      try { writeFileSync(file, text); return; } catch {}   // the folder may not be writable even if the file is
      throw Object.assign(new Error(`Lantern can't write ${name}. Give the backend (user id 1000) write access to the config folder (see README).`), { status: 500 });
    }
    throw e;
  }
}

// "risk_actions.block: 80 → 75", "approved_models: +llama3.2 −qwen2.5": what an admin changed, for the history.
function describeChanges(before, after, path = "", out = []) {
  for (const k of Object.keys(after)) {
    const p = path ? `${path}.${k}` : k, a = before?.[k], b = after[k];
    if (Array.isArray(b)) {
      const A = new Set((a || []).map(String)), B = new Set(b.map(String));
      const added = [...B].filter((x) => !A.has(x)), removed = [...A].filter((x) => !B.has(x));
      if (added.length || removed.length) out.push({ path: p, added, removed });
    } else if (b !== null && typeof b === "object") describeChanges(a || {}, b, p, out);
    else if (a !== b) out.push({ path: p, from: a ?? null, to: b });
  }
  // Inside a group (not at the top, where a missing key means "unchanged"), a missing key was deleted.
  if (path) for (const k of Object.keys(before || {})) if (!(k in after)) out.push({ path: `${path}.${k}`, removed: true });
  return out;
}

settings.get("/", requireRole("analyst"), (req, res) => res.json(current(req)));

settings.put("/", requireRole("admin"), (req, res) => {
  const body = req.body || {};
  if (body.base_version !== undefined && body.base_version !== (config.policy.version ?? 0))
    return res.status(409).json({ error: "Someone saved the policy after you opened it. Reload the page to see their changes, then make yours again." });
  const { errors, policy, indicators } = validateSettings({ policy: body.policy, indicators: body.indicators });
  if (errors.length) return res.status(400).json({ error: "Some values need fixing.", errors });

  const changes = [...describeChanges(pick(config.policy, POLICY_KEYS), policy),
    ...describeChanges({ categories: config.indicators.categories, sanctioned: config.indicators.sanctioned }, indicators)];
  if (!changes.length) return res.json({ ...current(req), changes });

  const version = (config.policy.version ?? 0) + 1;
  try {
    const pdoc = YAML.parseDocument(readFileSync(join(CONFIG_DIR, "policy.yaml"), "utf8"));
    for (const [k, v] of Object.entries(policy)) applyTo(pdoc, [k], v);
    applyTo(pdoc, ["version"], version);
    let itext = null;
    if (Object.keys(indicators).length) {
      const idoc = YAML.parseDocument(readFileSync(join(CONFIG_DIR, "indicators.yaml"), "utf8"));
      for (const [k, v] of Object.entries(indicators)) applyTo(idoc, [k], v);
      itext = idoc.toString(YAML_OUT);
    }
    const ptext = pdoc.toString(YAML_OUT);
    if (itext) writeYaml("indicators.yaml", itext);
    writeYaml("policy.yaml", ptext);
  } catch (e) {
    return res.status(e.status || 500).json({ error: e.message });
  }
  if (!reloadConfig()) return res.status(500).json({ error: `Saved, but the result could not be loaded: ${config.error?.message}` });
  audit(req.account.username, "policy.update", `v${version}`, { changes: changes.slice(0, 60) });
  res.json({ ...current(req), changes });
});

// Try a prompt against the unsaved changes (rules only: fast, and nothing is stored or sent).
settings.post("/try", requireRole("analyst"), async (req, res) => {
  const { text, model } = req.body || {};
  if (typeof text !== "string" || !text.trim()) return res.status(400).json({ error: "Type a prompt to try." });
  const { errors, policy } = validateSettings({ policy: req.body.policy || {} });
  if (errors.length) return res.status(400).json({ error: "Fix the highlighted values first.", errors });
  const d = await decidePrompt(text.slice(0, 20_000), String(model || "gpt-4o-mini"), { rulesOnly: true, policy: { ...config.policy, ...policy } });
  res.json({ ...verdictOf(d), hits: d.hits, redacted: d.redacted });
});

settings.get("/history", requireRole("analyst"), (_req, res) => {
  res.json(db.prepare(`SELECT ts, actor, target, detail FROM audit WHERE action='policy.update' ORDER BY id DESC LIMIT 30`).all()
    .map((r) => ({ ...r, detail: r.detail ? JSON.parse(r.detail) : null })));
});
