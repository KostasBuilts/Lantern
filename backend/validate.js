// Checks for the settings an admin can change (policy.yaml and the AI domain lists in indicators.yaml).
// Used by the Policy page before writing, and on every hand edit of the YAML files, so a mistake
// is reported in plain words instead of silently changing how prompts are judged.
// Only keys that are present are checked: other settings keep their current values.

export const LLM_CATEGORIES = ["none", "pii", "credentials", "financial", "client_data",
  "source_code", "confidential", "prompt_injection", "shadow_ai"];
export const ACTIONS = ["allow", "warn", "redact", "block"];

const TYPE_KEY = /^[A-Z][A-Z_]{1,19}$/;           // data types: IBAN, CLIENT, ...
const CAT_KEY = /^[a-z][a-z0-9_]{1,29}$/;          // AI tool categories: chat_ui, api, ...
const MODEL = /^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,79}$/;
const DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/;
const MAX_TERMS = 2000;

// "https://Chat.OpenAI.com/c/123" -> "chat.openai.com": people paste URLs.
export function normDomain(s) {
  return String(s ?? "").trim().toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, "")
    .replace(/[/?#:].*$/, "").replace(/^\*\./, "").replace(/\.$/, "");
}

const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

export function validateSettings(input = {}) {
  const errors = [];
  const err = (path, message) => errors.push({ path, message });
  const policy = {}, indicators = {};
  const p = isObj(input.policy) ? input.policy : {};
  const ind = isObj(input.indicators) ? input.indicators : {};

  const int = (path, v, lo, hi) => {
    const n = typeof v === "string" && v.trim() !== "" ? Number(v) : v;
    if (typeof n !== "number" || !Number.isInteger(n) || n < lo || n > hi) { err(path, `must be a whole number from ${lo} to ${hi}`); return undefined; }
    return n;
  };
  const num = (path, v, lo, hi) => {
    const n = typeof v === "string" && v.trim() !== "" ? Number(v) : v;
    if (typeof n !== "number" || !Number.isFinite(n) || n < lo || n > hi) { err(path, `must be a number from ${lo} to ${hi}`); return undefined; }
    return n;
  };
  const scoreMap = (path, v, keyOk, keyHelp) => {
    if (!isObj(v)) { err(path, "must be a list of name: score pairs"); return undefined; }
    const out = {};
    for (const [k, s] of Object.entries(v)) {
      if (!keyOk(k)) { err(`${path}.${k}`, keyHelp); continue; }
      const n = int(`${path}.${k}`, s, 0, 100);
      if (n !== undefined) out[k] = n;
    }
    return out;
  };
  const terms = (path, v) => {
    if (!Array.isArray(v)) { err(path, "must be a list"); return undefined; }
    const out = [], seen = new Set();
    for (const t of v) {
      const s = String(t ?? "").trim();
      if (!s) continue;
      if (s.length < 2 || s.length > 100 || /[\n\r]/.test(s)) { err(path, `"${s.slice(0, 40)}" must be 2–100 characters on one line`); continue; }
      if (!seen.has(s.toLowerCase())) { seen.add(s.toLowerCase()); out.push(s); }
    }
    return out;
  };
  const domains = (path, v) => {
    if (!Array.isArray(v)) { err(path, "must be a list of domains"); return undefined; }
    const out = [];
    for (const d of v) {
      const s = normDomain(d);
      if (!s) continue;
      if (!DOMAIN.test(s)) { err(path, `"${String(d).slice(0, 60)}" is not a domain name (like chat.example.com)`); continue; }
      if (!out.includes(s)) out.push(s);
    }
    return out;
  };

  // ---- enforcement ----
  if ("risk_actions" in p) {
    const a = p.risk_actions;
    if (!isObj(a)) err("risk_actions", "must have warn, redact and block");
    else {
      const warn = int("risk_actions.warn", a.warn, 0, 100), red = int("risk_actions.redact", a.redact, 0, 100),
        block = int("risk_actions.block", a.block, 0, 100);
      if (warn !== undefined && red !== undefined && block !== undefined) {
        if (!(warn < red && red < block)) err("risk_actions", "must go up: warn below redact, redact below block");
        else policy.risk_actions = { warn, redact: red, block };
      }
    }
  }
  if ("injection_action" in p) {
    if (!["warn", "redact", "block"].includes(p.injection_action)) err("injection_action", "must be warn, redact or block");
    else policy.injection_action = p.injection_action;
  }
  if ("unapproved_model_bonus" in p) policy.unapproved_model_bonus = int("unapproved_model_bonus", p.unapproved_model_bonus, 0, 100);
  if ("data_risk" in p) policy.data_risk = scoreMap("data_risk", p.data_risk, (k) => TYPE_KEY.test(k), "data types are written in capitals, like IBAN");
  if ("llm_category_risk" in p) policy.llm_category_risk = scoreMap("llm_category_risk", p.llm_category_risk,
    (k) => LLM_CATEGORIES.includes(k), `must be one of: ${LLM_CATEGORIES.join(", ")}`);
  if ("approved_models" in p) {
    if (!Array.isArray(p.approved_models)) err("approved_models", "must be a list");
    else {
      const out = [];
      for (const m of p.approved_models) {
        const s = String(m ?? "").trim();
        if (!s) continue;
        if (!MODEL.test(s)) err("approved_models", `"${s.slice(0, 40)}" is not a model name (letters, digits and . _ : / - only)`);
        else if (!out.includes(s)) out.push(s);
      }
      if (out.length > 200) err("approved_models", "200 models at most");
      else policy.approved_models = out;
    }
  }
  if ("sensitive_terms" in p) {
    if (!isObj(p.sensitive_terms)) err("sensitive_terms", "must group terms by type, like CLIENT: [Acme]");
    else {
      policy.sensitive_terms = {};
      let total = 0;
      for (const [type, list] of Object.entries(p.sensitive_terms)) {
        if (!TYPE_KEY.test(type)) { err(`sensitive_terms.${type}`, "types are written in capitals, like CLIENT"); continue; }
        const t = terms(`sensitive_terms.${type}`, list);
        if (t) { policy.sensitive_terms[type] = t; total += t.length; }
      }
      if (total > MAX_TERMS) err("sensitive_terms", `${MAX_TERMS} terms at most`);
    }
  }
  if ("allowed_terms" in p) {
    const t = terms("allowed_terms", p.allowed_terms);
    if (t && t.length > MAX_TERMS) err("allowed_terms", `${MAX_TERMS} terms at most`); else policy.allowed_terms = t;
  }

  // ---- detection and retention ----
  if ("stream_score_threshold" in p) policy.stream_score_threshold = num("stream_score_threshold", p.stream_score_threshold, 0, 1);
  if ("dedup_window_seconds" in p) policy.dedup_window_seconds = int("dedup_window_seconds", p.dedup_window_seconds, 0, 86400);
  if ("risk_window_hours" in p) policy.risk_window_hours = int("risk_window_hours", p.risk_window_hours, 1, 720);
  if ("risk_at_risk" in p) policy.risk_at_risk = int("risk_at_risk", p.risk_at_risk, 0, 100);
  if ("retention_days" in p) policy.retention_days = int("retention_days", p.retention_days, 1, 3650);
  if ("category_risk" in p) policy.category_risk = scoreMap("category_risk", p.category_risk, (k) => CAT_KEY.test(k),
    "categories are lowercase words joined by _, like chat_ui");

  // ---- the egress proxy ----
  if ("proxy" in p) {
    const x = p.proxy;
    if (!isObj(x)) err("proxy", "must have mode, block, inspect, quarantine_unknown_ai and uploads");
    else {
      const out = {};
      const known = isObj(ind.categories) ? Object.keys(ind.categories) : null;   // checked when the domain lists are known
      if ("mode" in x) { if (!["monitor", "enforce"].includes(x.mode)) err("proxy.mode", "must be monitor or enforce"); else out.mode = x.mode; }
      for (const k of ["block", "inspect"]) {
        if (!(k in x)) continue;
        if (!Array.isArray(x[k])) { err(`proxy.${k}`, "must be a list of categories"); continue; }
        const bad = x[k].filter((c) => !CAT_KEY.test(String(c)) || (known && !known.includes(c)));
        if (bad.length) err(`proxy.${k}`, `${bad.join(", ")}: not a category of AI services`);
        else out[k] = [...new Set(x[k])];
      }
      const both = (out.block || []).filter((c) => (out.inspect || []).includes(c));
      if (both.length) err("proxy", `${both.join(", ")} can't be both blocked and inspected`);
      if ("quarantine_unknown_ai" in x) {
        if (typeof x.quarantine_unknown_ai !== "boolean") err("proxy.quarantine_unknown_ai", "must be true or false");
        else out.quarantine_unknown_ai = x.quarantine_unknown_ai;
      }
      if ("uploads" in x) { if (!["block", "allow"].includes(x.uploads)) err("proxy.uploads", "must be block or allow"); else out.uploads = x.uploads; }
      policy.proxy = out;
    }
  }

  // ---- AI domains (indicators.yaml) ----
  if ("categories" in ind) {
    if (!isObj(ind.categories)) err("categories", "must group domains by category, like chat_ui: [chatgpt.com]");
    else {
      indicators.categories = {};
      for (const [cat, list] of Object.entries(ind.categories)) {
        if (!CAT_KEY.test(cat)) { err(`categories.${cat}`, "categories are lowercase words joined by _, like chat_ui"); continue; }
        const d = domains(`categories.${cat}`, list);
        if (d) indicators.categories[cat] = d;
      }
    }
  }
  if ("sanctioned" in ind) indicators.sanctioned = domains("sanctioned", ind.sanctioned);

  for (const o of [policy, indicators]) for (const k of Object.keys(o)) if (o[k] === undefined) delete o[k];
  return { errors, policy, indicators };
}
