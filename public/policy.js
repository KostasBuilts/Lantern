// Policy page: every setting of policy.yaml and the AI domain lists as a form. Nothing to know
// about YAML: the server validates each value, writes the files (keeping their comments) and
// applies the result at once. Analysts see it read-only; admins can save.
import { $, $$, el, api, send, cssvar, ago, ACTION_COLOR, initTheme, initUser, configBanner } from "/ui.js";

const DATA_LABELS = {
  SECRET: ["Passwords, API keys, private keys", "Found by known key formats and by randomness"],
  CARD: ["Card numbers", "Checked with the Luhn checksum"],
  IBAN: ["Bank accounts (IBAN)", "Checked with the IBAN checksum"],
  AMKA: ["Greek social security numbers (ΑΜΚΑ)", "Checked with date and checksum"],
  AFM: ["Greek tax IDs (ΑΦΜ)", "Checked with the ΑΦΜ checksum"],
  PHONE: ["Phone numbers", "Greek and international"],
  ADDRESS: ["Street addresses", "e.g. 24 Ermou Str."],
  PERSON: ["People's names", "Greek, Greeklish and international names, and your list above"],
  CLIENT: ["Client names", "Your list above, and companies named as clients"],
  PROJECT: ["Internal project names", "Your list above"],
  CONFIDENTIAL: ["Marked confidential", "Words like confidential, internal only, unreleased; used when the AI model is unavailable"],
  EMAIL: ["Email addresses", ""],
  ORG: ["Company names", "e.g. Globex Corp, Acme SA"],
};
const TOPIC_LABELS = {
  none: ["Nothing sensitive", "General questions"],
  source_code: ["Source code", "Internal code, configuration, logs"],
  client_data: ["Client information", "Contracts, deals, invoices of a named client"],
  confidential: ["Confidential business", "Internal plans, unreleased numbers, HR matters"],
  pii: ["Personal data", "IDs, health, home address, salary of a person"],
  financial: ["Payment data", "Bank accounts, cards, payment instructions"],
  credentials: ["Credentials", "Passwords, keys, tokens"],
  prompt_injection: ["Prompt injection", "Tries to override the AI's instructions"],
  shadow_ai: ["Unapproved AI use", "Harmless, but sent to an unapproved model"],
};
const TOOL_LABELS = {
  chat_ui: "Chat websites", api: "AI APIs", model_hub: "Model downloads", aggregator: "AI aggregators",
  unknown_ai: "Unknown AI (found by traffic pattern)", local: "AI running on a PC", unapproved_model: "Unapproved model via the gateway",
  approved_model: "Approved model via the gateway",
};

// What each simple field is. Paths starting with "categories" or "sanctioned" live in indicators.yaml.
const FIELDS = {
  "risk_actions.warn": { kind: "int", label: "Warn from", help: "Sent, and the user sees a warning." },
  "risk_actions.redact": { kind: "int", label: "Remove values from", help: "Sensitive values are replaced by tags like [IBAN-1] before sending." },
  "risk_actions.block": { kind: "int", label: "Block from", help: "Not sent at all." },
  injection_action: { kind: "select", options: ["warn", "redact", "block"], label: "Prompt injection",
    help: "For prompts that try to override the AI's instructions, whatever their score." },
  unapproved_model_bonus: { kind: "int", label: "Extra risk for an unapproved model", help: "Added to the score." },
  approved_models: { kind: "chips", label: "Approved models", placeholder: "model name, e.g. gpt-4o-mini" },
  "sensitive_terms.CLIENT": { kind: "lines", label: "Client names", help: "\"Acme\" also matches \"Acme SA\"." },
  "sensitive_terms.PROJECT": { kind: "lines", label: "Internal project names", help: "e.g. Project Falcon" },
  "sensitive_terms.PERSON": { kind: "lines", label: "Other people's names", help: "Names Lantern might not recognise." },
  allowed_terms: { kind: "lines", label: "Never treat as a name", help: "Public figures or products that look like names, e.g. Albert Einstein." },
  data_risk: { kind: "scores", labels: DATA_LABELS, label: "Risk score" },
  llm_category_risk: { kind: "scores", labels: TOPIC_LABELS, label: "Risk score" },
  category_risk: { kind: "scores", labels: Object.fromEntries(Object.entries(TOOL_LABELS).map(([k, v]) => [k, [v, ""]])), label: "Rating", noAction: true },
  sanctioned: { kind: "lines", label: "Approved services (never reported)", help: "e.g. your own gateway's domain." },
  stream_score_threshold: { kind: "num", step: 0.05, label: "Streaming score that counts as AI", help: "0 to 1. Lower finds more unknown AI services, with more false alarms." },
  dedup_window_seconds: { kind: "int", label: "Seconds between repeated alerts", help: "For the same user, tool and reason." },
  risk_window_hours: { kind: "int", label: "Hours counted in a user's risk", help: "The dashboard's per-user risk looks back this far." },
  risk_at_risk: { kind: "int", label: "User risk that counts as \"at risk\"", help: "0 to 100." },
  retention_days: { kind: "int", label: "Keep events and alerts for (days)", help: "Older ones are deleted every hour." },
  "proxy.mode": { kind: "select", options: [["enforce", "Enforce: block and inspect as set below"], ["monitor", "Monitor: only report what would happen"]],
    label: "Mode", help: "Start with Monitor to see the effect before enforcing." },
  "proxy.uploads": { kind: "select", options: [["block", "Block them"], ["allow", "Allow them"]],
    label: "Files at inspected services", help: "Files and other content Lantern can't read." },
  "proxy.quarantine_unknown_ai": { kind: "check", label: "Block an unknown AI service as soon as its traffic pattern is seen",
    help: "Its first conversation can't be stopped (it is recognised by the reply), every later one is. An analyst can allow it below." },
};
const PROXY_CHOICES = [["allow", "Allow"], ["inspect", "Inspect"], ["block", "Block"]];
const LIMITS = { stream_score_threshold: [0, 1], dedup_window_seconds: [0, 86400], risk_window_hours: [1, 720], retention_days: [1, 3650] };

let saved = null, draft = null, canEdit = false, version = 0;
const clone = (o) => JSON.parse(JSON.stringify(o));
const inIndicators = (path) => path.startsWith("categories") || path === "sanctioned";
const parts = (path) => path.split(".");
function get(path, obj = draft) {
  let o = inIndicators(path) ? obj.indicators : obj.policy;
  for (const k of parts(path)) o = o?.[k];
  return o;
}
function set(path, value) {
  let o = inIndicators(path) ? draft.indicators : draft.policy;
  const ks = parts(path);
  for (const k of ks.slice(0, -1)) o = o[k] ??= {};
  o[ks.at(-1)] = value;
  changed();
}
const actionFor = (score) => {
  const a = draft.policy.risk_actions || {};
  return score >= a.block ? "block" : score >= a.redact ? "redact" : score >= a.warn ? "warn" : "allow";
};
const actionTag = (a) => el("span", { class: "action", style: `color:${cssvar(ACTION_COLOR[a] || "--muted")}`, text: a });

// ---------- field rendering ----------
function errBox(path) { return el("div", { class: "err", "data-err": path }); }
function numberInput(path, def, value) {
  const [lo, hi] = LIMITS[path] || [0, 100];
  return el("input", { type: "number", min: lo, max: hi, step: def.step || 1, value: value ?? "", "data-input": path,
    oninput: (e) => { set(path, e.target.value === "" ? "" : Number(e.target.value)); refreshDerived(); } });
}

function renderField(box) {
  const path = box.dataset.path, def = FIELDS[path] || (path.startsWith("categories.") ? { kind: "lines",
    label: TOOL_LABELS[path.slice(11)] ? `${TOOL_LABELS[path.slice(11)]} (${path.slice(11)})` : path.slice(11) } : null);
  if (!def) return;
  const id = "f-" + path.replace(/\W/g, "-");
  const label = el("label", { for: id, text: def.label });
  const help = def.help ? el("div", { class: "help small", text: def.help }) : "";
  const value = get(path);
  let input;
  if (def.kind === "int" || def.kind === "num") input = numberInput(path, def, value);
  else if (def.kind === "select") {
    input = el("select", { "data-input": path, onchange: (e) => set(path, e.target.value) },
      def.options.map((o) => [].concat(o)).map(([v, t]) => el("option", { value: v, text: t ?? v })));
    input.value = value;
  } else if (def.kind === "check") {
    input = el("input", { type: "checkbox", "data-input": path, id, onchange: (e) => set(path, e.target.checked) });
    input.checked = !!value;
    box.replaceChildren(el("label", { class: "check" }, [input, el("span", { text: def.label })]), help, errBox(path));
    return;
  } else if (def.kind === "lines") {
    input = el("textarea", { rows: Math.min(8, Math.max(3, (value || []).length + 1)), spellcheck: "false", "data-input": path,
      oninput: (e) => set(path, e.target.value.split("\n").map((s) => s.trim()).filter(Boolean)) });
    input.value = (value || []).join("\n");
  } else if (def.kind === "chips") {
    box.replaceChildren(label, chipsEditor(path, def), errBox(path));
    return;
  } else if (def.kind === "scores") {
    box.replaceChildren(scoreTable(path, def), errBox(path));
    return;
  }
  input.id = id;
  box.replaceChildren(label, input, help, errBox(path));
}

function chipsEditor(path, def) {
  const list = el("div", { class: "chips edit" });
  const draw = () => list.replaceChildren(...(get(path) || []).map((m) => el("span", { class: "chip" }, [
    el("span", { text: m }),
    el("button", { type: "button", class: "chip-x", "aria-label": `Remove ${m}`, text: "×", "data-input": path,
      onclick: () => { set(path, get(path).filter((x) => x !== m)); draw(); } }),
  ])));
  const input = el("input", { id: "f-" + path, placeholder: def.placeholder, maxlength: 80, "data-input": path });
  const add = () => {
    const v = input.value.trim();
    if (v && !(get(path) || []).includes(v)) set(path, [...(get(path) || []), v]);
    input.value = ""; draw();
  };
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); add(); } });
  draw();
  return el("div", {}, [list, el("div", { class: "inline-form" }, [input,
    el("button", { class: "ghost-btn", type: "button", text: "Add", "data-input": path, onclick: add })])]);
}

function scoreTable(path, def) {
  const rows = Object.entries(get(path) || {}).map(([k, v]) => {
    const [name, desc] = def.labels[k] || [k, ""];
    const input = numberInput(`${path}.${k}`, {}, v);
    input.setAttribute("aria-label", `${name} ${def.label}`);
    return el("tr", {}, [
      el("td", {}, [el("div", { text: name }), desc ? el("div", { class: "meta", text: desc }) : ""]),
      el("td", { class: "num" }, [input]),
      def.noAction ? "" : el("td", { class: "derived", "data-score": `${path}.${k}` }),
    ]);
  });
  return el("div", { class: "table-scroll open" }, [el("table", { class: "scores" }, [
    el("thead", {}, el("tr", {}, [el("th", { text: "" }), el("th", { class: "num", text: def.label }), def.noAction ? "" : el("th", { text: "On its own" })])),
    el("tbody", {}, rows)])]);
}

function renderCategories() {
  const box = $("#categories");
  box.replaceChildren(...Object.keys(draft.indicators.categories || {}).map((cat) => {
    const f = el("div", { class: "field", "data-path": `categories.${cat}` });
    renderField(f);
    return f;
  }));
}

// Allow / Inspect / Block for each category of AI service, at the proxy.
function renderProxyCats() {
  const px = draft.policy.proxy ??= { mode: "monitor", block: [], inspect: [], quarantine_unknown_ai: false, uploads: "block" };
  const choiceOf = (c) => (px.block || []).includes(c) ? "block" : (px.inspect || []).includes(c) ? "inspect" : "allow";
  const choose = (c, v) => {
    const block = (px.block || []).filter((x) => x !== c), inspect = (px.inspect || []).filter((x) => x !== c);
    if (v === "block") block.push(c); else if (v === "inspect") inspect.push(c);
    set("proxy.block", block); set("proxy.inspect", inspect);
  };
  const rows = Object.keys(draft.indicators.categories || {}).map((c) => el("tr", {}, [
    el("td", {}, [el("div", { text: TOOL_LABELS[c] || c }), el("div", { class: "meta", text: `${(draft.indicators.categories[c] || []).length} domains` })]),
    ...PROXY_CHOICES.map(([v, label]) => {
      const r = el("input", { type: "radio", name: `pc-${c}`, value: v, "data-input": "proxy.block", "aria-label": `${label} ${TOOL_LABELS[c] || c}`,
        onchange: () => choose(c, v) });
      r.checked = choiceOf(c) === v;
      return el("td", { class: "choice" }, [r]);
    }),
  ]));
  $("#proxyCats").replaceChildren(el("label", { text: "Each kind of AI service" }),
    el("div", { class: "table-scroll open" }, [el("table", { class: "scores choices" }, [
      el("thead", {}, el("tr", {}, [el("th", { text: "" }), ...PROXY_CHOICES.map(([, l]) => el("th", { class: "choice", text: l }))])),
      el("tbody", {}, rows)])]));
}

// The inspection certificate, and the hosts blocked or allowed one by one (saved at once; analysts may change them).
async function loadProxy() {
  const p = await api("/api/proxy").catch(() => null);
  if (!p) return;
  $("#caBox").replaceChildren(...(p.ca ? [
    el("a", { class: "ghost-btn", href: "/api/proxy/ca.crt", download: "lantern-inspection-ca.crt", text: "Download the inspection certificate" }),
    el("p", { class: "help small", text: "Inspect works only on devices that trust this certificate: install it with your device management " +
      "(Intune, Jamf, Group Policy) before choosing Inspect. Without it, inspected services show certificate errors. Its private key never leaves the proxy." }),
  ] : [el("p", { class: "help small", text: "The proxy has not created its inspection certificate yet (it does on its first start)." })]));
  const why = (h) => h.source === "auto" ? `found by its traffic: ${h.reason || ""}` : `by ${h.source}`;
  $("#proxyHosts").replaceChildren(p.hosts.length ? el("div", { class: "table-scroll open" }, [el("table", {}, [
    el("thead", {}, el("tr", {}, ["Host", "Status", "Why", "Since", ""].map((t) => el("th", { text: t })))),
    el("tbody", {}, p.hosts.map((h) => el("tr", {}, [
      el("td", {}, [el("span", { class: "kindtag", text: h.host })]),
      el("td", {}, [el("span", { class: "tag " + (h.status === "blocked" ? "blocked" : "ok"), text: h.status })]),
      el("td", { class: "meta", text: why(h) }),
      el("td", { class: "meta", text: `${ago(h.updated)} ago` }),
      el("td", {}, [el("div", { class: "row-actions" }, [
        el("button", { class: "ghost-btn", type: "button", text: h.status === "blocked" ? "Allow" : "Block",
          onclick: () => setHost(h.host, h.status === "blocked" ? "allowed" : "blocked") }),
        el("button", { class: "ghost-btn", type: "button", text: "Forget", title: "Back to the category rules above",
          onclick: () => setHost(h.host, null) }),
      ])]),
    ]))),
  ])]) : el("div", { class: "empty", text: "None yet." }));
}
async function setHost(host, status) {
  $("#hostErr").textContent = "";
  const r = await send("PUT", `/api/proxy/hosts/${encodeURIComponent(host)}`, { status });
  if (!r.ok) $("#hostErr").textContent = r.data.error || "Could not save.";
  loadProxy();
}

function renderAll() {
  for (const f of $$(".field[data-path]")) if (!f.closest("#categories")) renderField(f);
  renderCategories();
  renderProxyCats();
  refreshDerived();
  for (const i of $$("[data-input], #newCategory, #addCategory")) i.disabled = !canEdit;
}

// The colour bands, and each score's resulting action, follow the thresholds as you type.
function refreshDerived() {
  const a = draft.policy.risk_actions || {};
  const ok = [a.warn, a.redact, a.block].every((x) => Number.isFinite(x)) && a.warn < a.redact && a.redact < a.block;
  if (ok) {
    const bands = [["allow", 0, a.warn], ["warn", a.warn, a.redact], ["redact", a.redact, a.block], ["block", a.block, 101]];
    $("#scale").replaceChildren(...bands.map(([k, lo, hi]) => el("div", { class: "band", style: `flex:${Math.max(hi - lo, 1)};--c:${cssvar(ACTION_COLOR[k])}` },
      [el("span", { class: "band-name", text: k }), el("span", { class: "band-range", text: `${lo}–${Math.min(hi - 1, 100)}` })])));
  }
  for (const td of $$("[data-score]")) {
    const v = get(td.dataset.score);
    td.replaceChildren(Number.isFinite(v) ? actionTag(actionFor(v)) : "");
  }
}

// ---------- unsaved changes, errors, saving ----------
function changed() {
  const keys = new Set([...Object.keys(draft.policy), ...Object.keys(saved.policy)]);
  let n = [...keys].filter((k) => JSON.stringify(draft.policy[k]) !== JSON.stringify(saved.policy[k])).length;
  n += ["categories", "sanctioned"].filter((k) => JSON.stringify(draft.indicators[k]) !== JSON.stringify(saved.indicators[k])).length;
  $("#dirty").textContent = n ? `${n} setting${n > 1 ? "s" : ""} changed, not saved yet` : "No unsaved changes";
  $("#dirty").classList.toggle("muted", !n);
  $("#save").disabled = $("#discard").disabled = !n;
  $("#savebar").classList.toggle("dirty", !!n);
}

function showErrors(errors = []) {
  for (const e of $$("[data-err]")) e.textContent = "";
  $("#saveErr").textContent = "";
  let first = null;
  for (const e of errors) {
    let box = null;
    for (let p = e.path; p && !box; p = p.includes(".") ? p.slice(0, p.lastIndexOf(".")) : "") box = $(`[data-err="${p}"]`);
    const label = e.path.includes(".") ? e.path.split(".").at(-1) : "";
    if (box) box.textContent += (box.textContent ? " " : "") + (label && box.dataset.err !== e.path ? `${label}: ` : "") + e.message + ".";
    else $("#saveErr").textContent = e.message;
    first ??= $(`[data-input="${e.path}"]`) || box;
  }
  first?.scrollIntoView({ behavior: "smooth", block: "center" });
}

async function save() {
  const btn = $("#save");
  btn.disabled = true; btn.textContent = "Saving…";
  const r = await send("PUT", "/api/settings", { base_version: version, policy: draft.policy, indicators: draft.indicators });
  btn.textContent = "Save changes";
  if (!r.ok) {
    showErrors(r.data.errors || []);
    if (!r.data.errors) $("#saveErr").textContent = r.data.error || "Could not save.";
    btn.disabled = false;
    return;
  }
  showErrors();
  load(r.data);
  loadProxy();
  $("#dirty").textContent = `Saved as version ${r.data.version}. In force now.`;
  loadHistory();
}

// ---------- try a prompt ----------
async function tryPrompt() {
  const text = $("#tryText").value.trim(), out = $("#tryResult");
  if (!text) { $("#tryText").focus(); return; }
  out.replaceChildren(el("div", { class: "meta", text: "Checking…" }));
  const r = await send("POST", "/api/settings/try", { policy: draft.policy, text, model: $("#tryModel").value });
  if (!r.ok) { showErrors(r.data.errors || []); out.replaceChildren(el("div", { class: "err", text: r.data.error })); return; }
  const v = r.data;
  out.replaceChildren(
    el("div", { class: "verdict" }, [actionTag(v.action), el("span", { class: "tag", text: `risk ${v.risk}/100` }),
      el("span", { class: "tag cat", text: v.category })]),
    el("div", { class: "why", text: v.explanation }),
    el("div", { class: "label-sm", text: "What would be sent:" }),
    el("pre", { class: "snippet wrap", text: v.action === "block" ? "(nothing: blocked)" : v.action === "redact" ? v.redacted : text }));
}

// ---------- history ----------
const NAME_OF = (path) => {
  const [top, sub] = path.split(".");
  const f = FIELDS[path]?.label;
  if (f) return f;
  if (top === "data_risk") return `Risk of ${DATA_LABELS[sub]?.[0] || sub}`;
  if (top === "llm_category_risk") return `Risk of topic: ${TOPIC_LABELS[sub]?.[0] || sub}`;
  if (top === "category_risk") return `Rating of ${TOOL_LABELS[sub] || sub}`;
  if (top === "categories") return `AI domains: ${TOOL_LABELS[sub] || sub}`;
  if (path === "proxy.block") return "Blocked at the proxy";
  if (path === "proxy.inspect") return "Inspected at the proxy";
  return path;
};
function changeText(c) {
  if (c.removed === true) return `${NAME_OF(c.path)}: removed`;
  if (c.added || c.removed) return `${NAME_OF(c.path)}: ${[...c.added.map((x) => "+" + x), ...c.removed.map((x) => "−" + x)].join(", ")}`;
  return `${NAME_OF(c.path)}: ${c.from ?? "–"} → ${c.to}`;
}
async function loadHistory() {
  const rows = await api("/api/settings/history").catch(() => []);
  $("#history").replaceChildren(...(rows.length ? rows.map((r) => el("div", { class: "hist-item block" }, [
    el("div", { class: "small" }, [el("b", { text: r.target }), document.createTextNode(` by ${r.actor} · ${ago(r.ts)} ago`)]),
    el("ul", { class: "changes" }, (r.detail?.changes || []).map((c) => el("li", { text: changeText(c) }))),
  ])) : [el("div", { class: "empty", text: "No changes made from this page yet." })]));
}

// ---------- boot ----------
function load(data) {
  saved = { policy: data.policy, indicators: data.indicators };
  draft = clone(saved);
  version = data.version; canEdit = data.can_edit;
  $("#versionPill").textContent = `policy v${version}`;
  configBanner(data.error);
  $("#readonlyNote").classList.toggle("hidden", canEdit);
  $("#savebar").classList.toggle("hidden", !canEdit);
  renderAll();
  changed();
  $("#tryModel").replaceChildren(...(draft.policy.approved_models || []).map((m) => el("option", { value: m, text: `${m} (approved)` })),
    el("option", { value: "deepseek-chat", text: "deepseek-chat (not approved)" }));
}

async function init() {
  initTheme(refreshDerived);
  await initUser();
  load(await api("/api/settings"));
  loadHistory();
  loadProxy();
  $("#hostForm").addEventListener("submit", (e) => {
    e.preventDefault();
    const h = $("#hostInput").value.trim();
    if (h) setHost(h, "blocked").then(() => { $("#hostInput").value = ""; });
  });
  $("#save").addEventListener("click", save);
  $("#discard").addEventListener("click", () => { draft = clone(saved); renderAll(); changed(); showErrors(); });
  $("#tryBtn").addEventListener("click", tryPrompt);
  $("#tryText").addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) tryPrompt(); });
  $("#addCategory").addEventListener("click", () => {
    const name = $("#newCategory").value.trim().toLowerCase().replace(/[\s-]+/g, "_");
    if (!/^[a-z][a-z0-9_]{1,29}$/.test(name)) { $("#newCategory").setCustomValidity("Lowercase letters, digits and _"); $("#newCategory").reportValidity(); return; }
    $("#newCategory").setCustomValidity("");
    if (!draft.indicators.categories[name]) set(`categories.${name}`, []);
    $("#newCategory").value = "";
    renderCategories(); renderProxyCats();
  });
  addEventListener("beforeunload", (e) => { if (!$("#save").disabled) e.preventDefault(); });
}
init();
