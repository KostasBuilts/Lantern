// Helpers shared by the dashboard (app.js) and the AI gateway page (gateway.js).

export const $ = (s, r = document) => r.querySelector(s);
export const $$ = (s, r = document) => [...r.querySelectorAll(s)];
export const el = (t, props = {}, kids = []) => {
  const n = document.createElement(t);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;        // always textContent — labels are untrusted
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v);
  }
  for (const c of [].concat(kids)) n.append(c);
  return n;
};
// Signed out (or a temporary password to change): go to the sign-in page, then come back here.
const here = () => encodeURIComponent(location.pathname + location.search);
function checkAuth(r, body) {
  if (r.status === 401) { location.href = `/login.html?next=${here()}`; throw new Error("signed out"); }
  if (r.status === 403 && body?.change_password) { location.href = `/login.html?change=1&next=${here()}`; throw new Error("password change needed"); }
}
export async function api(p) {
  const r = await fetch(p);
  const body = await r.json().catch(() => null);
  checkAuth(r, body);
  if (!r.ok) throw new Error(body?.error || `Request failed (${r.status})`);
  return body;
}
// POST/PUT/PATCH/DELETE with a JSON body. Returns { ok, status, data } so forms can show the error.
export async function send(method, path, body) {
  const r = await fetch(path, { method, headers: { "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
  const data = await r.json().catch(() => ({}));
  checkAuth(r, data);
  return { ok: r.ok, status: r.status, data };
}
export { checkAuth };

// Top bar: who is signed in, a sign-out button, and only the pages this role may open.
const RANK = { user: 0, analyst: 1, admin: 2 };
export async function initUser() {
  const me = await api("/auth/me");
  for (const a of document.querySelectorAll("[data-role]")) if (RANK[me.role] < RANK[a.dataset.role]) a.remove();
  const menu = $("#userMenu");
  if (menu) {
    const initials = me.username.split(/[.\-_@]/).filter(Boolean).slice(0, 2).map((w) => w[0].toUpperCase()).join("");
    menu.replaceChildren(
      el("span", { class: "avatar", text: initials, "aria-hidden": "true" }),
      el("span", { class: "who" }, [el("b", { text: me.username }), el("span", { class: "muted", text: ` · ${me.role}` })]),
      el("a", { class: "ghost-btn", href: `/login.html?change=1&next=${here()}`, text: "Password" }),
      el("button", { class: "ghost-btn", type: "button", text: "Sign out", onclick: async () => {
        await fetch("/auth/logout", { method: "POST" }); location.href = "/login.html";
      } }));
  }
  return me;
}

// A YAML file the backend could not load: Lantern keeps the last good version, say so.
export function configBanner(error) {
  const b = $("#configBanner");
  if (!b) return;
  b.classList.toggle("hidden", !error);
  if (error) b.replaceChildren(el("b", { text: `${error.file} has a mistake, so your last change to it is not in force. ` }),
    el("span", { text: error.message }));
}
export const cssvar = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
const pad = (n) => String(n).padStart(2, "0");
export const hhmm = (d) => pad(d.getHours()) + ":" + pad(d.getMinutes());
export function ago(iso) {
  const s = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
  if (s < 60) return Math.floor(s) + "s";
  if (s < 3600) return Math.floor(s / 60) + "m";
  if (s < 86400) return Math.floor(s / 3600) + "h";
  return Math.floor(s / 86400) + "d";
}
export const ACTION_COLOR = { allow: "--good", warn: "--warning", redact: "--serious", block: "--critical" };

// Light/dark toggle, remembered per browser.
export function initTheme(onChange = () => {}) {
  try { const saved = localStorage.getItem("lantern-theme"); if (saved) document.documentElement.setAttribute("data-theme", saved); } catch {}
  $("#themeBtn").addEventListener("click", () => {
    const next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", next);
    try { localStorage.setItem("lantern-theme", next); } catch {}
    onChange();
  });
}

// Status pill for a model: green when it answers, red when it doesn't (decisions then fall back to rules).
const MODEL_STATE = { ready: "ready", starting: "starting…", unreachable: "not answering", off: "off" };
export function modelPill(node, label, s, fallback) {
  if (!node || !s) return;
  node.className = "pill " + (s.state === "ready" ? "live" : s.state === "starting" ? "" : "offline");
  const extra = s.state === "ready" || s.state === "starting" ? "" : ` · ${fallback}`;
  node.replaceChildren(el("span", { class: "live-dot" }),
    el("span", { class: "pill-text", text: `${label}: ${s.model} · ${MODEL_STATE[s.state] || s.state}${extra}` }));
}
