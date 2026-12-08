// Users page (admins): add people, change roles and teams, reset passwords, disable or delete
// accounts, and see who did what.
import { $, el, api, send, ago, initTheme, initUser } from "/ui.js";

const ROLES = ["user", "analyst", "admin"];
const ACTIONS = {
  login: "signed in", "login.failed": "failed sign-in", "password.change": "changed their password",
  "account.create": "added account", "account.update": "changed account", "account.delete": "deleted account",
  "account.reset_password": "reset password", "key.create": "created an API key", "key.revoke": "revoked an API key",
  "policy.update": "changed the policy", "alert.ack": "acknowledged alert",
};
let me = null;

function tempPasswordBox(title, username, password) {
  const box = $("#tempBox");
  box.classList.remove("hidden");
  box.replaceChildren(el("div", { class: "small", text: `${title} Temporary password for ${username}:` }),
    el("code", { text: password }),
    el("button", { class: "ghost-btn", type: "button", text: "Copy", onclick: (e) => navigator.clipboard.writeText(password)
      .then(() => { e.target.textContent = "Copied"; }, () => { e.target.textContent = "Select and copy"; }) }),
    el("div", { class: "meta", text: "It is shown only now. They must change it when they sign in." }));
  box.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

async function update(username, change) {
  const r = await send("PATCH", `/api/accounts/${encodeURIComponent(username)}`, change);
  if (!r.ok) alert(r.data.error || "Could not save the change.");
  load();
}

function row(a) {
  const self = a.username === me.username;
  const role = el("select", { "aria-label": `Role of ${a.username}`, onchange: (e) => update(a.username, { role: e.target.value }) },
    ROLES.map((r) => el("option", { value: r, text: r })));
  role.value = a.role; role.disabled = self;
  const team = el("input", { value: a.team || "", maxlength: 60, "aria-label": `Team of ${a.username}`, class: "cell-input",
    onchange: (e) => update(a.username, { team: e.target.value.trim() }) });
  const status = a.disabled ? el("span", { class: "tag shadow", text: "disabled" })
    : a.must_change ? el("span", { class: "tag", text: "temporary password" }) : el("span", { class: "tag ok", text: "active" });
  const actions = el("div", { class: "row-actions" }, self ? [el("span", { class: "meta", text: "you" })] : [
    el("button", { class: "ghost-btn", type: "button", text: "Reset password", onclick: async () => {
      if (!confirm(`Give ${a.username} a new temporary password? They are signed out everywhere.`)) return;
      const r = await send("POST", `/api/accounts/${encodeURIComponent(a.username)}/reset-password`);
      if (r.ok) tempPasswordBox("Password reset.", a.username, r.data.password); else alert(r.data.error);
      load();
    } }),
    el("button", { class: "ghost-btn", type: "button", text: a.disabled ? "Enable" : "Disable",
      onclick: () => update(a.username, { disabled: !a.disabled }) }),
    el("button", { class: "ghost-btn danger", type: "button", text: "Delete", onclick: async () => {
      if (!confirm(`Delete ${a.username}? Their API keys stop working. Their past events stay in the reports.`)) return;
      const r = await send("DELETE", `/api/accounts/${encodeURIComponent(a.username)}`);
      if (!r.ok) alert(r.data.error);
      load();
    } }),
  ]);
  return el("tr", {}, [el("td", {}, [el("b", { text: a.username })]), el("td", {}, [role]), el("td", {}, [team]), el("td", {}, [status]),
    el("td", { text: a.last_login ? `${ago(a.last_login)} ago` : "never" }), el("td", { class: "num", text: a.keys }), el("td", {}, [actions])]);
}

async function load() {
  const list = await api("/api/accounts");
  $("#count").textContent = `${list.length} account${list.length === 1 ? "" : "s"}`;
  $("#accounts tbody").replaceChildren(...list.map(row));
  const log = await api("/api/audit?limit=150");
  $("#audit tbody").replaceChildren(...log.map((r) => el("tr", {}, [
    el("td", { text: `${ago(r.ts)} ago`, title: r.ts }), el("td", { text: r.actor || "–" }),
    el("td", { class: r.action === "login.failed" ? "warn-text" : "", text: ACTIONS[r.action] || r.action }),
    el("td", { text: r.target || (r.detail?.ip ? `from ${r.detail.ip}` : "") }),
  ])));
}

async function init() {
  initTheme();
  me = await initUser();
  $("#createForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("#createErr").textContent = "";
    const r = await send("POST", "/api/accounts", { username: $("#cUser").value.trim(), role: $("#cRole").value, team: $("#cTeam").value.trim() });
    if (!r.ok) { $("#createErr").textContent = r.data.error || "Could not add the account."; return; }
    tempPasswordBox("Account added.", r.data.account.username, r.data.password);
    $("#cUser").value = ""; $("#cTeam").value = "";
    load();
  });
  load();
}
init();
