// Sign-in page: password sign-in, then a forced change if the password was temporary.
// ?change=1 opens the change form for someone already signed in.
import { $ } from "/ui.js";

const params = new URLSearchParams(location.search);
// Only come back to a page on this site ("/x", never "//evil.example").
const nextFor = (role) => {
  const n = params.get("next");
  if (n && n.startsWith("/") && !n.startsWith("//") && !n.startsWith("/login")) return n;
  return role === "user" ? "/gateway.html" : "/";
};
let currentPassword = null, me = null;

try { const t = localStorage.getItem("lantern-theme"); if (t) document.documentElement.setAttribute("data-theme", t); } catch {}

function showChange(fromLogin) {
  $("#loginForm").classList.add("hidden");
  $("#changeForm").classList.remove("hidden");
  // Straight after signing in with the temporary password, don't ask for it again.
  const ask = !fromLogin;
  $("#current").classList.toggle("hidden", !ask);
  $("#currentLabel").classList.toggle("hidden", !ask);
  if (!fromLogin && !me?.must_change) $("#changeWhy").textContent = "Change the password you use to sign in to Lantern.";
  (ask ? $("#current") : $("#newPassword")).focus();
}

$("#loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = $("#loginErr"), btn = e.submitter;
  err.textContent = ""; btn.disabled = true;
  try {
    const r = await fetch("/auth/login", { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ username: $("#username").value.trim(), password: $("#password").value }) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { err.textContent = j.error || "Sign-in failed."; $("#password").select(); return; }
    me = j;
    if (j.must_change) { currentPassword = $("#password").value; showChange(true); return; }
    location.href = nextFor(j.role);
  } catch { err.textContent = "Lantern is not reachable. Try again in a moment."; }
  finally { btn.disabled = false; }
});

$("#changeForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = $("#changeErr"), pw = $("#newPassword").value;
  err.textContent = "";
  if (pw.length < 10) { err.textContent = "The new password needs at least 10 characters."; return; }
  if (pw !== $("#newPassword2").value) { err.textContent = "The two new passwords are different."; return; }
  const r = await fetch("/auth/password", { method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ current: currentPassword ?? $("#current").value, password: pw }) });
  const j = await r.json().catch(() => ({}));
  if (r.status === 401) { location.href = "/login.html"; return; }
  if (!r.ok) { err.textContent = j.error || "Could not change the password."; return; }
  location.href = nextFor(j.role);
});

// Already signed in? Go on, or show the change form when asked for it.
const r = await fetch("/auth/me");
if (r.ok) {
  me = await r.json();
  if (params.get("change") || me.must_change) showChange(false);
  else location.href = nextFor(me.role);
} else $("#username").focus();
