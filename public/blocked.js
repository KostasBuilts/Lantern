// Name the refused service (from ?host=, set by the proxy), as text only.
const host = new URLSearchParams(location.search).get("host");
if (host && /^[A-Za-z0-9.-]{1,253}$/.test(host)) document.getElementById("host").textContent = host;
try { const t = localStorage.getItem("lantern-theme"); if (t) document.documentElement.setAttribute("data-theme", t); } catch {}
