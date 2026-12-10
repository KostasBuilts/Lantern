// Lantern dashboard client. Fetches the read APIs, renders an SVG column chart
// (dataviz mark specs), live-updates from the SSE stream, no build step.

import { $, el, api, cssvar, hhmm, ago, ACTION_COLOR, initTheme, modelPill, initUser, configBanner } from "/ui.js";

const SVG = "http://www.w3.org/2000/svg";
const svgEl = (t, a = {}) => { const n = document.createElementNS(SVG, t); for (const [k, v] of Object.entries(a)) n.setAttribute(k, v); return n; };
const compact = (n) => n >= 1e6 ? (n / 1e6).toFixed(1) + "M" : n >= 1e3 ? (n / 1e3).toFixed(1).replace(/\.0$/, "") + "K" : String(n);

const SERIES = [
  { key: "shadow_domain", label: "Shadow domain", varc: "--s-shadow" },
  { key: "high_stream",   label: "High stream score", varc: "--s-stream" },
  { key: "injection",     label: "Prompt injection", varc: "--s-local" },
  { key: "sensitive",     label: "Sensitive egress", varc: "--s-sens" },
];

const SEV_ICON = {
  critical: "M12 2 1 21h22L12 2zm0 6 6.5 11h-13L12 8z M11 10h2v5h-2zm0 6h2v2h-2z",
  serious:  "M12 2 1 21h22L12 2zm0 6 6.5 11h-13L12 8z M11 10h2v5h-2zm0 6h2v2h-2z",
  warning:  "M12 2 1 21h22L12 2zm-1 7h2v6h-2zm0 7h2v2h-2z",
  good:     "M9 16.2 4.8 12l-1.4 1.4L9 19 21 7l-1.4-1.4z",
};
const sevIcon = (sev) => {
  const s = svgEl("svg", { viewBox: "0 0 24 24" });
  s.append(svgEl("path", { d: SEV_ICON[sev] || SEV_ICON.good }));
  return s;
};

// ---------------- state ----------------
const state = { hours: 24, search: "", chartData: null };
const win = () => `hours=${state.hours}`;          // every panel shows the selected time window

// ---------------- stats ----------------
async function loadStats() {
  const s = await api(`/api/stats?${win()}`);
  $("#heroAlerts").textContent = compact(s.openAlerts);
  $("#heroCritical").textContent = s.blockedEgress;
  $("#heroUsers").textContent = s.usersAtRisk;
  $("#tEvents").textContent = compact(s.events);
  $("#tShadow").textContent = compact(s.shadowApps);
  $("#tLocal").textContent = compact(s.highStream);
  $("#tEgress").textContent = compact(s.blockedEgress);
  $("#policyPill").textContent = "policy v" + (s.policyVersion ?? "–");
  modelPill($("#llmPill"), "Risk AI", s.llm, "rules only");
  configBanner(s.configError);
}

// ---------------- chart (stacked columns) ----------------
async function loadChart() {
  const buckets = state.hours === 6 ? 12 : 24;
  state.chartData = await api(`/api/timeseries?hours=${state.hours}&buckets=${buckets}`);
  renderChart();
  renderChartTable();
}

function niceCeil(x) {
  if (x <= 5) return 5;
  const p = Math.pow(10, Math.floor(Math.log10(x)));
  for (const m of [1, 2, 2.5, 5, 10]) if (p * m >= x) return p * m;
  return p * 10;
}

function renderChart() {
  const d = state.chartData; if (!d) return;
  const wrap = $("#chartWrap");
  const W = Math.max(320, wrap.clientWidth), H = 268;
  const m = { l: 34, r: 12, t: 12, b: 24 };
  const plotW = W - m.l - m.r, plotH = H - m.t - m.b;
  const n = d.labels.length;
  const totals = d.labels.map((_, i) => SERIES.reduce((a, s) => a + d.series[s.key][i], 0));
  const yMax = niceCeil(Math.max(5, ...totals));
  const x = (i) => m.l + (i + 0.5) * (plotW / n);
  const y = (v) => m.t + plotH - (v / yMax) * plotH;
  const band = plotW / n, bw = Math.min(band - 4, 22);

  const svg = $("#chart");
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svg.setAttribute("width", W); svg.setAttribute("height", H);
  svg.setAttribute("preserveAspectRatio", "xMidYMid meet");
  svg.replaceChildren();
  const grid = cssvar("--grid"), base = cssvar("--baseline"), muted = cssvar("--muted"), surface = cssvar("--surface");
  const colors = Object.fromEntries(SERIES.map((s) => [s.key, cssvar(s.varc)]));

  // y gridlines + labels
  const ticks = 4;
  for (let t = 0; t <= ticks; t++) {
    const v = (yMax / ticks) * t, yy = y(v);
    svg.append(svgEl("line", { x1: m.l, x2: W - m.r, y1: yy, y2: yy, stroke: t === 0 ? base : grid, "stroke-width": 1 }));
    svg.append(Object.assign(svgEl("text", { x: m.l - 6, y: yy + 3, "text-anchor": "end", fill: muted, "font-size": 10.5 }), { textContent: compact(Math.round(v)) }));
  }
  // x labels (every few buckets)
  const step = Math.ceil(n / 8);
  for (let i = 0; i < n; i += step) {
    svg.append(Object.assign(svgEl("text", { x: x(i), y: H - 7, "text-anchor": "middle", fill: muted, "font-size": 10.5 }),
      { textContent: hhmm(new Date(d.labels[i])) }));
  }

  // columns (stacked, 2px surface gap, rounded top on the top-most segment)
  for (let i = 0; i < n; i++) {
    let acc = 0;
    const segs = SERIES.map((s) => ({ key: s.key, v: d.series[s.key][i] })).filter((s) => s.v > 0);
    segs.forEach((s, idx) => {
      const y0 = y(acc), y1 = y(acc + s.v);
      acc += s.v;
      const top = idx === segs.length - 1;
      const h = Math.max(1, y0 - y1 - 2);               // 2px surface gap above
      const xx = x(i) - bw / 2;
      if (top && h > 4) {
        svg.append(svgEl("path", { d: roundTopRect(xx, y1, bw, h, 3), fill: colors[s.key] }));
      } else {
        svg.append(svgEl("rect", { x: xx, y: y1, width: bw, height: h, fill: colors[s.key] }));
      }
    });
    // hit target: full-height transparent column
    const hit = svgEl("rect", { x: m.l + i * band, y: m.t, width: band, height: plotH, fill: "transparent", style: "cursor:pointer" });
    hit.addEventListener("pointermove", (e) => showChartTip(e, i));
    hit.addEventListener("pointerenter", () => highlightCol(i, true));
    hit.addEventListener("pointerleave", () => { highlightCol(i, false); $("#chartTip").style.opacity = 0; });
    svg.append(hit);
  }
  // highlight overlay
  const hl = svgEl("rect", { id: "colHL", x: 0, y: m.t, width: band, height: plotH, fill: cssvar("--amber-soft"), opacity: 0, "pointer-events": "none", rx: 4 });
  svg.append(hl);

  // legend
  const lg = $("#chartLegend"); lg.replaceChildren();
  for (const s of SERIES) {
    lg.append(el("span", { class: "item" }, [
      Object.assign(document.createElement("span"), { className: "swatch", style: `background:${colors[s.key]}` }),
      document.createTextNode(s.label),
    ]));
  }
  state._chart = { x, y, band, m, n, colors };
}

function roundTopRect(x, y, w, h, r) {
  r = Math.min(r, w / 2, h);
  return `M${x},${y + h} L${x},${y + r} Q${x},${y} ${x + r},${y} L${x + w - r},${y} Q${x + w},${y} ${x + w},${y + r} L${x + w},${y + h} Z`;
}
function highlightCol(i, on) {
  const c = state._chart; if (!c) return;
  const hl = $("#colHL"); if (!hl) return;
  hl.setAttribute("x", c.m.l + i * c.band);
  hl.setAttribute("opacity", on ? 1 : 0);
}
function showChartTip(e, i) {
  const d = state.chartData, c = state._chart; if (!d || !c) return;
  const tip = $("#chartTip");
  const t0 = new Date(d.labels[i]);
  const rows = SERIES.map((s) => `<div class="tt-row"><span class="k"><span class="key-line" style="background:${c.colors[s.key]}"></span>${s.label}</span><span class="v">${d.series[s.key][i]}</span></div>`);
  const total = SERIES.reduce((a, s) => a + d.series[s.key][i], 0);
  tip.innerHTML = `<div class="tt-title"></div>${rows.join("")}<div class="tt-row" style="border-top:1px solid var(--border);margin-top:4px;padding-top:4px"><span class="k">Total</span><span class="v">${total}</span></div>`;
  tip.querySelector(".tt-title").textContent = hhmm(t0) + " · " + Math.round(state.hours === 6 ? 30 : 60) + " min";
  tip.style.opacity = 1;
  const wrap = $("#chartWrap").getBoundingClientRect();
  let px = c.x(i) + 14; if (px + 170 > wrap.width) px = c.x(i) - 170;
  tip.style.left = Math.max(4, px) + "px";
  tip.style.top = Math.max(4, e.clientY - wrap.top - 10) + "px";
}

function renderChartTable() {
  const d = state.chartData; if (!d) return;
  const t = el("table");
  t.append(el("thead", {}, el("tr", {}, [
    el("th", { text: "Time" }), ...SERIES.map((s) => el("th", { class: "num", text: s.label })), el("th", { class: "num", text: "Total" }),
  ])));
  const tb = el("tbody");
  d.labels.forEach((lab, i) => {
    const total = SERIES.reduce((a, s) => a + d.series[s.key][i], 0);
    tb.append(el("tr", {}, [
      el("td", { text: hhmm(new Date(lab)) }),
      ...SERIES.map((s) => el("td", { class: "num", text: String(d.series[s.key][i]) })),
      el("td", { class: "num", text: String(total) }),
    ]));
  });
  t.append(tb);
  $("#chartTable").replaceChildren(t);
}

// ---------------- tables ----------------
async function loadApps() {
  const apps = await api(`/api/apps?${win()}`);
  const tb = $("#appTable tbody"); tb.replaceChildren();
  $("#appCount").textContent = `${apps.length} seen`;
  if (!apps.length) { tb.append(el("tr", {}, el("td", { colspan: 6, class: "empty", text: "No apps yet." }))); return; }
  for (const a of apps) {
    tb.append(el("tr", {}, [
      el("td", {}, el("span", { class: "kindtag", text: a.name })),
      el("td", {}, el("span", { class: "tag cat", text: a.category || "—" })),
      el("td", {}, [a.sanctioned ? el("span", { class: "tag ok", text: "Sanctioned" }) : el("span", { class: "tag shadow", text: "Shadow" }),
        a.proxy ? el("span", { class: "tag " + (a.proxy === "blocked" ? "blocked" : "inspected"),
          title: a.proxy === "blocked" ? "The proxy refuses it" : "The proxy checks every request to it", text: a.proxy }) : ""]),
      el("td", { class: "num" }, el("span", { class: "risk-cell" }, [
        el("span", { class: "meter" }, el("span", { style: `width:${a.risk}%;background:${riskColor(a.risk)}` })),
        el("span", { class: "rv", text: String(a.risk) })])),
      el("td", { class: "num", text: compact(a.event_count) }),
      el("td", { class: "muted", text: ago(a.last_seen) + " ago" }),
    ]));
  }
  filterLists();
}

// Search also narrows the feed, inventory and users lists (events filter their own data in loadEvents).
function filterLists() {
  const q = state.search.toLowerCase();
  for (const r of document.querySelectorAll("#feed .feed-item, #appTable tbody tr, #userTable tbody tr"))
    r.style.display = !q || r.textContent.toLowerCase().includes(q) ? "" : "none";
}

function riskColor(v) { return v >= 70 ? cssvar("--critical") : v >= 40 ? cssvar("--serious") : cssvar("--muted"); }
async function loadUsers() {
  const users = await api(`/api/users?${win()}`);
  const tb = $("#userTable tbody"); tb.replaceChildren();
  if (!users.length) { tb.append(el("tr", {}, el("td", { colspan: 6, class: "empty", text: "No activity yet." }))); return; }
  for (const u of users) {
    const meter = el("span", { class: "meter" }, el("span", { style: `width:${Math.min(100, u.risk)}%;background:${riskColor(u.risk)}` }));
    tb.append(el("tr", {}, [
      el("td", {}, el("span", { class: "user-cell" }, [el("span", { class: "avatar", text: u.user.slice(0, 2).toUpperCase() }), document.createTextNode(u.user)])),
      el("td", { class: "muted", text: u.team || "—" }),
      el("td", {}, el("span", { class: "risk-cell" }, [meter, el("span", { class: "rv", text: String(Math.round(u.risk)) })])),
      el("td", { class: "num", text: String(u.alerts) }),
      el("td", { class: "num", text: String(u.events) }),
      el("td", { class: "muted", text: ago(u.last_seen) + " ago" }),
    ]));
  }
  filterLists();
}

async function loadEvents() {
  const evs = await api(`/api/events?limit=120&${win()}`);
  const q = state.search.toLowerCase();
  const rows = evs.filter((e) => !q || [e.user, e.host, e.app, e.kind, e.action].some((f) => (f || "").toLowerCase().includes(q)));
  const tb = $("#eventTable tbody"); tb.replaceChildren();
  $("#eventCount").textContent = `${rows.length} shown`;
  if (!rows.length) { tb.append(el("tr", {}, el("td", { colspan: 7, class: "empty", text: "No matching events." }))); return; }
  for (const e of rows.slice(0, 100)) {
    const action = el("span", {}, el("span", { class: "tag", style: `color:${cssvar(ACTION_COLOR[e.action] || "--muted")}`, text: e.action }));
    tb.append(el("tr", {}, [
      el("td", { class: "muted", text: hhmm(new Date(e.ts)) }),
      el("td", {}, el("span", { class: "kindtag", text: e.kind })),
      el("td", { text: e.user }),
      el("td", { class: "muted", text: e.host }),
      el("td", {}, el("span", { class: "kindtag", text: e.app || "—" })),
      el("td", {}, action),
      el("td", { class: "num", text: e.score ? Number(e.score).toFixed(2) : "—" }),
    ]));
  }
}

// ---------------- live feed (SSE) ----------------
function addFeedItem(a, flash = true) {
  const feed = $("#feed");
  if (feed.firstElementChild?.classList.contains("empty")) feed.replaceChildren();
  const item = el("div", { class: "feed-item" + (flash ? " flash" : "") }, [
    el("span", { class: "sev " + a.severity }, [sevIcon(a.severity), document.createTextNode(a.severity)]),
    el("div", { class: "msg" }, [
      el("div", { class: "reason" }, [document.createTextNode(a.reason || a.action), el("span", { class: "action-tag", text: a.action })]),
      el("div", { class: "meta" }, [
        el("b", { text: a.user || "?" }), document.createTextNode(a.team ? ` (${a.team})` : ""),
        document.createTextNode(a.app ? " · " + a.app : ""),
      ]),
    ]),
    el("span", { class: "when", "data-ts": a.ts, text: ago(a.ts) + " ago" }),
  ]);
  feed.prepend(item);
  while (feed.children.length > 60) feed.lastElementChild.remove();
  filterLists();
}

async function loadFeed() {
  const alerts = await api(`/api/alerts?limit=40&${win()}`);
  $("#feed").replaceChildren();
  $("#feedCount").textContent = alerts.length + " recent";
  if (!alerts.length) { $("#feed").append(el("div", { class: "empty", text: `No alerts in the last ${state.hours}h.` })); return; }
  for (const a of alerts.slice().reverse()) addFeedItem(a, false);
}

let refreshTimer = null;
function scheduleRefresh() {
  clearTimeout(refreshTimer);
  refreshTimer = setTimeout(() => { loadStats(); loadChart(); loadApps(); loadUsers(); loadEvents(); }, 900);
}

function connectStream() {
  const es = new EventSource("/api/stream");
  const setLive = (on) => {
    const p = $("#livePill");
    p.className = "pill " + (on ? "live" : "offline");
    $("#liveText").textContent = on ? "live" : "reconnecting…";
  };
  es.addEventListener("hello", () => setLive(true));
  es.addEventListener("alert", (e) => { addFeedItem(JSON.parse(e.data)); const h = $("#heroAlerts"); h.textContent = compact((parseInt(h.textContent.replace(/\D/g,""))||0) + 1); scheduleRefresh(); });
  es.addEventListener("event", () => scheduleRefresh());
  es.onerror = () => setLive(false);
}

// ---------------- controls ----------------
function wire() {
  $("#rangeSeg").addEventListener("click", (e) => {
    const b = e.target.closest("button"); if (!b) return;
    [...e.currentTarget.children].forEach((x) => x.setAttribute("aria-pressed", x === b));
    state.hours = +b.dataset.hours; loadAll();
  });
  const chartBtn = $("#chartViewChart"), tableBtn = $("#chartViewTable");
  chartBtn.addEventListener("click", () => { chartBtn.setAttribute("aria-pressed", "true"); tableBtn.setAttribute("aria-pressed", "false"); $("#chartWrap").classList.remove("hidden"); $("#chartLegend").classList.remove("hidden"); $("#chartTable").classList.add("hidden"); });
  tableBtn.addEventListener("click", () => { tableBtn.setAttribute("aria-pressed", "true"); chartBtn.setAttribute("aria-pressed", "false"); $("#chartWrap").classList.add("hidden"); $("#chartLegend").classList.add("hidden"); $("#chartTable").classList.remove("hidden"); });

  let st; $("#eventSearch").addEventListener("input", (e) => { clearTimeout(st); st = setTimeout(() => { state.search = e.target.value; loadEvents(); filterLists(); }, 200); });

  initTheme(renderChart);

  let rt; addEventListener("resize", () => { clearTimeout(rt); rt = setTimeout(renderChart, 150); });
}

// ---------------- boot ----------------
function loadAll() {
  for (const w of document.querySelectorAll(".win")) w.textContent = state.hours + "h";
  return Promise.all([loadStats(), loadChart(), loadApps(), loadUsers(), loadEvents(), loadFeed()])
    .then(() => { $("#updated").textContent = "updated " + hhmm(new Date()); });
}

async function boot() {
  await initUser();
  wire();
  await loadAll();
  connectStream();
  setInterval(() => {
    loadStats(); loadChart(); loadApps(); loadUsers(); loadEvents();
    const since = Date.now() - state.hours * 3600_000;
    for (const w of document.querySelectorAll("#feed .when[data-ts]")) {
      if (Date.parse(w.dataset.ts) < since) w.closest(".feed-item").remove();   // aged out of the window
      else w.textContent = ago(w.dataset.ts) + " ago";
    }
    $("#updated").textContent = "updated " + hhmm(new Date());
  }, 15000);
}
boot();
