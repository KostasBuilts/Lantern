// Lantern backend: collector (/ingest), read APIs, SSE, AI gateway, dashboard.
// Every route needs sign-in except /health, the login page and static assets:
// a session cookie for people, an API key for the gateway from code, the ingest token for sensors.
import express from "express";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { loadConfig, watchConfig, onConfigReload, config } from "./config.js";
import { initDb, prepare, purgeOld } from "./db.js";
import { seedDemo } from "./demo.js";
import { llmEnabled, assess } from "./risk.js";
import { ingest } from "./ingest.js";
import { api } from "./routes.js";
import { gateway, warmUpstream } from "./gateway.js";
import { auth, authenticate, requireRole, requireIngestToken, guardPage, ensureAdmin, ingestToken, pruneFailures } from "./auth.js";
import { accounts } from "./accounts.js";
import { settings } from "./settings.js";
import { syncProxyLists } from "./proxy-lists.js";
import { proxyApi, startIcap, startProxyLog } from "./proxy.js";

const here = dirname(fileURLToPath(import.meta.url));
const PORT = process.env.PORT || 8080;

try { loadConfig(); }
catch (e) { console.error(`[config] Lantern can't start: ${e.message}`); process.exit(1); }
initDb();
prepare();
await ensureAdmin();
ingestToken();
await seedDemo();
syncProxyLists();                                  // what Squid blocks and inspects, from the policy
onConfigReload(syncProxyLists);
// Load the model now (and retry while it is still downloading) so the first real prompt is fast.
const warmUp = () => assess("warm-up").then((r) => (r ? console.log("[llm] model ready") : setTimeout(warmUp, 30_000)));
if (llmEnabled()) warmUp();
warmUpstream();
watchConfig(() => {});
const housekeeping = () => { purgeOld(config.policy.retention_days); pruneFailures(); };
housekeeping();
setInterval(housekeeping, 3600_000).unref();

const app = express();
app.disable("x-powered-by");
// Behind a reverse proxy (TLS), set LANTERN_TRUST_PROXY (e.g. 1) so client addresses and HTTPS are seen correctly.
if (process.env.LANTERN_TRUST_PROXY) app.set("trust proxy", /^\d+$/.test(process.env.LANTERN_TRUST_PROXY) ? +process.env.LANTERN_TRUST_PROXY : process.env.LANTERN_TRUST_PROXY);

app.use((_req, res, next) => {
  res.set({
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
      "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin",
  });
  next();
});
app.get("/health", (_req, res) => res.json({ ok: true, ts: new Date().toISOString() }));

// body parsers: NDJSON text for /ingest, JSON elsewhere
app.use("/ingest", requireIngestToken, express.text({ type: "*/*", limit: "8mb" }), (req, _res, next) => {
  // allow a JSON array/object too
  if (typeof req.body === "string" && req.body.trim().startsWith("[")) {
    try { req.body = JSON.parse(req.body); } catch {}
  }
  next();
}, ingest);

app.use(express.json({ limit: "4mb" }));
app.use(authenticate);
app.use("/auth", auth);
app.use("/api/settings", settings);
app.use("/api/proxy", proxyApi);
app.use("/api", accounts);
app.use("/api", api);
app.use("/gateway", requireRole("user"), gateway);

// dashboard (static); the pages themselves need sign-in, their scripts and styles don't
app.use(guardPage);
app.use("/", express.static(join(here, "..", "public")));

app.use((err, _req, res, _next) => {
  const status = err.status || err.statusCode || 500;
  if (status >= 500) console.error("[error]", err.stack || err.message);
  res.status(status).json({ error: status >= 500 ? "Internal error" : err.message });
});

app.listen(PORT, () => {
  console.log(`Lantern backend on http://localhost:${PORT}`);
  console.log(`  dashboard   http://localhost:${PORT}/            (sign in; analysts and admins)`);
  console.log(`  gateway     http://localhost:${PORT}/gateway.html  (API: /gateway/v1/chat/completions, with an API key)`);
  console.log(`  ingest      POST http://localhost:${PORT}/ingest   (NDJSON, Authorization: Bearer <ingest token>)`);
  startIcap();
  startProxyLog();
  console.log(`  risk LLM    ${llmEnabled() ? `${process.env.LLM_MODEL || "qwen2.5:3b"} at ${process.env.LLM_BASE_URL}` : "off (rules only); set LLM_BASE_URL"}`);
});
