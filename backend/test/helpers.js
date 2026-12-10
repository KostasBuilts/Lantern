// Start the real backend on a temporary database and config copy, and talk to it like a browser.
import { spawn } from "node:child_process";
import { mkdtempSync, cpSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const backend = join(dirname(fileURLToPath(import.meta.url)), "..");
const freePort = () => 18000 + Math.floor(Math.random() * 20000);

export async function startServer(env = {}) {
  const dir = mkdtempSync(join(tmpdir(), "lantern-test-"));
  cpSync(join(backend, "..", "config"), join(dir, "config"), { recursive: true });
  const ports = { http: freePort(), icap: freePort(), log: freePort() };
  const child = spawn(process.execPath, ["--disable-warning=ExperimentalWarning", "server.js"], { cwd: backend, stdio: ["ignore", "ignore", "inherit"],
    env: { ...process.env, PORT: String(ports.http), LANTERN_ICAP_PORT: String(ports.icap), LANTERN_PROXY_LOG_PORT: String(ports.log),
      LANTERN_DB: join(dir, "lantern.db"), LANTERN_CONFIG_DIR: join(dir, "config"), LANTERN_PROXY_LISTS_DIR: join(dir, "lists"),
      LANTERN_DEMO: "0", LANTERN_ADMIN_PASSWORD: "admin-password-1", LLM_BASE_URL: "", LANTERN_UPSTREAM: "", ...env } });
  const base = `http://127.0.0.1:${ports.http}`;
  for (let i = 0; i < 100; i++) {
    try { if ((await fetch(base + "/health")).ok) break; } catch {}
    await new Promise((r) => setTimeout(r, 100));
    if (i === 99) throw new Error("server did not start");
  }
  await new Promise((r) => setTimeout(r, 150));     // ICAP and log listeners start right after HTTP
  return { base, dir, ports, stop: () => { child.kill(); rmSync(dir, { recursive: true, force: true }); } };
}

// A tiny client that keeps the session cookie.
export function client(base) {
  let cookie = "";
  return async (method, path, body, headers = {}) => {
    const r = await fetch(base + path, { method, redirect: "manual",
      headers: { "content-type": "application/json", ...(cookie ? { cookie } : {}), ...headers },
      body: body === undefined ? undefined : JSON.stringify(body) });
    const set = r.headers.get("set-cookie");
    if (set) cookie = set.split(";")[0];
    const text = await r.text();
    let data; try { data = JSON.parse(text); } catch { data = text; }
    return { status: r.status, data, location: r.headers.get("location") };
  };
}
