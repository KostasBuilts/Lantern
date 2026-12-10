# Lantern: Shadow AI & data protection

Employees paste code, contracts and client data into public AI tools every day, and IT usually doesn't know.
Lantern **finds the AI tools in use**, **catches sensitive data before it reaches an AI service**, and
**enforces a policy (allow, warn, redact or block)** with a small **local LLM** that judges each prompt's risk
and explains its decision. All employee web traffic goes through a **Squid egress proxy** that Lantern drives:
it **refuses AI services the policy blocks before anything is sent**, blocks an unknown AI service as soon as its
traffic pattern gives it away, and can **check every request to an allowed AI service inline**, removing sensitive
values before they leave. A passive sensor spots AI use, including AI services that no blocklist knows about.

Everything is behind sign-in: people use a password, programs use a personal API key, and the network sensor
uses its own token. Admins change the policy on a **Policy page** instead of editing YAML.
Before deploying, read [Before you deploy](#before-you-deploy) and [Limitations](#limitations).

## Run it

```sh
git clone <this repo> && cd Lantern
docker compose up --build
```

Open **http://localhost:8080** and sign in. On the first start Lantern creates an **`admin`** account with a temporary
password, printed in the log:

```sh
docker compose logs backend | grep "temporary password"
```

You choose your own password at the first sign-in. To set the first password yourself instead, put
`LANTERN_ADMIN_PASSWORD=...` in `.env` before the first start. Then add people on the **Users** page.

Employees' browsers (or a PAC/WPAD file, or group policy) point to the proxy at
**`<host>:3128`**. The first start downloads two local models in the background: the risk model (qwen2.5 3B, about 2 GB)
and a smaller chat model that answers through the gateway (qwen2.5 1.5B, about 1 GB). Until the download finishes,
decisions use the rules alone, and the dashboard works straight away with synthetic demo data.
The **AI Gateway** page is at **http://localhost:8080/gateway.html**. The **Risk AI** pill in the top bar shows whether
the GenAI risk model is answering (green) or decisions are falling back to the rules alone (red).

| Optional setting (`.env`, see `.env.example`) | |
|---|---|
| `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY` | Use the OpenAI API (or any OpenAI-compatible API) for risk decisions instead of the local model |
| `LANTERN_UPSTREAM`, `LANTERN_UPSTREAM_KEY`, `LANTERN_UPSTREAM_MODEL` | The model that answers through the gateway. Default: the local chat model. Point it at OpenAI for fast answers in a live demo |
| `LANTERN_DEMO=0` | Start with an empty database |
| `LANTERN_ADMIN_USER`, `LANTERN_ADMIN_PASSWORD` | The first admin account (default user `admin`, temporary password in the log) |
| `LANTERN_COOKIE_SECURE=1`, `LANTERN_TRUST_PROXY=1` | When people reach Lantern over HTTPS through a reverse proxy |
| `LANTERN_SESSION_HOURS` | How long a sign-in lasts (default 12) |
| `LANTERN_PUBLIC_URL` | The address people use to open Lantern; the proxy's *blocked* page and block messages link to its AI Gateway |

Keys go only in `.env`, which is git-ignored.

## A 3-minute demo

1. Open the **AI Gateway** page (top bar): a chat that goes through Lantern, as the signed-in user. Pick an example (*Client IBAN*, *Client contract*,
   *API key*, *Prompt injection*) and a model, or type a name: *Γράψε email στον Γιώργο Παπαδόπουλο* becomes *Γράψε email στον [PERSON-1]*. While you type, a quick check shows what the rules found. Press *Send*:
   you see the action, the risk score and the LLM's explanation, plus exactly what was sent on to the model. For example,
   the IBAN is replaced by `[IBAN-1]`. Allowed messages get a real answer, streamed from the model.
2. Switch the model to one marked *not approved* and send the same prompt: the risk goes up and the action becomes stricter.
3. **Stop a known AI tool at the proxy.** Keep the dashboard (**http://localhost:8080**) open. In a terminal on the
   machine that runs Docker, send a request through the proxy, the way an employee's browser would:
   ```sh
   curl -sS -o /dev/null -x http://localhost:3128 https://chatgpt.com
   ```
   It prints `CONNECT tunnel failed, response 302`: the proxy refused the connection (chat websites are blocked by the
   default policy) and nothing was sent, not even the start of a TLS connection. A browser would be sent to Lantern's
   *This AI service is blocked* page. Within a second, **Live alerts** shows *Blocked at the proxy: chatgpt.com*.
4. **Detect an AI service that no list knows, by its traffic alone.** `docker compose up` also started `fake-llm`, a small
   HTTPS server ([`scripts/fake_llm.py`](scripts/fake_llm.py)) that streams its reply token by token, as chat AIs do.
   It is not on any list of AI domains. Send it a prompt through the proxy:
   ```sh
   curl -sSk -x http://localhost:3128 https://fake-llm:8443 -d '{"prompt": "Summarise our Q3 sales numbers"}'
   ```
   You should see 80 lines like `data: {"token": "word0 "}` arrive over about 3 seconds. About 2 seconds after the
   last one, **Live alerts** shows *LLM streaming pattern to fake-llm (score 1.00) (now blocked at the proxy until an
   analyst releases it)*, and `fake-llm` appears in the **AI app inventory** as an unknown AI, tagged *blocked*.
   The traffic is encrypted end to end: the sensor never sees the words, only the rhythm of the packets (a request,
   then many small packets at a steady pace). **Run the same command again**: now it prints
   `CONNECT tunnel failed, response 302`. The service is quarantined; release it on the **Policy** page under
   *Services blocked or allowed one by one*.
   (`-x` sends the request through the proxy, `-k` accepts the fake server's self-signed certificate, `-sS` hides the
   progress bar but still shows errors.)

   | If you see | It means | Fix |
   |---|---|---|
   | `CONNECT tunnel failed, response 503` | The proxy can't reach `fake-llm` | `docker compose up -d fake-llm`, then `docker compose logs fake-llm` should say `fake LLM on port 8443` |
   | `CONNECT tunnel failed, response 302` the first time | `fake-llm` is already quarantined from an earlier run | Policy page → *Services blocked or allowed one by one* → **Forget** |
   | `CONNECT tunnel failed, response 403` | The proxy refused your address: it only serves private networks | Run curl on the machine that runs Docker, with `localhost` as above |
   | `Failed to connect to localhost port 3128` | The proxy isn't running | `docker compose up -d squid sensor` |
   | No new alert when you run it again | One alert per user, app and reason every 5 minutes (`dedup_window_seconds` in `config/policy.yaml`) | Each run still appears under **Recent events** |

5. The live feed, chart, AI tool inventory (with risk ratings) and per-user risk update as you go.
6. **Change the policy without YAML.** Open **Policy**, add `Contoso` under *Client names*, and type
   *Email Contoso about the renewal* in **Try a prompt**: the client name is removed before anything is saved.
   Press **Save changes**: the new version is in force at once, and **Change history** shows who changed what.

## Main features

| Challenge goal | How Lantern does it |
|---|---|
| **Discover AI tools in use, approved or not** | All employee traffic goes through a **Squid proxy**. A passive sensor (C++) in the proxy's network reads each `CONNECT` destination and recognises the *prompt → streamed reply* traffic pattern of LLMs, even to unknown servers and without decrypting anything. Everything goes into an **AI tool inventory with risk ratings**. |
| **Detect sensitive data before it reaches an AI service** | An OpenAI-compatible **AI gateway**. Checksum-validated detectors find IBANs, cards (Luhn), Greek AMKA and AFM, API keys and private keys; pattern detectors find phone numbers, emails, street addresses, company names and **people's names** in Greek, Greeklish and English (see [Name redaction](#name-redaction)), plus the client and project names an admin lists. A **local LLM** classifies the context (client data, confidential, personal data, source code, credentials, prompt injection). |
| **Enforce a policy: allow, warn, redact, block** | Risk 0–100, then an action, using thresholds in [`config/policy.yaml`](config/policy.yaml). Redact removes the detected values and forwards the prompt; block stops it at the gateway. Every decision includes an explanation for the user and the analyst. |
| **Stop it before it leaves** | Lantern drives the proxy. Blocked kinds of AI service are refused before the TLS connection starts. A service found only by its traffic pattern is blocked for everyone from then on (quarantine). Allowed services can be **inspected**: the proxy decrypts only them, and Lantern checks each request inline (ICAP), removing names, IDs and keys or stopping the request. Works for browsers, command-line tools and apps alike. See [At the proxy](#at-the-proxy-block-quarantine-inspect). |
| **Bonus: prompt injection** | Rule patterns plus the LLM's own `prompt_injection` category, both blocked. |
| **Risk & policy model** | A **Policy page** edits thresholds, approved models, names to protect, risk scores and AI domains, validates every value, lets you try a prompt before saving, and keeps a change history. It writes plain YAML (keeping its comments), so hand edits still work. A synthetic employee directory maps IP addresses and users to teams. |
| **Access control** | Sign-in for every page and API, with three roles (user, analyst, admin), personal API keys for the gateway, a token for the sensor, and an activity log. See [Sign-in and roles](#sign-in-and-roles). |

## Architecture

```mermaid
flowchart LR
  B[Employee browsers] -->|all web traffic| Q
  subgraph proxy[Egress proxy]
    Q[Squid :3128<br/>blocks and inspects as Lantern says] -->|HTTPS tunnels| N[Internet / AI services]
    S[net_sensor<br/>C++ / libpcap<br/>CONNECT target, stream pattern]
  end
  U[Employee or app] -->|OpenAI API call| G
  subgraph backend[backend · Node.js]
    G[AI gateway<br/>detectors + policy] -->|redacted text only| R[risk.js]
    R -->|classify| L[(Ollama<br/>qwen2.5 3B)]
    I[/ingest/] --> E[engine<br/>teams, risk, alerts, inventory]
    G --> E
    E --> D[(SQLite)]
    D --> A[read APIs + live updates]
  end
  S -->|NDJSON events| I
  Q -->|ICAP: each request to an inspected service| G
  E -->|block and inspect lists, quarantine| Q
  G -->|allowed / redacted| M[Approved model]
  A --> W[Dashboard]
```

| Part | Path |
|---|---|
| Egress proxy: Squid 6 with TLS support (Debian `squid-openssl`), its inspection certificate and list reloading | `proxy/`, `config/squid.conf` |
| The proxy's lists, quarantine, inline inspection (ICAP), refusal log | `backend/proxy-lists.js`, `backend/proxy.js` |
| Network sensor: C++17, libpcap, OpenSSL, JA4 fingerprints; shares the proxy's network namespace | `net_sensor/` |
| Backend: Node 22, Express, built-in SQLite, live updates over Server-Sent Events (SSE) | `backend/` |
| Risk decision + LLM client | `backend/risk.js` |
| Detectors, name lists | `backend/detectors.js`, `backend/names.js` |
| Gateway enforcement | `backend/gateway.js` |
| Sign-in, sessions, API keys, accounts | `backend/auth.js`, `backend/accounts.js`, `backend/admin.js` (command line) |
| Policy page API, validation | `backend/settings.js`, `backend/validate.js` |
| Dashboard: plain HTML/JS, no build step, light and dark themes, works on narrow screens; the time window applies to every panel | `public/index.html`, `app.js` |
| AI Gateway page: chat through the gateway with streamed answers, a quick check while typing, the policy in plain words, your own recent decisions, your API keys, and a code snippet for any OpenAI-compatible tool (`/gateway/v1`, including `/v1/models`) | `public/gateway.html`, `gateway.js` |
| Policy, Users and sign-in pages | `public/policy.*`, `public/users.*`, `public/login.*` |
| Policy, AI domains, directory, proxy | `config/` |

### How a prompt is decided

1. The detectors find values (IBAN, AMKA, keys, names and so on) and the **rule risk** comes from `data_risk`.
   They scan the whole conversation, and every message sent on is redacted the same way: a name mentioned in
   the first message is also removed from the fifth.
2. The prompt is **redacted first**, so the LLM only ever sees `[IBAN-1]`-style tags, never raw values.
3. The LLM **picks a category** and does not pick a number: small models classify far more reliably than they score. The category becomes a risk score through `llm_category_risk`.
4. **Final risk = max(rule risk, LLM risk)**, plus a bonus if the model isn't approved. The LLM can raise the risk but never lower it, so a crafted prompt can't talk its way past a detected API key.
5. The risk maps to an action through `risk_actions`. If the LLM is down, the rules still decide.

### Detection at the proxy

Employees must use the Squid proxy. Except for the services you choose to inspect, Squid does **no TLS interception**:
each HTTPS request is a `CONNECT host:443` tunnel, so the content stays encrypted end to end. The sensor shares Squid's network and watches every employee ↔ proxy
connection. It takes the destination from the `CONNECT` request, falling back to the TLS site name (SNI), and spots LLM use **by behaviour**: a client request followed
by a burst of small, regularly spaced server records (one per token) is scored per reply. That catches
self-hosted or unknown AI endpoints that no domain list contains. It also flags large uploads to AI services.
The same sensor can also run on a network tap or mirror port (`-i IFACE`), where it additionally reads DNS and QUIC.

## At the proxy: block, quarantine, inspect

Seeing AI traffic on the network is often too late: by the time a reply streams back, the prompt has left.
So the proxy acts *before* anything is sent. On the **Policy** page, under **At the proxy**, each kind of AI service gets
one of three choices:

| Choice | What happens | Needs |
|---|---|---|
| **Block** | The proxy refuses the connection: nothing is sent, not even the TLS handshake. Browsers land on Lantern's *This AI service is blocked* page, which points to the AI Gateway. | Nothing |
| **Inspect** | The proxy decrypts traffic to that service only. Lantern checks every request inline before it is sent on: harmless requests pass, names, IBANs and other values are replaced by tags, and requests with keys, card numbers or prompt injection are stopped with an explanation. Files Lantern can't read are stopped (or allowed, as set). | Devices must trust the Lantern certificate (below) |
| **Allow** | Only reported, as before. | Nothing |

- **Quarantine.** A service found only by its traffic pattern (an AI no list knows) is blocked for everyone as soon as
  it is seen. Its first conversation can't be stopped, because it is recognised by its reply; every later one is.
  Analysts release it, or block any other host by hand, under *Services blocked or allowed one by one*.
- **Monitor mode** reports what would be blocked or changed, without doing it. Use it for a trial before enforcing.
- **It covers everything that uses the proxy**: every browser, command-line tools such as `curl` and Python scripts,
  and desktop apps. Nothing to install on the devices, apart from the certificate if you use *Inspect*.
- **If Lantern is down**, the proxy keeps enforcing the last lists it received, and requests to inspected services fail
  instead of going out unchecked.
- Changes apply within about two seconds of saving. Blocked attempts appear on the dashboard (*Blocked at the proxy*),
  and inspected requests appear as prompts from the proxy, with the decision and a redacted preview.

**The inspection certificate.** On first start the proxy creates its own certificate authority. Download the public
certificate on the Policy page (or `docker compose exec backend cat /proxy-ca/lantern-ca.crt`) and install it as a
trusted root on company devices with your device management (Intune, Jamf, Group Policy), **before** setting any
service to *Inspect*: devices without it see certificate errors on inspected services. The private key never leaves the
proxy's own volume. Apps that pin their certificates (some mobile and desktop apps) don't work through inspection;
block their services or allow them instead.

**Before you inspect.** Decrypting employees' traffic to AI services is monitoring of their communications. In the EU
(and Greece) that needs a data-protection impact assessment and clear notice to employees, and may need the works
council or staff representatives. Inspect only the services you have decided to allow, and keep the retention period short.

## Sign-in and roles

| Role | Can |
|---|---|
| `user` | Use the AI Gateway page, see their own recent prompts, create API keys for their own scripts |
| `analyst` | + the dashboard, acknowledge alerts, see the policy and try prompts against it |
| `admin` | + change the policy, add people, change roles, reset passwords, see the activity log |

- **People** sign in with a password (at least 10 characters). New accounts get a temporary password that must be
  changed at the first sign-in. After 10 failed sign-ins from one address, that address waits 15 minutes.
- **Programs** call the gateway with a personal API key (`Authorization: Bearer lk_...`), made on the AI Gateway page.
  The gateway records the key's owner as the user; the request can't name someone else.
- **The network sensor** sends events with an ingest token. The backend creates it on first start, in a volume it
  shares with the sensor, so `docker compose up` needs no setup. For a sensor on another machine, copy the token:
  `docker compose exec backend cat /secrets/ingest.token`, and start the sensor with `INGEST_TOKEN=<token>`.
- Locked out? `docker compose exec backend npm run admin -- reset-password admin` prints a new temporary password
  (`npm run admin` lists the other commands).
- Only hashes of passwords (scrypt), session tokens and API keys are stored. Cookies are `HttpOnly` and `SameSite=Strict`.
  Pages are served with a strict Content Security Policy.

## Changing the policy

Use the **Policy** page (admins can save; analysts can look and try prompts). Every value is checked before it is saved:
for example, the thresholds must go up (warn below redact below block), and a domain must look like `chat.example.com`
(pasting a full web address is fine). **Try a prompt** shows what a prompt would get with your unsaved changes.
Saving writes `config/policy.yaml` and `config/indicators.yaml` and applies them at once. The policy version goes up,
and the change is listed in **Change history** with who made it.

You can still edit the YAML files by hand. If an edit has a mistake (for example wrong indentation), Lantern keeps
using the last good version, and the dashboard and the Policy page show the file, the line and what to fix.

The backend must be able to write the `config` folder. On Linux, if the Policy page says it can't, run
`sudo chown -R 1000:1000 config` (the backend runs as user id 1000).

## Name redaction

Names have no checksum, so Lantern combines several signals:

- **Known first names** in Greek (with their forms: Γιώργος, Γιώργο, Γιώργου), Greeklish and English, followed by
  a surname: *Maria Lopez*, *Γιώργο Παπαδόπουλο*, *george papadopoulos*.
- **Cue words** before a name: *my client …*, *Mr/Ms/Dr …*, *κ. …*, *η πελάτισσα …*, *employee …*.
- **Surname shapes** typical of Greek and other names: *-opoulos*, *-idis*, *-akis*, *-ίδης*, *-wski*, alone or after
  another capitalised word.
- **Later mentions**: once *Maria Georgiou* is found, a later *Georgiou* gets the same tag.
- **Your lists** on the Policy page: client, project and people names that are always removed, and names that never
  are (for example *Albert Einstein*).

`npm test` checks a set of names in all three scripts, and a set of ordinary sentences that must stay untouched.

## Accuracy

`docker compose exec backend npm run eval` runs a labelled set of 24 synthetic prompts through the full decision path:

| Mode | Accuracy | Precision (intervened correctly) | Recall (caught what it should) |
|---|---|---|---|
| Rules only | 100% | 100% | 100% |
| Rules + qwen2.5 1.5B | 86% | 94% | 100% |
| **Rules + qwen2.5 3B** (default) | **100%** | **100%** | **100%** |

## Why small local models?

Lantern uses `qwen2.5:3b` for risk classification and `qwen2.5:1.5b` for gateway responses. We chose them to keep downloads and hardware requirements modest, making local setup easier to reproduce without dedicated GPUs or paid API access. With the default Ollama configuration, classification runs locally.

This is a resource trade-off, not a claim of parity with larger models: smaller models can be less accurate, contextual, and consistent. Lantern combines AI classification with deterministic rules, and can be configured to use larger models or other inference backends when resources allow.

The rules-only row reflects the current detectors (company names, admin-listed client names and confidentiality
markers). The LLM rows were measured before those were added. Re-run `npm run eval` with the model up to refresh them.

`docker compose exec backend npm test` runs the unit and end-to-end tests: name redaction, the decision, policy
validation, and sign-in, roles, API keys and policy saving over HTTP.

## Protecting the data we inspect

- **The data stays in-house:** the LLM runs locally in Docker. Only the not redacted text is ever sent to the answer AI.

- **Synthetic data only:** the demo users, clients and IDs are made up. The IDs are checksum-valid but fictional.

## Limitations

- The proxy must be **mandatory**: the firewall should block direct outbound traffic, including UDP 443 (QUIC), so browsers fall back to the proxy.
- Inspection reads ordinary web requests. Traffic inside WebSocket connections passes uninspected; block services
  that send prompts that way, or allow them.
- The first conversation with an AI service that no list knows can't be stopped: it is recognised by its reply.
- The sensor sees **an IP address, not a person**: the directory maps known IPs to users. Squid proxy authentication would give real usernames.
- Connections from the Docker host itself show Docker's gateway IP; clients on the LAN keep their own IP addresses.
- Chat history lives in the browser tab. Each turn, the rules scan the whole conversation, but the risk LLM judges only the newest message (earlier ones were judged when they were sent).
- Name detection is rule-based: an unusual name with no cue word, no known first name and no typical surname ending
  can still get through. Add such names (for example key clients' contacts) on the Policy page.
- Accounts are local to Lantern; there is no single sign-on (SAML/OIDC) yet.
- On CPU, chat answers take 5–15 s. With `LANTERN_UPSTREAM` pointed at a hosted model they are near-instant.

## Before you deploy

1. Put Lantern behind a reverse proxy with HTTPS, and set `LANTERN_COOKIE_SECURE=1` and `LANTERN_TRUST_PROXY=1`.
2. Sign in as `admin`, choose a strong password, and add people on the **Users** page with the least role they need.
3. Make the proxy mandatory (see the first limitation above) and set `LANTERN_DEMO=0` for an empty start.
   Set `LANTERN_PUBLIC_URL` to the address people use for Lantern, so the *blocked* page and messages point to it.
   Start the proxy in **Monitor** mode for a week, then switch to **Enforce**.
4. Back up the `lantern-data` volume (database) and the `config` folder (policy).
5. Set `retention_days` on the Policy page to what your data-protection rules allow (default 90).

## Running without Docker

```sh
make -C net_sensor && sudo net_sensor/build/net_sensor -c config/indicators.yaml -i eth0 -p 3128 -j   # on the proxy host; needs libpcap-dev libyaml-cpp-dev libssl-dev
cd backend && npm ci && LLM_BASE_URL=http://localhost:11434/v1 npm start                      # Node >= 22.13
```

Without Docker, the database, the first admin password (`initial-admin-password.txt`, deleted once changed) and the
ingest token (`ingest.token`) are written next to the database (`backend/` by default; set `LANTERN_DB` to move them).
Give the sensor the token with `INGEST_TOKEN=$(cat backend/ingest.token)`.
