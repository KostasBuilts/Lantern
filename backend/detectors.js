// Lantern detector library: checksum-validated IDs, secrets, contact details, addresses,
// company and person names, and admin-defined terms.
// scan(text) -> [Hit]; redact(text) -> { text, mapping }; createRedactor() for a whole conversation.
// Raw values never leave: a Hit carries a mask + hash for logs, not the value.
import { createHash } from "node:crypto";
import { config } from "./config.js";
import { norm, firstName, surnameShape, isCommonSurname, nameKeys, matchesKeys, NOT_SURNAME, PARTICLES } from "./names.js";

function sha16(s) { return createHash("sha256").update(s).digest("hex").slice(0, 16); }
function mask(raw, type) {
  if (["PERSON", "ADDRESS", "ORG", "CLIENT", "PROJECT"].includes(type)) return raw[0] + "***";   // the tail would leak it
  if (type === "EMAIL") return "***@" + raw.split("@")[1];
  return "****" + raw.replace(/\s/g, "").slice(-4);
}

// ---------- checksums ----------
export function luhnOk(digits) {
  let total = 0, alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (d < 0 || d > 9) return false;
    if (alt) { d *= 2; if (d > 9) d -= 9; }
    total += d; alt = !alt;
  }
  return total % 10 === 0;
}

export function afmOk(s) {                       // Greek tax id: 9 digits, weighted mod-11
  if (!/^\d{9}$/.test(s) || s === "000000000") return false;
  let total = 0;
  for (let i = 0; i < 8; i++) total += (s.charCodeAt(i) - 48) * 2 ** (8 - i);
  return (total % 11) % 10 === (s.charCodeAt(8) - 48);
}

function validDate(dd, mm, yy) {
  for (const c of [1900, 2000]) {
    const d = new Date(Date.UTC(c + yy, mm - 1, dd));
    if (d.getUTCFullYear() === c + yy && d.getUTCMonth() === mm - 1 && d.getUTCDate() === dd) return true;
  }
  return false;
}
export function amkaOk(s) {                       // Greek social security: 11 digits, Luhn + DDMMYY
  if (!/^\d{11}$/.test(s)) return false;
  if (!validDate(+s.slice(0, 2), +s.slice(2, 4), +s.slice(4, 6))) return false;
  return luhnOk(s);
}

const IBAN_LEN = { GR: 27, DE: 22, FR: 27, IT: 27, ES: 24, GB: 22, NL: 18, CY: 28, BG: 22 };
export function ibanOk(raw) {
  const s = raw.replace(/\s/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(s) || s.length < 15 || s.length > 34) return false;
  if (IBAN_LEN[s.slice(0, 2)] && s.length !== IBAN_LEN[s.slice(0, 2)]) return false;
  const moved = s.slice(4) + s.slice(0, 4);
  let rem = 0;                                    // mod-97 over a long digit string
  for (const ch of moved) rem = (rem * (ch >= "0" && ch <= "9" ? 10 : 100) + parseInt(ch, 36)) % 97;
  return rem === 1;
}

export function entropy(s) {
  const freq = {};
  for (const ch of s) freq[ch] = (freq[ch] || 0) + 1;
  let h = 0;
  for (const c of Object.values(freq)) { const p = c / s.length; h -= p * Math.log2(p); }
  return h;
}

// ---------- patterns ----------
const CTX_AFM = /(Α\.?Φ\.?Μ\.?|AFM|ΑΦΜ|tax\s*id|VAT)/i;
const CTX_AMKA = /(ΑΜΚΑ|AMKA|social\s*security)/i;
const SECRETS = [
  ["anthropic", /sk-ant-[A-Za-z0-9_-]{20,}/g],
  ["openai", /sk-(?:proj-)?[A-Za-z0-9_-]{20,}/g],
  ["google", /AIza[0-9A-Za-z_-]{35}/g],
  ["github", /(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,})/g],
  ["aws", /\bAKIA[0-9A-Z]{16}\b/g],
  ["privkey", /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g],
];
const RE_IBAN = /\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,3})?\b/g;
const RE_CARD = /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g;
const RE_TOKEN = /[A-Za-z0-9+/=_-]{24,}/g;
const RE_9 = /(?<!\d)\d{9}(?!\d)/g;
const RE_11 = /(?<!\d)\d{11}(?!\d)/g;

// Personal data without a checksum: contact details, street addresses, company and person names.
// Only what these find can be redacted; the LLM judges context on top.
const RE_EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g;
const RE_PHONE = [
  /(?<![\d+])(?:(?:\+|00)30[ -]?)?(?:69\d|2\d\d)[ -]?\d{3}[ -]?\d{4}(?!\d)/g,             // Greek mobile / landline
  /(?<![\d+])(?:\+|00)[1-9]\d{0,2}[ -]?(?:\(?\d{1,4}\)?[ -]?){2,4}\d{2,4}(?!\d)/g,          // international, with + or 00
  /(?<=(?<!\p{L})(?:phone|tel|mobile|cell|call|κινητ|τηλ)\S*\.?:?\s*(?:on |at |no\.? )?)\d[\d -]{5,14}\d(?!\d)/giu,   // cued
];
const W = "\\p{L}[\\p{L}'.-]*";
const STREET = "(?:str(?:eet)?|st|ave(?:nue)?|road|rd|blvd|boulevard|lane|ln|drive|dr|square|sq|odos|οδός|οδ|λεωφ(?:όρος)?|πλατεία)";
const RE_ADDRESS = [
  new RegExp(`(?<![\\p{L}\\d])\\d{1,4}[a-zα-ω]?,?\\s+((?:${W}\\s+){1,3})${STREET}(?!\\p{L})\\.?`, "giu"),        // 24 Spooner Str.
  new RegExp(`(?<!\\p{L})((?:${W}\\s+){1,3})${STREET}\\.?\\s+\\d{1,4}[a-zα-ω]?(?![\\p{L}\\d])`, "giu"),         // Ermou Str 24
  new RegExp(`(?<!\\p{L})(?:odos|οδός|οδ\\.|λεωφ\\.|λεωφόρος)\\s+((?:${W}\\s+){1,3})\\d{1,4}(?![\\p{L}\\d])`, "giu"), // οδός Ερμού 24
];

// A cue word right before a name: "my client ...", "Mr ...", "Dr ...", "κ. ...", "η πελάτισσα ...".
const ROLE = "client|customer|patient|tenant|colleague|employee|lawyer|doctor|boss|manager|friend|wife|husband|son|daughter|" +
  "mother|father|brother|sister|partner|supplier|contact|candidate|applicant|student|accountant|neighbou?r";
const RE_CUE = new RegExp("(?<!\\p{L})(?:(?:my|our|your|his|her|their)\\s+(?:" + ROLE + ")|(?:client|customer|patient|employee|candidate|applicant|" +
  "contact|full\\s+name|name)\\s*:|mrs?\\.?|ms\\.?|miss|dr\\.?|prof\\.?|sir|madam|dear|named|name\\s+is|" +
  "κ\\.|κα\\.?|κος|κ[υύ]ρ[ιί](?:ος|ο|ε|ου|α|ας)|πελ[αά]τη[ςσ]?|πελ[αά]τισσα[ςσ]?|ασθεν[ηή][ςσ]?|υπ[αά]λληλ(?:ος|ο|ου)|" +
  "συν[αά]δελφ(?:ος|ο|ου)|ονομ[αά]ζεται|λ[εέ]γεται|[οό]νομα\\s*:?|ονοματεπ[ωώ]νυμο\\s*:?)\\s+(?=\\p{L})", "giu");
const STOP = new Set(("a an the this that these those is was are be been has have had will would can could should " +
  "who which what when where why how about above after before from for with without to on at in into of by and or but " +
  "not no so if then than my our your his her their its it me us them he she they we you i him " +
  "wants want asked asks said says sent sends called calls lives lived just also still please needs need " +
  "data record records details info information email emails phone number account accounts address list name names " +
  "side library app code request requests id ids support service team company mr mrs ms dr prof sir madam " +
  "ο η το οι τα του της των τον την στον στην στο σε με για από και ή να θα δεν που").split(" "));
const LEAD_VERBS = new Set(("contact call email ask tell write draft send reply pay invoice summarise summarize review check update " +
  "remind thank meet visit regarding re dear hi hello").split(" "));

const ORG_SUFFIX = "(?:S\\.?A\\.?|A\\.E\\.?|AE|Α\\.?Ε\\.?|ΑΕΒΕ|Ε\\.?Π\\.?Ε\\.?|Ι\\.?Κ\\.?Ε\\.?|Ltd\\.?|Limited|LLC|LLP|Inc\\.?|Corp\\.?|" +
  "Corporation|GmbH|AG|PLC|plc|B\\.V\\.|N\\.V\\.|SARL|S\\.p\\.A\\.|SpA|& Co\\.?)";
const RE_ORG = new RegExp(`(?<![\\p{L}\\d])((?:[\\p{Lu}\\d][\\p{L}\\d&'’.-]*\\s+){1,3})${ORG_SUFFIX}(?![\\p{L}\\d])`, "gu");
const RE_ORG_AFTER = new RegExp(`^\\s+${ORG_SUFFIX}(?![\\p{L}\\d])`, "u");
const CTX_CLIENT = /(client|customer|πελ[αά]τ)/i;
const RE_WORD = /\p{L}[\p{L}\p{M}'’]*(?:-\p{L}[\p{L}\p{M}'’]*)*/gu;

const allNamey = (s) => s.trim().split(/\s+/).every((w) => !STOP.has(w.toLowerCase().replace(/\.$/, "")));
const isCap = (w) => /^\p{Lu}(?:['’]\p{Lu})?\p{Ll}/u.test(w);
const isLower = (w) => /^\p{Ll}/u.test(w);
const nameish = (w) => !STOP.has(norm(w)) && !NOT_SURNAME.has(norm(w));

function hasCtx(text, start, rx, win = 40) { return rx.test(text.slice(Math.max(0, start - win), start)); }
const escapeRx = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// One scan's state. Which characters are already taken by a hit, or protected by allowed_terms,
// is kept per character, so checking a candidate costs its own length, not the number of hits:
// a large paste stays linear.
const NAMEY = new Set(["PERSON", "ORG", "CLIENT"]);
function scanState(text) {
  const taken = new Uint8Array(text.length), blocked = new Uint8Array(text.length);
  const free = (start, end, names = true) => {
    for (let i = start; i < end; i++) if (taken[i] || (names && blocked[i])) return false;
    return true;
  };
  return { text, hits: [], taken, blocked, free };
}
// Earlier detectors win: a candidate that overlaps an existing hit is dropped.
function claim(S, type, start, raw, conf) {
  const end = start + raw.length;
  if (!S.free(start, end, NAMEY.has(type))) return;
  S.taken.fill(1, start, end);
  S.hits.push({ type, start, end, confidence: conf, masked: mask(raw, type), value_hash: sha16(raw) });
}

// Admin-defined terms (policy.yaml sensitive_terms / allowed_terms), compiled once per change.
let termCache = { key: null };
function termsOf(policy) {
  const key = JSON.stringify([policy?.sensitive_terms, policy?.allowed_terms]);
  if (termCache.key === key) return termCache;
  const compile = (list) => {
    const words = (list || []).map((t) => String(t).trim()).filter((t) => t.length >= 2).sort((a, b) => b.length - a.length);
    return words.length ? new RegExp(`(?<![\\p{L}\\d])(?:${words.map(escapeRx).join("|")})(?![\\p{L}\\d])`, "giu") : null;
  };
  const sensitive = Object.entries(policy?.sensitive_terms || {}).map(([type, list]) => [type.toUpperCase(), compile(list)]).filter(([, rx]) => rx);
  termCache = { key, sensitive, allowed: compile(policy?.allowed_terms) };
  return termCache;
}

// Person names, in order of confidence: after a cue word, a known first name (+ surname),
// two capitalised words ending in a surname shape, a distinctive surname alone.
function scanNames(S, extraKeys) {
  const { text } = S;
  const add = (start, end, conf) => claim(S, "PERSON", start, text.slice(start, end), conf);
  const toks = [...text.matchAll(RE_WORD)].map((m) => {
    const w = m[0].replace(/['’]s$/i, "");         // "Georgiou's" -> "Georgiou": the 's stays in the text
    return { w, start: m.index, end: m.index + w.length };
  });
  const tokAt = new Map(toks.map((t, i) => [t.start, i]));
  const adjacent = (a, b) => b && /^[ \t]+$/.test(text.slice(a.end, b.start));
  // Extend a name with following surname words: capitalised ones (and particles) after a capitalised
  // first name, surname-shaped or common surnames after a lowercase one.
  const extend = (i, lower) => {
    let j = i;
    for (let n = 0; n < 3; n++) {
      let k = j + 1, t = toks[k];
      if (!adjacent(toks[j], t)) break;
      if (!lower && PARTICLES.has(t.w.toLowerCase()) && adjacent(t, toks[k + 1]) && isCap(toks[k + 1].w)) t = toks[++k];
      const ok = lower ? isLower(t.w) && nameish(t.w) && (surnameShape(t.w) || isCommonSurname(t.w))
        : isCap(t.w) && nameish(t.w);
      if (!ok) break;
      j = k;
    }
    return j;
  };

  // 1. after a cue word
  for (const m of text.matchAll(RE_CUE)) {
    const i = tokAt.get(m.index + m[0].length);
    if (i === undefined || !nameish(toks[i].w)) continue;
    const t = toks[i], lower = !isCap(t.w);
    if (lower && !(firstName(t.w) || surnameShape(t.w) || isCommonSurname(t.w))) continue;   // "our client base"
    add(t.start, toks[extend(i, lower)].end, 0.8);
  }
  // 2-4. by the name itself
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    if (!S.free(t.start, t.end) || !nameish(t.w)) continue;
    const fn = firstName(t.w), cap = isCap(t.w);
    if (fn && cap) {
      const j = extend(i, false);
      add(t.start, toks[j].end, j > i ? 0.85 : 0.6);
      i = j; continue;
    }
    if (fn && isLower(t.w)) {                       // "babis kiriakidis", "john smith", "eleni"
      const j = extend(i, true);
      if (j > i || fn === "greek-first") { add(t.start, toks[j].end, j > i ? 0.8 : 0.55); i = j; }
      continue;
    }
    const next = toks[i + 1];
    if (cap && adjacent(t, next) && isCap(next.w) && nameish(next.w) && surnameShape(next.w)) {
      add(t.start, next.end, 0.75); i++; continue;  // "Ioulia Antoniou"
    }
    if (surnameShape(t.w) === "strong" && (cap || /^[a-z]+$/.test(t.w))) add(t.start, t.end, 0.7);   // "Papadopoulos"
  }
  // 5. later mentions of a name already found: "Our client Maria Georgiou ... Georgiou said"
  const keys = new Set(extraKeys || []);
  for (const h of S.hits) if (h.type === "PERSON") for (const k of nameKeys(text.slice(h.start, h.end))) keys.add(k);
  if (!keys.size) return;
  for (const t of toks) {
    if (!S.free(t.start, t.end) || !matchesKeys(t.w, keys)) continue;
    if (isCap(t.w) || firstName(t.w) || surnameShape(t.w)) add(t.start, t.end, 0.7);   // not "green" from "John Green"
  }
}

// opts.policy: the policy to use (default: the live one); opts.names: name keys found in other messages.
export function scan(text, opts = {}) {
  if (!text) return [];
  const policy = opts.policy || config.policy;
  const S = scanState(text);
  const each = (rx, fn) => { rx.lastIndex = 0; let m; while ((m = rx.exec(text))) fn(m); };
  each(RE_IBAN, (m) => { if (ibanOk(m[0])) claim(S, "IBAN", m.index, m[0], 0.99); });
  for (const [, rx] of SECRETS) each(rx, (m) => claim(S, "SECRET", m.index, m[0], 0.95));
  each(RE_TOKEN, (m) => {
    const tok = m[0], isHex = /^[0-9a-fA-F]+$/.test(tok), limit = isHex ? 3.0 : 4.5;
    if ((!isHex || tok.length >= 32) && entropy(tok) > limit) claim(S, "SECRET", m.index, tok, 0.6);
  });
  each(RE_CARD, (m) => {
    const digits = m[0].replace(/[ -]/g, "");
    if (digits.length >= 13 && digits.length <= 19 && luhnOk(digits))
      claim(S, "CARD", m.index, m[0], "3456".includes(digits[0]) ? 0.9 : 0.6);
  });
  each(RE_11, (m) => { if (amkaOk(m[0])) claim(S, "AMKA", m.index, m[0], hasCtx(text, m.index, CTX_AMKA) ? 0.95 : 0.5); });
  each(RE_9, (m) => { if (afmOk(m[0])) claim(S, "AFM", m.index, m[0], hasCtx(text, m.index, CTX_AFM) ? 0.95 : 0.3); });
  each(RE_EMAIL, (m) => claim(S, "EMAIL", m.index, m[0], 0.95));
  for (const rx of RE_PHONE) each(rx, (m) => claim(S, "PHONE", m.index, m[0], 0.8));

  // Admin-defined terms: sensitive ones are always found; allowed ones (public figures, products) are never names.
  const terms = termsOf(policy);
  for (const [type, rx] of terms.sensitive) {
    for (const t of text.matchAll(rx)) {
      const suffix = text.slice(t.index + t[0].length, t.index + t[0].length + 16).match(RE_ORG_AFTER);   // "Acme" + " SA"
      claim(S, type, t.index, t[0] + (suffix ? suffix[0] : ""), 0.95);
    }
  }
  if (terms.allowed) for (const t of text.matchAll(terms.allowed)) S.blocked.fill(1, t.index, t.index + t[0].length);

  for (const rx of RE_ADDRESS) each(rx, (m) => { if (allNamey(m[1])) claim(S, "ADDRESS", m.index, m[0].replace(/[\s,]+$/, ""), 0.7); });
  for (const o of text.matchAll(RE_ORG)) {          // "Globex Corp", "Acme SA", "Παπαδόπουλος ΑΕ"
    const words = o[1].trim().split(/\s+/);
    let n = 0;                                      // drop leading verbs: "Email Globex Corp" -> "Globex Corp"
    while (n < words.length && (STOP.has(words[n].toLowerCase()) || LEAD_VERBS.has(words[n].toLowerCase()))) n++;
    if (n === words.length) continue;
    const start = o.index + o[0].match(new RegExp(`^(?:\\S+\\s+){${n}}`))[0].length;
    claim(S, hasCtx(text, start, CTX_CLIENT, 30) ? "CLIENT" : "ORG", start, text.slice(start, o.index + o[0].length), 0.8);
  }
  scanNames(S, opts.names);
  return S.hits.sort((a, b) => a.start - b.start);
}

// A redactor shared by all messages of one conversation (pass the whole conversation as context):
// the same value gets the same tag everywhere ("Maria Georgiou" and a later "Georgiou" are both
// [PERSON-1]), a name found in one message is redacted in every other one, and numbering continues
// after tags already in the text (earlier turns were redacted when they were sent).
// redactor.hits: the context's hits, so callers need not scan it again.
export function createRedactor(context = "", opts = {}) {
  const hits = scan(context, opts);
  const names = new Set(opts.names || []);
  for (const h of hits) if (h.type === "PERSON") for (const k of nameKeys(context.slice(h.start, h.end))) names.add(k);
  const counters = {}, seen = new Map(), persons = [], mapping = {};
  for (const m of context.matchAll(/\[([A-Z_]+)-(\d+)\]/g)) counters[m[1]] = Math.max(counters[m[1]] || 0, +m[2]);
  const tagFor = (type, raw, masked) => {
    const key = type + ":" + norm(raw.replace(/\s+/g, " "));
    if (seen.has(key)) return seen.get(key);
    let tag = null;
    if (type === "PERSON") {
      const k = nameKeys(raw);
      const same = k.size && persons.find((p) => [...k].every((x) => p.keys.has(x)) || [...p.keys].every((x) => k.has(x)));
      if (same) { tag = same.tag; for (const x of k) same.keys.add(x); }
    }
    if (!tag) {
      counters[type] = (counters[type] || 0) + 1;
      tag = `[${type}-${counters[type]}]`;
      if (type === "PERSON") persons.push({ keys: nameKeys(raw), tag });
      mapping[tag] = masked;
    }
    seen.set(key, tag);
    return tag;
  };
  const redactor = (text, minConf = 0.5) => {
    let out = "", pos = 0;
    for (const h of text === context ? hits : scan(text, { ...opts, names })) {
      if (h.confidence < minConf) continue;
      out += text.slice(pos, h.start) + tagFor(h.type, text.slice(h.start, h.end), h.masked);
      pos = h.end;
    }
    return { text: out + text.slice(pos), mapping };
  };
  redactor.hits = hits;
  return redactor;
}

// Replace hits with stable tags; same raw value -> same tag within one call.
export function redact(text, opts = {}) {
  return createRedactor(text || "", opts)(text || "", opts.minConf ?? 0.5);
}

// Summarise hits by type for logging (types + counts, never values).
export function summarise(hits) {
  const by = {};
  for (const h of hits) by[h.type] = (by[h.type] || 0) + 1;
  return Object.entries(by).map(([type, count]) => ({ type, count }));
}
