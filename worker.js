// Kallos One — remote signing Worker (build 71; Tap to confirm links in build 78).
//
// One Cloudflare Worker (module syntax) serves every studio signing address
// (e.g. sign.ahmadjunaid.com, sign.tasveerkash.com) as Custom Domains.
//
//   KV namespace binding : SIGNING
//   Secret               : SIGN_KEY  (the "Connection Key" made in the app)
//   Optional variable    : ALLOWED_HOSTS  ("sign.example.com,other.example.com"; unset = any)
//
// Each photographer runs their own copy (any Worker name). A request remembers the
// address (host) it was created on; open / sign / collect / delete on another host → 404.
//
// Works on the free https://kallos-sign.<name>.workers.dev address and on any custom
// domain added later: every URL is relative / taken from the request's own host.
//
// Routes
//   GET    /api/health                 anyone → {ok:true, v:1, ready, confirms, langHint} (no auth)
//   GET    /s/<rid>                    the signing page (same HTML for every rid)
//   POST   /api/requests               app → create            (HMAC)
//   GET    /api/requests/<rid>         app → status / collect  (HMAC)
//   DELETE /api/requests/<rid>         app → remove            (HMAC; with X-Kallos-Keep-Signed: 1
//                                      a signed one is kept → 409)
//   POST   /api/requests/<rid>/open    page → check code, get the locked document
//   POST   /api/requests/<rid>/sign    page → store the locked signature box
//
// Build 78 — "Tap to confirm" links for shoots (details only in the #fragment):
//   GET    /c/<cid>                    the confirm page
//   POST   /api/confirms               app → create            (HMAC)
//   GET    /api/confirms/<cid>         app → the answer        (HMAC)
//   DELETE /api/confirms/<cid>         app → remove            (HMAC)
//   POST   /api/confirms/<cid>/answer  page → Yes / another time / can't make it
//
// The server never sees the document key (it lives only in the link's #fragment),
// never sees the 6-digit code (only SHA-256(rid:code)), and can't read the
// signature box (it is locked to the app's P-256 key). See FIX-RULES-71.md › Protocol.

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------
const MAX_DOC_BYTES = 2 * 1024 * 1024;           // decoded doc blob
const MAX_BOX_BYTES = 1 * 1024 * 1024;           // decoded signature box
const MAX_CREATE_BODY = 3 * 1024 * 1024;         // raw request body
const MAX_SIGN_BODY = 1536 * 1024;
const MAX_SMALL_BODY = 4 * 1024;
const MAX_LIFETIME_S = 14 * 24 * 3600;           // longest a request may live
const LIFETIME_SLACK_S = 3600;                   // clock slack allowed on expiresAt
const EXPIRED_GRACE_S = 2 * 24 * 3600;           // a "too many wrong codes" note (no document) lasts this long after expiry
const SIGNED_KEEP_S = 30 * 24 * 3600;            // a signed box waits this long for the app
const CLOCK_SKEW_S = 300;
const MAX_WRONG_CODES = 3;
const RATE_LIMIT_PER_MIN = 20;                   // open + sign, per IP
const RID_RE = /^[A-Za-z0-9_-]{22}$/;
const HEX64_RE = /^[0-9a-fA-F]{64}$/;
const B64U_RE = /^[A-Za-z0-9_-]*={0,2}$/;

// ---------------------------------------------------------------------------
// Shared helpers (also serialised into the page script with Function#toString,
// so keep them self-contained: no references to anything outside themselves
// except other helpers in PAGE_HELPERS and standard globals).
// ---------------------------------------------------------------------------
function b64uEncode(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = "";
  for (let i = 0; i < u8.length; i += 0x8000) {
    s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
  }
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64uDecode(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_\-+/]*={0,2}$/.test(str)) throw new Error("bad base64");
  let s = str.replace(/=+$/, "").replace(/-/g, "+").replace(/_/g, "/");
  if (s.length % 4 === 1) throw new Error("bad base64");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function toHex(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = "";
  for (let i = 0; i < u8.length; i++) s += u8[i].toString(16).padStart(2, "0");
  return s;
}

async function sha256Hex(data) {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  return toHex(await crypto.subtle.digest("SHA-256", bytes));
}

// Fingerprint of exactly what is signed:
// hex SHA-256 of text + "\n" + (schedule ?? "") + "\n" + (details ?? "").
async function kallosTextHash(text, schedule, details) {
  const s = (schedule === undefined || schedule === null) ? "" : String(schedule);
  const d = (details === undefined || details === null) ? "" : String(details);
  return sha256Hex(String(text) + "\n" + s + "\n" + d);
}

// Unlock the document blob: base64url(nonce(12) || ciphertext || tag) with the key from the link.
async function kallosDecryptDoc(keyB64u, blobB64u) {
  const raw = b64uDecode(keyB64u);
  if (raw.length !== 32) throw new Error("bad key");
  const key = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["decrypt"]);
  const blob = b64uDecode(blobB64u);
  if (blob.length < 12 + 16) throw new Error("bad blob");
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.subarray(0, 12) }, key, blob.subarray(12));
  return JSON.parse(new TextDecoder().decode(pt));
}

// Lock the signed result to the app: ephemeral P-256 ECDH with appPublicKey,
// HKDF-SHA256(salt = rid UTF-8, info = "kallos-sign-v1") → AES-GCM-256, nonce(12) || ct || tag.
async function kallosSealBox(appPublicKeyB64u, rid, payloadObj) {
  const appPub = await crypto.subtle.importKey("raw", b64uDecode(appPublicKeyB64u),
    { name: "ECDH", namedCurve: "P-256" }, false, []);
  const eph = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: appPub }, eph.privateKey, 256);
  const hk = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  const aes = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new TextEncoder().encode(rid), info: new TextEncoder().encode("kallos-sign-v1") },
    hk, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aes,
    new TextEncoder().encode(JSON.stringify(payloadObj))));
  const box = new Uint8Array(12 + ct.length);
  box.set(iv, 0); box.set(ct, 12);
  const epk = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
  return { epk: b64uEncode(epk), box: b64uEncode(box) };
}

// Build 79 (audit SIG-11): the link's #fragment is the 43-character document key, optionally
// followed by ".ur" when the agreement is in Urdu (Urdu, or Urdu and English). The hint only
// decides whether the code screen shows an Urdu line; the document itself says its language.
// "." isn't in base64url, so the two parts can't be confused.
function kallosParseFragment(hash) {
  const m = /^#?([A-Za-z0-9_-]{43})(?:\.(ur))?$/.exec(String(hash || ""));
  return m ? { key: m[1], urdu: m[2] === "ur" } : null;
}

// Name check: ignore case, extra spaces and Unicode composition differences.
function kallosNormName(s) {
  return String(s || "").normalize("NFC").replace(/[\s\u200B-\u200F\u202A-\u202E\u2066-\u2069]+/g, " ").trim().toLocaleLowerCase();
}

// Signature size rule (the app checks the same on the PNG it receives): the ink's bounding box,
// in CSS pixels, is at least 24 px wide + high together, and it isn't a single dot.
// strokes: arrays of [x, y, p] with x and y as fractions of the pad's width; cssW: pad width in px.
function kallosInkOK(strokes, cssW) {
  if (!Array.isArray(strokes) || !(cssW > 0)) return false;
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity, points = 0;
  for (const st of strokes) for (const p of st) {
    points++;
    if (p[0] < minX) minX = p[0]; if (p[0] > maxX) maxX = p[0];
    if (p[1] < minY) minY = p[1]; if (p[1] > maxY) maxY = p[1];
  }
  if (points < 2) return false;
  return ((maxX - minX) + (maxY - minY)) * cssW >= 24;
}

// Light markup → DOM nodes. Never uses innerHTML. Supports #, ##, **bold**, "- " and "1. " lists.
function kallosRenderMarkup(doc, container, text, dirMode) {
  const lines = String(text || "").replace(/\r\n?/g, "\n").split("\n");
  let list = null, listKind = "";
  const inline = (el, s) => {
    const parts = s.split("**");
    for (let i = 0; i < parts.length; i++) {
      if (!parts[i]) continue;
      // Unbalanced trailing ** is shown as plain text.
      const bold = i % 2 === 1 && i < parts.length - 1;
      if (bold) { const b = doc.createElement("strong"); b.textContent = parts[i]; el.appendChild(b); }
      else el.appendChild(doc.createTextNode((i % 2 === 1 ? "**" : "") + parts[i]));
    }
  };
  const block = (tag, s) => {
    const el = doc.createElement(tag);
    if (dirMode) el.setAttribute("dir", dirMode);
    inline(el, s);
    return el;
  };
  for (const raw of lines) {
    const line = raw.replace(/\s+$/, "");
    let m;
    if (/^\s*-\s+/.test(line)) {
      if (!list || listKind !== "ul") { list = doc.createElement("ul"); listKind = "ul"; container.appendChild(list); }
      list.appendChild(block("li", line.replace(/^\s*-\s+/, "")));
      continue;
    }
    if ((m = /^\s*(\d{1,4})\.\s+(.*)$/.exec(line))) {
      if (!list || listKind !== "ol") { list = doc.createElement("ol"); listKind = "ol"; container.appendChild(list); }
      const li = block("li", m[2]);
      li.setAttribute("value", m[1]);
      list.appendChild(li);
      continue;
    }
    list = null; listKind = "";
    if (!line.trim()) continue;
    if (line.startsWith("## ")) container.appendChild(block("h3", line.slice(3)));
    else if (line.startsWith("# ")) container.appendChild(block("h2", line.slice(2)));
    else container.appendChild(block("p", line));
  }
}

const PAGE_HELPERS = [b64uEncode, b64uDecode, toHex, sha256Hex, kallosTextHash,
  kallosDecryptDoc, kallosSealBox, kallosNormName, kallosInkOK, kallosRenderMarkup, kallosParseFragment];

// Exported for test.mjs only (the page uses the same functions via toString).
export const _test = { b64uEncode, b64uDecode, toHex, sha256Hex, kallosTextHash, kallosDecryptDoc,
  kallosSealBox, kallosNormName, kallosInkOK, kallosRenderMarkup, kallosParseFragment, pageScript: () => buildPageScript(),
  resetRateLimits: () => memoryCounters.clear(), rateLimitKeys: () => [...memoryCounters.keys()], RATE_LIMIT_PER_MIN };

// ---------------------------------------------------------------------------
// Worker-side helpers
// ---------------------------------------------------------------------------
function timingSafeEqual(a, b) {
  // a, b: Uint8Array. Length is not secret here (fixed-size digests).
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

function nowS() { return Math.floor(Date.now() / 1000); }

const BASE_HEADERS = {
  "Cache-Control": "no-store",
  "X-Robots-Tag": "noindex, nofollow, noarchive",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()",
};
const API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

function json(status, obj, extra) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { ...BASE_HEADERS, "Content-Security-Policy": API_CSP, "Content-Type": "application/json; charset=utf-8", ...(extra || {}) },
  });
}
const err = (status, code, message, more) => json(status, { error: code, message, ...(more || {}) });

function text(status, body, extra) {
  return new Response(body, {
    status,
    headers: { ...BASE_HEADERS, "Content-Security-Policy": API_CSP, "Content-Type": "text/plain; charset=utf-8", ...(extra || {}) },
  });
}

async function readBody(request, max) {
  const cl = request.headers.get("Content-Length");
  if (cl && Number(cl) > max) return { tooBig: true };
  const buf = new Uint8Array(await request.arrayBuffer());
  if (buf.length > max) return { tooBig: true };
  return { bytes: buf };
}

function parseJSON(bytes) {
  try {
    const v = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    return v && typeof v === "object" && !Array.isArray(v) ? v : null;
  } catch { return null; }
}

function clientIP(request) {
  return request.headers.get("CF-Connecting-IP") || "unknown";
}

// HMAC keys accepted: the Connection Key string exactly as pasted (UTF-8 bytes) — the
// canonical form — and, for robustness, its base64url-decoded 32 bytes.
async function hmacKeys(env) {
  const secret = typeof env.SIGN_KEY === "string" ? env.SIGN_KEY.trim() : "";
  if (secret.length < 16) return null;
  const raws = [new TextEncoder().encode(secret)];
  try { const d = b64uDecode(secret); if (d.length === 32) raws.push(d); } catch { /* not base64url */ }
  return Promise.all(raws.map((r) => crypto.subtle.importKey("raw", r, { name: "HMAC", hash: "SHA-256" }, false, ["sign"])));
}

async function checkHmac(request, env, path, bodyBytes) {
  const keys = await hmacKeys(env);
  if (!keys) return err(500, "not_set_up", "This signing address isn't set up yet (SIGN_KEY is missing).");
  const t = request.headers.get("X-Kallos-Time") || "";
  const sig = (request.headers.get("X-Kallos-Sig") || "").toLowerCase();
  if (!/^\d{1,12}$/.test(t) || !HEX64_RE.test(sig)) return err(401, "unauthorized", "Missing or malformed signature.");
  if (Math.abs(nowS() - Number(t)) > CLOCK_SKEW_S) {
    return err(401, "clock_skew", "The device clock is more than 5 minutes off.", { serverTime: nowS() });
  }
  const msg = new TextEncoder().encode(`${t}\n${request.method.toUpperCase()}\n${path}\n${await sha256Hex(bodyBytes)}`);
  const want = hexToBytes(sig);
  let ok = false;
  for (const k of keys) {
    const mac = new Uint8Array(await crypto.subtle.sign("HMAC", k, msg));
    if (timingSafeEqual(mac, want)) ok = true; // no early exit
  }
  return ok ? null : err(401, "unauthorized", "The Connection Key doesn't match.");
}

// Per-IP minute counters for the page's open / sign calls. They are never written to KV (the
// free plan allows 1,000 KV writes a day): a counter in this Worker's memory, plus Cloudflare's
// Cache API where it works (on a custom domain; on *.workers.dev it does nothing). Both forget
// the IP within 2 minutes. Best effort by design: the link's key is the real protection, and
// wrong codes are counted on the request itself (3 at most).
const memoryCounters = new Map(); // "bucket:ip:minute" → { n, exp }
function memoryCount(key, now) {
  // Forget every IP as soon as its 2 minutes are up.
  for (const [k, v] of memoryCounters) if (v.exp <= now) memoryCounters.delete(k);
  if (memoryCounters.size > 5000) memoryCounters.clear();
  const e = memoryCounters.get(key);
  return e && e.exp > now ? e.n : 0;
}
async function rateLimited(request, bucket) {
  const ip = clientIP(request);
  const now = Date.now();
  const key = `${bucket}:${ip}:${Math.floor(now / 60000)}`;
  let n = memoryCount(key, now);
  let cache = null, cacheKey = null;
  try {
    if (typeof caches !== "undefined" && caches && caches.default) {
      cache = caches.default;
      cacheKey = new Request(`https://${hostOf(request)}/__kallos_rl/${encodeURIComponent(key)}`);
      const hit = await cache.match(cacheKey);
      if (hit) n = Math.max(n, Number(await hit.text()) || 0);
    }
  } catch { cache = null; }
  if (n >= RATE_LIMIT_PER_MIN) return true;
  memoryCounters.set(key, { n: n + 1, exp: now + 120000 });
  if (cache && cacheKey) {
    try {
      await cache.put(cacheKey, new Response(String(n + 1), { headers: { "Cache-Control": "max-age=120" } }));
    } catch { /* best effort */ }
  }
  return false;
}

// The address a request is called on (lower-case host name, no port).
function hostOf(request) { return new URL(request.url).hostname.toLowerCase(); }

// Optional plain variable ALLOWED_HOSTS = "sign.example.com, other.example.com".
// Unset or empty: accept whatever address the Worker is called on.
function hostAllowed(env, host) {
  const list = typeof env.ALLOWED_HOSTS === "string"
    ? env.ALLOWED_HOSTS.split(",").map((h) => h.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/[/:].*$/, "")).filter(Boolean)
    : [];
  return list.length === 0 || list.includes(host);
}

const recKey = (rid) => `r:${rid}`;
// A link only works on the address that made it: a record made on another host is "not found".
async function getRec(env, rid, host) {
  const rec = await env.SIGNING.get(recKey(rid), { type: "json" });
  if (rec && host !== undefined && rec.host && rec.host !== host) return null;
  return rec;
}
async function putRec(env, rid, rec, ttlS) {
  await env.SIGNING.put(recKey(rid), JSON.stringify(rec), { expirationTtl: Math.max(60, Math.ceil(ttlS)) });
}
// KV allows about one write a second to the same key: a quick double tap could fail. Then the
// caller answers 429 "Please wait a moment" instead of a 500.
async function tryPutRec(env, rid, rec, ttlS) {
  try { await putRec(env, rid, rec, ttlS); return true; } catch { return false; }
}
const busy = () => err(429, "busy", "Please wait a moment and try again.");

function isExpired(rec) { return rec.status !== "signed" && Date.now() >= rec.expiresAtMs; }
// A request that still holds the locked document is deleted by KV exactly when it expires (the
// app then gets 404 and shows it as expired). Only the small "too many wrong codes" note, which
// holds no document, stays a little longer so the app can say why.
function ttlUntilExpiry(rec) { return (rec.expiresAtMs - Date.now()) / 1000; }
function ttlLockedNote(rec) { return (rec.expiresAtMs - Date.now()) / 1000 + EXPIRED_GRACE_S; }

// ---------------------------------------------------------------------------
// API handlers
// ---------------------------------------------------------------------------
async function handleCreate(request, env, path) {
  const body = await readBody(request, MAX_CREATE_BODY);
  if (body.tooBig) return err(413, "too_large", "The document is too large (2 MB at most).");
  const bad = await checkHmac(request, env, path, body.bytes);
  if (bad) return bad;
  const o = parseJSON(body.bytes);
  if (!o) return err(400, "bad_json", "The request isn't valid JSON.");
  const { rid, doc, codeHash, expiresAt } = o;
  if (typeof rid !== "string" || !RID_RE.test(rid)) return err(400, "bad_rid", "rid must be 22 base64url characters.");
  if (typeof doc !== "string" || !B64U_RE.test(doc) || doc.length < 40) return err(400, "bad_doc", "doc must be base64url.");
  if (Math.floor(doc.replace(/=+$/, "").length * 3 / 4) > MAX_DOC_BYTES) return err(413, "too_large", "The document is too large (2 MB at most).");
  if (typeof codeHash !== "string" || !HEX64_RE.test(codeHash)) return err(400, "bad_code_hash", "codeHash must be 64 hex characters.");
  const expMs = typeof expiresAt === "string" ? Date.parse(expiresAt) : NaN;
  if (!Number.isFinite(expMs)) return err(400, "bad_expiry", "expiresAt must be an ISO 8601 date.");
  const lifeS = (expMs - Date.now()) / 1000;
  if (lifeS < 60) return err(400, "bad_expiry", "expiresAt is in the past.");
  if (lifeS > MAX_LIFETIME_S + LIFETIME_SLACK_S) return err(400, "bad_expiry", "expiresAt is more than 14 days away.");
  if (await getRec(env, rid)) return err(409, "exists", "A request with this rid already exists.");
  const rec = {
    v: 1, host: hostOf(request), status: "waiting", doc, codeHash: codeHash.toLowerCase(), attempts: 0,
    createdAt: new Date().toISOString(),
    expiresAt: new Date(Math.min(expMs, Date.now() + MAX_LIFETIME_S * 1000)).toISOString(),
  };
  rec.expiresAtMs = Date.parse(rec.expiresAt);
  if (!(await tryPutRec(env, rid, rec, ttlUntilExpiry(rec)))) return busy();
  return json(201, { ok: true, rid, status: "waiting", expiresAt: rec.expiresAt });
}

async function handleStatus(request, env, path, rid) {
  const bad = await checkHmac(request, env, path, new Uint8Array(0));
  if (bad) return bad;
  const rec = await getRec(env, rid, hostOf(request));
  if (!rec) return err(404, "not_found", "No such request (never made, collected, or long gone).");
  if (rec.status === "locked") return json(410, { status: "expired", reason: "too_many_wrong_codes", expiresAt: rec.expiresAt });
  if (isExpired(rec)) return json(410, { status: "expired", reason: "expired", expiresAt: rec.expiresAt });
  const out = { status: rec.status, expiresAt: rec.expiresAt };
  if (rec.status === "signed") Object.assign(out, { signedAt: rec.signedAt, ip: rec.ip, country: rec.country, epk: rec.epk, box: rec.box });
  return json(200, out);
}

async function handleDelete(request, env, path, rid) {
  const bad = await checkHmac(request, env, path, new Uint8Array(0));
  if (bad) return bad;
  const rec = await getRec(env, rid, hostOf(request));
  if (!rec) return err(404, "not_found", "No such request.");
  // The app's Cancel Request / Send Again: never delete a signature that has just come in.
  if (rec.status === "signed" && request.headers.get("X-Kallos-Keep-Signed") === "1") {
    return err(409, "signed", "It has been signed. Collect it first.");
  }
  await env.SIGNING.delete(recKey(rid));
  return json(200, { ok: true });
}

function goneFor(rec) {
  if (rec.status === "signed") return err(409, "already_signed", "This agreement has already been signed.");
  if (rec.status === "locked") return err(410, "locked", "Too many wrong codes; this link no longer works.");
  return err(410, "expired", "This link has expired.");
}

async function handleOpen(request, env, rid) {
  if (await rateLimited(request, "pg")) return err(429, "rate_limited", "Too many tries. Wait a minute.");
  const body = await readBody(request, MAX_SMALL_BODY);
  if (body.tooBig) return err(413, "too_large", "Too large.");
  const o = parseJSON(body.bytes);
  const code = o && typeof o.code === "string" ? o.code.trim() : "";
  if (!/^\d{6}$/.test(code)) return err(400, "bad_code", "The code is 6 digits.");
  // Looked up first: an unknown rid is a read and a 404, never a write.
  const rec = await getRec(env, rid, hostOf(request));
  if (!rec) return err(404, "not_found", "This link has expired or has already been used.");
  if (rec.status === "signed" || rec.status === "locked") return goneFor(rec);
  if (isExpired(rec)) { await env.SIGNING.delete(recKey(rid)); return goneFor(rec); }
  const got = hexToBytes(await sha256Hex(`${rid}:${code}`));
  if (!timingSafeEqual(got, hexToBytes(rec.codeHash))) {
    rec.attempts = (rec.attempts || 0) + 1;
    if (rec.attempts >= MAX_WRONG_CODES) {
      // The request is deleted: keep only a small tombstone so the app can say why.
      const tomb = { v: 1, host: rec.host, status: "locked", attempts: rec.attempts, expiresAt: rec.expiresAt, expiresAtMs: rec.expiresAtMs };
      if (!(await tryPutRec(env, rid, tomb, ttlLockedNote(rec)))) return busy();
      return err(410, "locked", "Too many wrong codes; this link no longer works.", { attemptsLeft: 0 });
    }
    if (!(await tryPutRec(env, rid, rec, ttlUntilExpiry(rec)))) return busy();
    return err(403, "wrong_code", "That code isn't right.", { attemptsLeft: MAX_WRONG_CODES - rec.attempts });
  }
  // Right code: a page token ties the later /sign call to someone who knew the code.
  if (!rec.token) rec.token = b64uEncode(crypto.getRandomValues(new Uint8Array(16)));
  rec.attempts = 0;
  if (rec.status === "waiting") { rec.status = "opened"; rec.openedAt = new Date().toISOString(); }
  if (!(await tryPutRec(env, rid, rec, ttlUntilExpiry(rec)))) return busy();
  return json(200, { doc: rec.doc, token: rec.token, expiresAt: rec.expiresAt });
}

async function handleSign(request, env, rid) {
  if (await rateLimited(request, "pg")) return err(429, "rate_limited", "Too many tries. Wait a minute.");
  const body = await readBody(request, MAX_SIGN_BODY);
  if (body.tooBig) return err(413, "too_large", "The signature is too large.");
  const o = parseJSON(body.bytes);
  if (!o) return err(400, "bad_json", "The request isn't valid JSON.");
  const { epk, box, token } = o;
  let epkBytes, boxBytes;
  try { epkBytes = b64uDecode(epk); boxBytes = b64uDecode(box); } catch { return err(400, "bad_box", "epk and box must be base64url."); }
  if (epkBytes.length !== 65 || epkBytes[0] !== 4) return err(400, "bad_epk", "epk must be a raw 65-byte P-256 key.");
  if (boxBytes.length < 12 + 16) return err(400, "bad_box", "The box is too short.");
  if (boxBytes.length > MAX_BOX_BYTES) return err(413, "too_large", "The signature is too large (1 MB at most).");
  const rec = await getRec(env, rid, hostOf(request));
  if (!rec) return err(404, "not_found", "This link has expired or has already been used.");
  if (rec.status === "signed" || rec.status === "locked") return goneFor(rec);
  if (isExpired(rec)) { await env.SIGNING.delete(recKey(rid)); return goneFor(rec); }
  const tokOk = typeof token === "string" && typeof rec.token === "string" && token.length === rec.token.length &&
    timingSafeEqual(new TextEncoder().encode(token), new TextEncoder().encode(rec.token));
  if (rec.status !== "opened" || !tokOk) return err(403, "not_opened", "Open the agreement with your code first.");
  const signed = {
    v: 1, host: rec.host, status: "signed", createdAt: rec.createdAt, openedAt: rec.openedAt, expiresAt: rec.expiresAt, expiresAtMs: rec.expiresAtMs,
    signedAt: new Date().toISOString(),
    ip: clientIP(request),
    country: (request.cf && typeof request.cf.country === "string") ? request.cf.country : "",
    epk: b64uEncode(epkBytes), box: b64uEncode(boxBytes),
  };
  // the doc and code hash are gone now
  if (!(await tryPutRec(env, rid, signed, SIGNED_KEEP_S))) return busy();
  return json(200, { ok: true, status: "signed" });
}

// ---------------------------------------------------------------------------
// The signing page
// ---------------------------------------------------------------------------
const STRINGS = {
  en: {
    codeTitle: "Enter your code",
    codeHelp: "Your photographer sent you a 6-digit code separately, by email or message. Enter it to open your agreement.",
    codeButton: "Open Agreement",
    codeLabel: "6-digit code",
    codeFormat: "The code is 6 digits.",
    opening: "Opening…",
    wrongCode1: "That code isn't right. 1 try left.",
    wrongCodeN: "That code isn't right. {n} tries left.",
    locked: "Too many wrong codes, so this link no longer works. Please ask your photographer for a new one.",
    expired: "This link has expired or has already been used. Please ask your photographer for a new one.",
    alreadySigned: "This agreement has already been signed. Thank you.",
    network: "We couldn't reach the server. Check your connection and try again.",
    tooMany: "Too many tries. Please wait a minute and try again.",
    busy: "Please wait a moment and try again.",
    tooLarge: "The signature is too large to send. Tap Clear and sign again.",
    needBiggerSig: "draw your signature a little larger",
    details: "Details printed on the agreement",
    badLink: "This link is incomplete or damaged. Please open the full link you were sent.",
    mismatch: "This document couldn't be checked. Please ask your photographer to send it again.",
    serverError: "Something went wrong on our side. Please try again in a moment.",
    preparedFor: "Prepared for {name}",
    validUntil: "This link works until {date}.",
    schedule: "Schedule",
    textSize: "Text size",
    smaller: "Smaller text",
    larger: "Larger text",
    readHint: "Scroll to the end to sign, or tap “I’ve read it”.",
    readIt: "I’ve read it",
    readDone: "Read to the end",
    signTitle: "Sign",
    consentLabel: "I consent to sign electronically",
    nameLabel: "Type your full name",
    nameHint: "Type it as: {name}",
    nameWrong: "The name doesn’t match. Please type: {name}",
    sigLabel: "Sign here with your finger, mouse or pen",
    clear: "Clear",
    sign: "Sign",
    signing: "Signing…",
    stillNeeded: "Still needed:",
    needRead: "read to the end",
    needConsent: "turn on the consent switch",
    needName: "type your full name",
    needSig: "draw your signature",
    thanks: "Thank you",
    thanksBody: "{studio} will send you the signed copy.",
    closeNote: "You can close this page now.",
    yourPhotographer: "your photographer",
  },
  ur: {
    codeTitle: "‏اپنا کوڈ درج کریں",
    codeHelp: "‏آپ کے فوٹوگرافر نے آپ کو الگ سے، ای میل یا میسج پر، چھ ہندسوں کا کوڈ بھیجا ہے۔ اپنا معاہدہ کھولنے کے لیے یہ کوڈ درج کریں۔",
    codeButton: "‏معاہدہ کھولیں",
    codeLabel: "‏چھ ہندسوں کا کوڈ",
    codeFormat: "‏کوڈ چھ ہندسوں کا ہوتا ہے۔",
    opening: "‏کھل رہا ہے…",
    wrongCode1: "‏یہ کوڈ درست نہیں۔ ایک کوشش باقی ہے۔",
    wrongCodeN: "‏یہ کوڈ درست نہیں۔ {n} کوششیں باقی ہیں۔",
    locked: "‏بہت زیادہ غلط کوڈ درج ہوئے، اس لیے یہ لنک اب کام نہیں کرتا۔ براہ کرم اپنے فوٹوگرافر سے نیا لنک مانگیں۔",
    expired: "‏اس لنک کی مدت ختم ہو چکی ہے یا یہ استعمال ہو چکا ہے۔ براہ کرم اپنے فوٹوگرافر سے نیا لنک مانگیں۔",
    alreadySigned: "‏اس معاہدے پر دستخط ہو چکے ہیں۔ شکریہ۔",
    network: "‏سرور سے رابطہ نہیں ہو سکا۔ اپنا انٹرنیٹ چیک کریں اور دوبارہ کوشش کریں۔",
    tooMany: "‏بہت زیادہ کوششیں ہو گئیں۔ براہ کرم ایک منٹ انتظار کریں اور دوبارہ کوشش کریں۔",
    busy: "‏براہ کرم ایک لمحہ انتظار کریں اور دوبارہ کوشش کریں۔",
    tooLarge: "‏دستخط بھیجنے کے لیے بہت بڑے ہیں۔ «صاف کریں» دبائیں اور دوبارہ دستخط کریں۔",
    needBiggerSig: "‏اپنے دستخط تھوڑے بڑے بنائیں",
    details: "‏معاہدے پر درج تفصیلات",
    badLink: "‏یہ لنک نامکمل یا خراب ہے۔ براہ کرم آپ کو بھیجا گیا پورا لنک کھولیں۔",
    mismatch: "‏اس دستاویز کی جانچ نہیں ہو سکی۔ براہ کرم اپنے فوٹوگرافر سے دوبارہ بھیجنے کو کہیں۔",
    serverError: "‏کچھ غلط ہو گیا۔ براہ کرم تھوڑی دیر بعد دوبارہ کوشش کریں۔",
    preparedFor: "‏برائے {name}",
    validUntil: "‏یہ لنک {date} تک کام کرے گا۔",
    schedule: "‏شیڈول",
    textSize: "‏متن کا سائز",
    smaller: "‏چھوٹا متن",
    larger: "‏بڑا متن",
    readHint: "‏دستخط کے لیے آخر تک اسکرول کریں، یا «میں نے پڑھ لیا ہے» دبائیں۔",
    readIt: "‏میں نے پڑھ لیا ہے",
    readDone: "‏آخر تک پڑھ لیا",
    signTitle: "‏دستخط",
    consentLabel: "‏میں الیکٹرانک طور پر دستخط کرنے پر رضامند ہوں",
    nameLabel: "‏اپنا پورا نام لکھیں",
    nameHint: "‏اس طرح لکھیں: {name}",
    nameWrong: "‏نام نہیں ملتا۔ براہ کرم لکھیں: {name}",
    sigLabel: "‏یہاں انگلی، ماؤس یا قلم سے دستخط کریں",
    clear: "‏صاف کریں",
    sign: "‏دستخط کریں",
    signing: "‏دستخط ہو رہے ہیں…",
    stillNeeded: "‏ابھی باقی ہے:",
    needRead: "‏آخر تک پڑھیں",
    needConsent: "‏رضامندی کا سوئچ آن کریں",
    needName: "‏اپنا پورا نام لکھیں",
    needSig: "‏اپنے دستخط بنائیں",
    thanks: "‏شکریہ",
    thanksBody: "‏{studio} آپ کو دستخط شدہ کاپی بھیجیں گے۔",
    closeNote: "‏اب آپ یہ صفحہ بند کر سکتے ہیں۔",
    yourPhotographer: "‏آپ کے فوٹوگرافر",
  },
};

// Runs in the browser. Everything document-derived goes through textContent / attributes only.
function pageMain(STR) {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, txt) => { const e = document.createElement(tag); if (cls) e.className = cls; if (txt != null) e.textContent = txt; return e; };
  let lang = "en"; // "en" | "ur" | "ur+en"
  const fmt = (s, vars) => s.replace(/\{(\w+)\}/g, (_, k) => (vars && vars[k] != null ? String(vars[k]) : ""));
  // For "ur+en" show Urdu then English (white-space: pre-line on .t elements).
  const T = (key, vars) => {
    if (lang === "ur") return fmt(STR.ur[key], vars);
    if (lang === "ur+en") return fmt(STR.ur[key], vars) + "\n" + fmt(STR.en[key], vars);
    return fmt(STR.en[key], vars);
  };
  const store = { get(k) { try { return localStorage.getItem(k); } catch { return null; } }, set(k, v) { try { localStorage.setItem(k, v); } catch { /* private mode */ } } };

  const m = /^\/s\/([A-Za-z0-9_-]{22})\/?$/.exec(location.pathname);
  const rid = m ? m[1] : "";
  const fragment = kallosParseFragment(location.hash || "");
  const keyB64 = fragment ? fragment.key : "";
  let token = "", docObj = null, studioName = "";

  function show(id) {
    for (const s of document.querySelectorAll(".screen")) s.hidden = s.id !== id;
    window.scrollTo(0, 0);
  }
  function fatal(key, vars) {
    const box = $("fatal-msg"); box.textContent = T(key, vars);
    show("s-fatal");
  }
  function setErr(id, msg) { const e = $(id); e.textContent = msg || ""; e.hidden = !msg; }

  if (!rid || !fragment) { fatal("badLink"); return; }
  // Build 79 (audit SIG-11): the Urdu line on the code screen only for an Urdu agreement.
  $("code-ur").hidden = !fragment.urdu;

  // ---------- Code screen ----------
  const codeInput = $("code"), codeBtn = $("code-btn");
  const syncCode = () => {
    const v = codeInput.value.replace(/\D/g, "").slice(0, 6);
    if (v !== codeInput.value) codeInput.value = v;
    codeBtn.disabled = v.length !== 6;
  };
  codeInput.addEventListener("input", syncCode);
  $("code-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    syncCode();
    if (codeBtn.disabled) return;
    setErr("code-err", "");
    codeBtn.disabled = true; codeBtn.textContent = T("opening");
    let res, body = {};
    try {
      res = await fetch(`/api/requests/${rid}/open`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code: codeInput.value }), cache: "no-store", credentials: "omit" });
      try { body = await res.json(); } catch { body = {}; }
    } catch {
      setErr("code-err", T("network")); codeBtn.textContent = T("codeButton"); syncCode(); return;
    }
    codeBtn.textContent = T("codeButton");
    if (res.ok && typeof body.doc === "string") {
      token = body.token || "";
      try { docObj = await kallosDecryptDoc(keyB64, body.doc); } catch { fatal("badLink"); return; }
      try {
        if (!docObj || typeof docObj.text !== "string" || (await kallosTextHash(docObj.text, docObj.schedule, docObj.details)) !== String(docObj.textHash || "").toLowerCase()) { fatal("mismatch"); return; }
      } catch { fatal("mismatch"); return; }
      if (docObj.expiresAt && Date.parse(docObj.expiresAt) < Date.now()) { fatal("expired"); return; }
      renderDoc(); return;
    }
    if (res.status === 403 && body.error === "wrong_code") {
      codeInput.value = ""; syncCode(); codeInput.focus();
      setErr("code-err", body.attemptsLeft === 1 ? T("wrongCode1") : T("wrongCodeN", { n: body.attemptsLeft })); return;
    }
    if (res.status === 409) { fatal("alreadySigned"); return; }
    if (res.status === 410) { fatal(body.error === "locked" ? "locked" : "expired"); return; }
    if (res.status === 404) { fatal("expired"); return; }
    if (res.status === 429) { setErr("code-err", T(body.error === "busy" ? "busy" : "tooMany")); syncCode(); return; }
    if (res.status === 400) { setErr("code-err", T("codeFormat")); syncCode(); return; }
    setErr("code-err", T("serverError")); syncCode();
  });

  // ---------- Document screen ----------
  let readDone = false, consentAt = "", hasInk = false;
  function applyLang(l) {
    lang = l;
    document.documentElement.lang = l === "en" ? "en" : "ur";
    document.documentElement.dir = l === "ur" ? "rtl" : "ltr";
    for (const n of document.querySelectorAll("[data-t]")) n.textContent = T(n.getAttribute("data-t"));
    for (const n of document.querySelectorAll("[data-tl]")) n.setAttribute("aria-label", T(n.getAttribute("data-tl")));
  }

  function renderDoc() {
    applyLang(docObj.language === "ur" ? "ur" : docObj.language === "ur+en" ? "ur+en" : "en");
    const studio = docObj.studio || {};
    studioName = typeof studio.name === "string" && studio.name.trim() ? studio.name.trim() : T("yourPhotographer");
    document.title = (typeof docObj.title === "string" ? docObj.title : "Agreement") + " · " + studioName;
    $("studio-name").textContent = studioName;
    if (typeof studio.brandHex === "string" && /^#?[0-9A-Fa-f]{6}$/.test(studio.brandHex)) {
      document.documentElement.style.setProperty("--brand", studio.brandHex.charAt(0) === "#" ? studio.brandHex : "#" + studio.brandHex);
    }
    let logo = typeof studio.logoPNGBase64 === "string" ? studio.logoPNGBase64.replace(/^data:image\/png;base64,/, "").replace(/\s+/g, "") : "";
    if (logo && /^[A-Za-z0-9+/]+={0,2}$/.test(logo) && logo.length < 2800000) {
      const img = $("studio-logo"); img.alt = studioName; img.src = "data:image/png;base64," + logo; img.hidden = false;
    }
    $("doc-title").textContent = typeof docObj.title === "string" ? docObj.title : "";
    const signer = docObj.signer || {};
    const role = typeof signer.role === "string" ? signer.role.trim() : "";
    $("prepared").textContent = signer.name ? T("preparedFor", { name: role ? signer.name + ", " + role : signer.name }) : "";
    if (docObj.expiresAt && !isNaN(Date.parse(docObj.expiresAt))) {
      let d; try { d = new Date(docObj.expiresAt).toLocaleDateString(lang === "ur" ? "ur-PK" : undefined, { day: "numeric", month: "long", year: "numeric" }); } catch { d = docObj.expiresAt.slice(0, 10); }
      $("valid-until").textContent = T("validUntil", { date: d });
    }
    const dirMode = lang === "ur" ? "rtl" : lang === "ur+en" ? "auto" : "";
    // The client's and studio's details exactly as the PDF prints them (plain text, never HTML).
    if (typeof docObj.details === "string" && docObj.details.trim()) {
      const sec = $("details"); sec.hidden = false;
      if (lang === "ur") sec.setAttribute("dir", "rtl");
      const box = $("details-body"); box.textContent = docObj.details;
      if (lang !== "en") box.setAttribute("dir", "auto");
    }
    const body = $("doc-body");
    body.textContent = "";
    if (lang === "ur") { body.setAttribute("dir", "rtl"); body.setAttribute("lang", "ur"); }
    kallosRenderMarkup(document, body, docObj.text, dirMode);
    if (typeof docObj.schedule === "string" && docObj.schedule.trim()) {
      const sec = $("schedule"); sec.hidden = false;
      if (lang === "ur") sec.setAttribute("dir", "rtl");
      kallosRenderMarkup(document, $("schedule-body"), docObj.schedule, dirMode);
    }
    const consent = $("consent-text");
    if (lang === "ur") consent.setAttribute("dir", "rtl");
    kallosRenderMarkup(document, consent, typeof docObj.consentText === "string" ? docObj.consentText : "", dirMode);
    $("name-hint").textContent = signer.name ? T("nameHint", { name: signer.name }) : "";
    show("s-doc");
    setupFontSize(); setupProgress(); setupPad(); updateSign();
  }

  // Text size A− / A+
  function setupFontSize() {
    const sizes = [16, 18, 20, 22, 25, 28, 32];
    let i = Number(store.get("kallos-fs"));
    if (!(i >= 0 && i < sizes.length)) i = 2;
    const apply = () => { document.documentElement.style.setProperty("--fs", sizes[i] + "px"); $("fs-down").disabled = i === 0; $("fs-up").disabled = i === sizes.length - 1; store.set("kallos-fs", String(i)); };
    $("fs-down").addEventListener("click", () => { if (i > 0) { i--; apply(); } });
    $("fs-up").addEventListener("click", () => { if (i < sizes.length - 1) { i++; apply(); } });
    apply();
  }

  // Reading progress + "read to the end" unlock
  function setupProgress() {
    const bar = $("progress-fill"), end = $("doc-end"), article = $("doc");
    const tick = () => {
      const r = article.getBoundingClientRect();
      const p = r.height <= 0 ? 1 : Math.min(1, Math.max(0, (window.innerHeight - r.top) / r.height));
      bar.style.transform = `scaleX(${p})`;
      $("progress").setAttribute("aria-valuenow", String(Math.round(p * 100)));
      if (!readDone && end.getBoundingClientRect().top <= window.innerHeight + 4) markRead();
    };
    window.addEventListener("scroll", tick, { passive: true });
    window.addEventListener("resize", tick);
    if ("IntersectionObserver" in window) new IntersectionObserver((es) => { if (es.some((e) => e.isIntersecting)) markRead(); }).observe(end);
    $("read-btn").addEventListener("click", () => { markRead(); $("sign-sec").scrollIntoView({ behavior: "smooth", block: "start" }); });
    tick();
  }
  function markRead() {
    if (readDone) return;
    readDone = true;
    $("read-btn").hidden = true;
    $("read-hint").textContent = T("readDone");
    $("read-hint").classList.add("ok");
    updateSign();
  }

  // Consent + name
  $("consent").addEventListener("change", () => {
    const on = $("consent").checked;
    $("consent").setAttribute("aria-checked", on ? "true" : "false");
    consentAt = on ? new Date().toISOString() : ""; updateSign();
  });
  const nameOK = () => !!docObj && kallosNormName($("typed-name").value) !== "" && kallosNormName($("typed-name").value) === kallosNormName((docObj.signer || {}).name);
  $("typed-name").addEventListener("input", () => { setErr("name-err", ""); updateSign(); });
  $("typed-name").addEventListener("blur", () => {
    const v = $("typed-name").value;
    if (v.trim() && !nameOK()) setErr("name-err", T("nameWrong", { name: (docObj.signer || {}).name || "" }));
  });

  function updateSign() {
    const missing = [];
    if (!readDone) missing.push("needRead");
    if (!consentAt) missing.push("needConsent");
    if (!nameOK()) missing.push("needName");
    if (!hasInk) missing.push(strokes.length ? "needBiggerSig" : "needSig");
    $("sign-btn").disabled = missing.length > 0;
    const list = $("missing"); list.textContent = "";
    if (missing.length) {
      list.appendChild(el("span", "t", T("stillNeeded") + " "));
      list.appendChild(el("span", "t", missing.map((k) => T(k)).join(lang === "en" ? ", " : "، ")));
    }
  }

  // ---------- Signature pad ----------
  const strokes = []; // points stored as fractions of canvas width (fixed 5:2 aspect) so resize keeps the ink
  let pad, ctx, cssW = 0, cssH = 0, active = null;
  const INK = "#1E1A16";
  function setupPad() {
    pad = $("pad"); ctx = pad.getContext("2d");
    const resize = () => {
      const r = pad.getBoundingClientRect();
      if (!r.width) return;
      cssW = r.width; cssH = r.height;
      const dpr = Math.min(3, window.devicePixelRatio || 1);
      pad.width = Math.round(cssW * dpr); pad.height = Math.round(cssH * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      redraw(ctx, cssW);
    };
    if ("ResizeObserver" in window) new ResizeObserver(resize).observe(pad); else window.addEventListener("resize", resize);
    resize();
    const pt = (e) => { const r = pad.getBoundingClientRect(); const p = e.pointerType === "pen" && e.pressure > 0 ? e.pressure : 0.5; return [(e.clientX - r.left) / r.width, (e.clientY - r.top) / r.width, p]; };
    pad.addEventListener("pointerdown", (e) => {
      if (active !== null || (e.pointerType === "mouse" && e.button !== 0)) return;
      e.preventDefault();
      active = e.pointerId;
      try { pad.setPointerCapture(e.pointerId); } catch { /* old browsers */ }
      strokes.push([pt(e)]);
      redrawLast();
    });
    pad.addEventListener("pointermove", (e) => {
      if (e.pointerId !== active) return;
      e.preventDefault();
      const evs = typeof e.getCoalescedEvents === "function" ? e.getCoalescedEvents() : [e];
      const s = strokes[strokes.length - 1];
      for (const ce of (evs.length ? evs : [e])) s.push(pt(ce));
      redrawLast();
    });
    const end = (e) => {
      if (e.pointerId !== active) return;
      active = null;
      hasInk = kallosInkOK(strokes, cssW);
      updateSign();
    };
    pad.addEventListener("pointerup", end);
    pad.addEventListener("pointercancel", end);
    pad.addEventListener("lostpointercapture", end);
    $("clear-btn").addEventListener("click", () => { strokes.length = 0; hasInk = false; redraw(ctx, cssW); updateSign(); });
  }
  // Smooth stroke: quadratic curves through midpoints; width follows pen pressure.
  function drawStroke(c, s, w) {
    const base = Math.max(1.6, w * 0.0065);
    c.strokeStyle = INK; c.fillStyle = INK; c.lineCap = "round"; c.lineJoin = "round";
    if (s.length === 1) { c.beginPath(); c.arc(s[0][0] * w, s[0][1] * w, base * 0.6, 0, Math.PI * 2); c.fill(); return; }
    for (let i = 1; i < s.length; i++) {
      const p0 = s[Math.max(0, i - 2)], p1 = s[i - 1], p2 = s[i];
      const m0 = [(p0[0] + p1[0]) / 2, (p0[1] + p1[1]) / 2], m1 = [(p1[0] + p2[0]) / 2, (p1[1] + p2[1]) / 2];
      c.lineWidth = base * (0.7 + (p1[2] + p2[2]) * 0.6);
      c.beginPath();
      c.moveTo((i === 1 ? p1[0] : m0[0]) * w, (i === 1 ? p1[1] : m0[1]) * w);
      c.quadraticCurveTo(p1[0] * w, p1[1] * w, m1[0] * w, m1[1] * w);
      if (i === s.length - 1) c.lineTo(p2[0] * w, p2[1] * w);
      c.stroke();
    }
  }
  function redraw(c, w) { c.clearRect(0, 0, w, w); for (const s of strokes) drawStroke(c, s, w); }
  function redrawLast() { redraw(ctx, cssW); }

  // Transparent PNG of the ink, cropped to the signature with a margin.
  function signaturePNG() {
    const W = 1200, H = 480;
    const c = document.createElement("canvas"); c.width = W; c.height = H;
    const g = c.getContext("2d"); redraw(g, W);
    let minX = 1, minY = 1, maxX = 0, maxY = 0;
    for (const s of strokes) for (const p of s) { minX = Math.min(minX, p[0]); maxX = Math.max(maxX, p[0]); minY = Math.min(minY, p[1]); maxY = Math.max(maxY, p[1]); }
    const pad2 = 24;
    const x0 = Math.max(0, Math.floor(minX * W) - pad2), y0 = Math.max(0, Math.floor(minY * W) - pad2);
    const x1 = Math.min(W, Math.ceil(maxX * W) + pad2), y1 = Math.min(H, Math.ceil(maxY * W) + pad2);
    const out = document.createElement("canvas"); out.width = Math.max(1, x1 - x0); out.height = Math.max(1, y1 - y0);
    out.getContext("2d").drawImage(c, x0, y0, out.width, out.height, 0, 0, out.width, out.height);
    return out.toDataURL("image/png").replace(/^data:image\/png;base64,/, "");
  }

  // ---------- Sign ----------
  $("sign-btn").addEventListener("click", async () => {
    updateSign();
    if ($("sign-btn").disabled) return;
    const btn = $("sign-btn");
    btn.disabled = true; btn.textContent = T("signing"); setErr("sign-err", "");
    let sealed;
    try {
      const payload = {
        v: 1, rid,
        textHash: await kallosTextHash(docObj.text, docObj.schedule, docObj.details),
        typedName: $("typed-name").value.replace(/\s+/g, " ").trim(),
        consentAt,
        signaturePNGBase64: signaturePNG(),
        userAgent: navigator.userAgent,
      };
      sealed = await kallosSealBox(docObj.appPublicKey, rid, payload);
    } catch {
      btn.textContent = T("sign"); setErr("sign-err", T("mismatch")); updateSign(); return;
    }
    let res, body = {};
    try {
      res = await fetch(`/api/requests/${rid}/sign`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ epk: sealed.epk, box: sealed.box, token }), cache: "no-store", credentials: "omit" });
      try { body = await res.json(); } catch { body = {}; }
    } catch {
      btn.textContent = T("sign"); setErr("sign-err", T("network")); updateSign(); return;
    }
    btn.textContent = T("sign");
    if (res.ok) {
      $("thanks-body").textContent = T("thanksBody", { studio: studioName });
      try { history.replaceState(null, "", location.pathname); } catch { /* ignore */ }
      docObj = null; strokes.length = 0;
      show("s-thanks"); return;
    }
    if (res.status === 409) { fatal("alreadySigned"); return; }
    if (res.status === 410) { fatal(body.error === "locked" ? "locked" : "expired"); return; }
    if (res.status === 404) { fatal("expired"); return; }
    if (res.status === 413) { setErr("sign-err", T("tooLarge")); updateSign(); return; }
    if (res.status === 429) { setErr("sign-err", T(body.error === "busy" ? "busy" : "tooMany")); updateSign(); return; }
    setErr("sign-err", T("serverError")); updateSign();
  });

  applyLang("en");
  show("s-code");
  codeInput.focus();
}

function buildPageScript() {
  const strings = JSON.stringify(STRINGS).replace(/</g, "\\u003c").replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");
  return `${PAGE_HELPERS.map((f) => f.toString()).join("\n")}\n(${pageMain.toString()})(${strings});`;
}

const PAGE_CSS = `
:root{--bg:#F4EFE6;--paper:#FBF8F2;--ink:#1E1A16;--muted:#6B6157;--line:#E2D8C8;--gold:#A8792E;--gold-ink:#7E5A1F;--brand:#A8792E;--bad:#9A2B1E;--ok:#2F6B3A;--fs:20px;
--serif:ui-serif,"New York","Iowan Old Style","Palatino Linotype",Palatino,Georgia,"Times New Roman",serif;
--sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
--urdu:"Noto Nastaliq Urdu","Jameel Noori Nastaleeq","Urdu Typesetting","Geeza Pro","Noto Naskh Arabic",serif;color-scheme:light}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font-family:var(--sans);font-size:18px;line-height:1.55}
:lang(ur){font-family:var(--urdu);line-height:2.1}
[hidden]{display:none!important}
.t,[data-t]{white-space:pre-line}
.wrap{max-width:720px;margin:0 auto;padding:20px 16px 64px}
#progress{position:fixed;top:0;left:0;right:0;height:4px;background:transparent;z-index:5}
#progress-fill{height:100%;background:var(--gold);transform:scaleX(0);transform-origin:left;transition:transform .12s linear}
[dir=rtl] #progress-fill{transform-origin:right}
.card{background:var(--paper);border:1px solid var(--line);border-radius:14px;padding:24px 20px;box-shadow:0 1px 0 rgba(30,26,22,.04),0 8px 28px rgba(30,26,22,.06)}
h1,h2,h3,.serif{font-family:var(--serif);font-weight:600;letter-spacing:.005em}
:lang(ur) h1,:lang(ur) h2,:lang(ur) h3{font-family:var(--urdu)}
h1{font-size:1.6em;line-height:1.2;margin:.2em 0 .3em}
.muted{color:var(--muted)}
.center{text-align:center}
.mark{width:44px;height:2px;background:var(--gold);margin:14px auto 18px;border:0}
.code-screen{min-height:86vh;display:flex;align-items:center}
.code-screen .card{width:100%;max-width:440px;margin:0 auto;text-align:center}
#code{display:block;width:100%;max-width:300px;margin:18px auto 8px;font:600 34px/1.2 ui-monospace,"SF Mono",Menlo,Consolas,monospace;letter-spacing:.45em;text-indent:.45em;text-align:center;padding:14px 8px;border:1.5px solid var(--line);border-radius:12px;background:#fff;color:var(--ink)}
#code:focus,input[type=text]:focus{outline:none;border-color:var(--gold);box-shadow:0 0 0 3px rgba(168,121,46,.22)}
.btn{appearance:none;border:0;border-radius:12px;background:var(--ink);color:#FBF8F2;font:600 18px/1.2 var(--sans);padding:15px 22px;min-height:52px;width:100%;cursor:pointer}
:lang(ur) .btn{font-family:var(--urdu)}
.btn:disabled{background:#CFC6B8;color:#6B6157;cursor:not-allowed}
.btn.gold{background:var(--gold);color:#fff}
.btn.gold:disabled{background:#D9CDB8;color:#7A6E60}
.btn.ghost{background:transparent;color:var(--gold-ink);border:1.5px solid var(--gold);width:auto;min-height:44px;padding:10px 16px;font-size:16px}
.err{color:var(--bad);background:#F6E3DE;border-radius:10px;padding:10px 12px;margin:12px 0 0;font-size:16px}
header.studio{display:flex;align-items:center;gap:14px;padding:6px 2px 18px;border-bottom:2px solid var(--brand);margin-bottom:18px}
header.studio img{width:56px;height:56px;object-fit:contain;border-radius:10px;background:#fff}
header.studio .name{font-family:var(--serif);font-size:20px;font-weight:600}
.tools{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin:6px 0 14px}
.fs{display:flex;gap:8px;align-items:center}
.fs button{appearance:none;border:1.5px solid var(--line);background:var(--paper);color:var(--ink);border-radius:10px;min-width:52px;min-height:44px;font:600 17px var(--serif);cursor:pointer}
.fs button:disabled{opacity:.4}
#doc{font-size:var(--fs);line-height:1.65}
:lang(ur) #doc,#doc[dir=rtl]{line-height:2.2}
#doc-body h2{font-size:1.25em;margin:1.4em 0 .4em}
#doc-body h3{font-size:1.08em;margin:1.2em 0 .3em}
#doc p{margin:.55em 0}
#doc ul,#doc ol{margin:.4em 0;padding-inline-start:1.4em}
#doc li{margin:.25em 0}
#doc strong{font-weight:700}
#schedule{margin-top:1.6em;padding-top:1em;border-top:1px solid var(--line)}
#details{margin:0 0 1.2em;padding:12px 14px;border:1px solid var(--line);border-radius:10px;background:#fff}
#details h2{font-size:1em;margin:0 0 .4em}
#details-body{font-size:.85em;line-height:1.5}
#doc-end{height:1px}
.readrow{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin:22px 0 4px;padding:14px 16px;border:1px dashed var(--line);border-radius:12px}
#read-hint{font-size:16px;color:var(--muted)}
#read-hint.ok{color:var(--ok);font-weight:600}
#read-hint.ok::before{content:"\\2713  "}
#sign-sec{margin-top:22px}
#consent-text{font-size:16px;color:var(--muted);margin:6px 0 10px}
#consent-text p{margin:.4em 0}
label.check{display:flex;gap:12px;align-items:flex-start;padding:14px;border:1.5px solid var(--line);border-radius:12px;background:#fff;cursor:pointer;font-weight:600}
label.check input{width:24px;height:24px;flex:none;margin:2px 0 0;accent-color:var(--gold)}
/* Build 79 (audit SIG-12): the consent is a switch, never a checkbox (owner rule). */
label.switchrow{align-items:center;justify-content:space-between}
input[role=switch]{appearance:none;-webkit-appearance:none;position:relative;width:52px;height:32px;flex:none;margin:0;border-radius:16px;background:#8C8276;cursor:pointer;transition:background .15s}
input[role=switch]::after{content:"";position:absolute;top:3px;inset-inline-start:3px;width:26px;height:26px;border-radius:50%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.3);transition:transform .15s}
input[role=switch]:checked{background:var(--ok)}
input[role=switch]:checked::after{transform:translateX(20px)}
[dir=rtl] input[role=switch]:checked::after{transform:translateX(-20px)}
input[role=switch]:focus-visible{outline:3px solid rgba(168,121,46,.45);outline-offset:2px}
@media (prefers-reduced-motion:reduce){input[role=switch],input[role=switch]::after{transition:none}}
.field{margin-top:18px}
.field label{display:block;font-weight:600;margin-bottom:6px}
input[type=text]{width:100%;font:20px/1.3 var(--sans);padding:14px;border:1.5px solid var(--line);border-radius:12px;background:#fff;color:var(--ink)}
:lang(ur) input[type=text]{font-family:var(--sans)}
.hint{font-size:15px;color:var(--muted);margin-top:6px}
.padwrap{position:relative;margin-top:6px}
#pad{display:block;width:100%;aspect-ratio:5/2;background:#fff;border:1.5px solid var(--line);border-radius:12px;touch-action:none;cursor:crosshair;-webkit-user-select:none;user-select:none}
.padline{position:absolute;left:8%;right:8%;bottom:24%;border-bottom:1px solid #DDD3C3;pointer-events:none}
.padrow{display:flex;justify-content:flex-end;margin-top:8px}
#missing{font-size:15px;color:var(--muted);margin:12px 0 0;min-height:1.4em}
.actions{margin-top:18px}
.thanks{min-height:80vh;display:flex;align-items:center}
.thanks .card{text-align:center;width:100%;max-width:480px;margin:0 auto;padding:36px 24px}
.seal{width:64px;height:64px;border-radius:50%;margin:0 auto 10px;border:2px solid var(--gold);display:flex;align-items:center;justify-content:center;color:var(--gold);font:600 30px var(--serif)}
.footer{margin-top:28px;text-align:center;font-size:13px;color:var(--muted)}
@media (min-width:640px){.wrap{padding-top:36px}.card{padding:32px 34px}}
`;

function pageHTML(nonce) {
  return `<!doctype html>
<html lang="en" dir="ltr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex, nofollow">
<meta name="referrer" content="no-referrer">
<meta name="format-detection" content="telephone=no">
<title>Agreement</title>
<style>${PAGE_CSS}</style>
</head>
<body>
<div id="progress" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0"><div id="progress-fill"></div></div>
<main class="wrap">
  <noscript><div class="card center"><p>Please turn on JavaScript to read and sign this agreement.</p></div></noscript>

  <section id="s-code" class="screen code-screen" hidden>
    <div class="card">
      <h1 data-t="codeTitle">Enter your code</h1>
      <p class="muted" lang="ur" dir="rtl" id="code-ur" style="margin:-.2em 0 .6em" hidden>‏اپنا کوڈ درج کریں</p>
      <p class="muted" data-t="codeHelp"></p>
      <form id="code-form" autocomplete="off" novalidate>
        <label for="code" class="muted" data-t="codeLabel" style="display:block;margin-top:14px;font-size:15px"></label>
        <input id="code" name="code" type="text" inputmode="numeric" pattern="[0-9]*" maxlength="6" autocomplete="one-time-code" enterkeyhint="go" dir="ltr" lang="en">
        <p id="code-err" class="err" role="alert" hidden></p>
        <div style="margin-top:16px"><button id="code-btn" class="btn" type="submit" disabled data-t="codeButton"></button></div>
      </form>
    </div>
  </section>

  <section id="s-doc" class="screen" hidden>
    <header class="studio">
      <img id="studio-logo" hidden alt="">
      <div class="name" id="studio-name"></div>
    </header>
    <article id="doc" class="card">
      <h1 id="doc-title"></h1>
      <p class="muted" id="prepared" style="margin:0"></p>
      <p class="muted" id="valid-until" style="margin:.2em 0 0;font-size:.8em"></p>
      <div class="tools">
        <span class="muted" style="font-size:15px" data-t="textSize"></span>
        <div class="fs" dir="ltr">
          <button id="fs-down" type="button" data-tl="smaller">A−</button>
          <button id="fs-up" type="button" data-tl="larger">A+</button>
        </div>
      </div>
      <hr class="mark" style="margin:6px 0 10px">
      <section id="details" hidden>
        <h2 data-t="details"></h2>
        <div id="details-body" class="t"></div>
      </section>
      <div id="doc-body"></div>
      <section id="schedule" hidden>
        <h2 data-t="schedule"></h2>
        <div id="schedule-body"></div>
      </section>
      <div id="doc-end"></div>
    </article>

    <div class="readrow">
      <span id="read-hint" data-t="readHint"></span>
      <button id="read-btn" class="btn ghost" type="button" data-t="readIt"></button>
    </div>

    <section id="sign-sec" class="card">
      <h2 data-t="signTitle" style="margin-top:0"></h2>
      <div id="consent-text"></div>
      <label class="check switchrow"><span data-t="consentLabel"></span><input id="consent" type="checkbox" role="switch" aria-checked="false"></label>
      <div class="field">
        <label for="typed-name" data-t="nameLabel"></label>
        <input id="typed-name" type="text" autocomplete="name" autocapitalize="words" spellcheck="false" dir="auto">
        <div class="hint" id="name-hint"></div>
        <p id="name-err" class="err" role="alert" hidden></p>
      </div>
      <div class="field">
        <label for="pad" data-t="sigLabel"></label>
        <div class="padwrap"><canvas id="pad"></canvas><div class="padline"></div></div>
        <div class="padrow"><button id="clear-btn" class="btn ghost" type="button" data-t="clear"></button></div>
      </div>
      <p id="missing" aria-live="polite"></p>
      <div class="actions"><button id="sign-btn" class="btn gold" type="button" disabled data-t="sign"></button></div>
      <p id="sign-err" class="err" role="alert" hidden></p>
    </section>
  </section>

  <section id="s-thanks" class="screen thanks" hidden>
    <div class="card">
      <div class="seal" aria-hidden="true">✓</div>
      <h1 data-t="thanks"></h1>
      <p id="thanks-body" style="font-size:20px" class="t"></p>
      <hr class="mark">
      <p class="muted" data-t="closeNote"></p>
    </div>
  </section>

  <section id="s-fatal" class="screen thanks" hidden>
    <div class="card"><p id="fatal-msg" class="t" style="font-size:20px;margin:0"></p></div>
  </section>
</main>
<script nonce="${nonce}">${buildPageScript()}</script>
</body>
</html>`;
}

function servePage() {
  const nonce = b64uEncode(crypto.getRandomValues(new Uint8Array(18)));
  const csp = [
    "default-src 'none'",
    `script-src 'nonce-${nonce}'`,
    "style-src 'unsafe-inline'",
    "img-src data: blob:",
    "connect-src 'self'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ].join("; ");
  return new Response(pageHTML(nonce), {
    status: 200,
    headers: { ...BASE_HEADERS, "Content-Security-Policy": csp, "Content-Type": "text/html; charset=utf-8" },
  });
}

// ---------------------------------------------------------------------------
// Build 78: "Tap to confirm" links for shoots
// ---------------------------------------------------------------------------
// The app makes a record (HMAC) with only an id and an expiry. The shoot's details (studio,
// greeting, day and time, place, what) travel in the link's #fragment, which browsers never
// send to a server: the page shows them, the Worker never sees them. The person taps one of
// three answers; the app fetches the answer (HMAC) and marks the shoot. They can change their
// answer until the link expires (at most 10 times).
//
//   POST   /api/confirms               app → create {cid, expiresAt}     (HMAC)
//   GET    /api/confirms/<cid>         app → {status, answeredAt, note}  (HMAC)
//   DELETE /api/confirms/<cid>         app → remove                      (HMAC)
//   GET    /c/<cid>                    the confirm page
//   POST   /api/confirms/<cid>/answer  page → {answer, note}
const CONFIRM_MAX_LIFETIME_S = 62 * 24 * 3600;   // a shoot up to two months away
const CONFIRM_MAX_ANSWERS = 10;
const CONFIRM_ANSWERS = ["confirmed", "cantMake", "newTime"];
const MAX_NOTE_CHARS = 300;
const confirmKey = (cid) => `c:${cid}`;

async function getConfirm(env, cid, host) {
  const rec = await env.SIGNING.get(confirmKey(cid), { type: "json" });
  if (rec && host !== undefined && rec.host && rec.host !== host) return null;
  return rec;
}
async function tryPutConfirm(env, cid, rec) {
  const ttl = Math.max(60, Math.ceil((rec.expiresAtMs - Date.now()) / 1000));
  try { await env.SIGNING.put(confirmKey(cid), JSON.stringify(rec), { expirationTtl: ttl }); return true; } catch { return false; }
}

async function handleConfirmCreate(request, env, path) {
  const body = await readBody(request, MAX_SMALL_BODY);
  if (body.tooBig) return err(413, "too_large", "Too large.");
  const bad = await checkHmac(request, env, path, body.bytes);
  if (bad) return bad;
  const o = parseJSON(body.bytes);
  if (!o) return err(400, "bad_json", "The request isn't valid JSON.");
  const { cid, expiresAt } = o;
  if (typeof cid !== "string" || !RID_RE.test(cid)) return err(400, "bad_cid", "cid must be 22 base64url characters.");
  const expMs = typeof expiresAt === "string" ? Date.parse(expiresAt) : NaN;
  if (!Number.isFinite(expMs)) return err(400, "bad_expiry", "expiresAt must be an ISO 8601 date.");
  const lifeS = (expMs - Date.now()) / 1000;
  if (lifeS < 60) return err(400, "bad_expiry", "expiresAt is in the past.");
  if (lifeS > CONFIRM_MAX_LIFETIME_S + LIFETIME_SLACK_S) return err(400, "bad_expiry", "expiresAt is more than 62 days away.");
  if (await getConfirm(env, cid)) return err(409, "exists", "A confirm link with this id already exists.");
  const rec = {
    v: 1, host: hostOf(request), status: "waiting", answers: 0, createdAt: new Date().toISOString(),
    expiresAtMs: Math.min(expMs, Date.now() + CONFIRM_MAX_LIFETIME_S * 1000),
  };
  if (!(await tryPutConfirm(env, cid, rec))) return busy();
  return json(201, { ok: true, cid, status: "waiting" });
}

async function handleConfirmStatus(request, env, path, cid) {
  const bad = await checkHmac(request, env, path, new Uint8Array(0));
  if (bad) return bad;
  const rec = await getConfirm(env, cid, hostOf(request));
  if (!rec) return err(404, "not_found", "No such confirm link.");
  const out = { status: rec.status };
  if (rec.answeredAt) out.answeredAt = rec.answeredAt;
  if (rec.note) out.note = rec.note;
  return json(200, out);
}

async function handleConfirmDelete(request, env, path, cid) {
  const bad = await checkHmac(request, env, path, new Uint8Array(0));
  if (bad) return bad;
  const rec = await getConfirm(env, cid, hostOf(request));
  if (!rec) return err(404, "not_found", "No such confirm link.");
  await env.SIGNING.delete(confirmKey(cid));
  return json(200, { ok: true });
}

async function handleConfirmAnswer(request, env, cid) {
  if (await rateLimited(request, "confirm")) return err(429, "too_many", "Too many tries. Please wait a minute.");
  const body = await readBody(request, MAX_SMALL_BODY);
  if (body.tooBig) return err(413, "too_large", "Too large.");
  const o = parseJSON(body.bytes);
  if (!o || !CONFIRM_ANSWERS.includes(o.answer)) return err(400, "bad_answer", "Choose an answer.");
  const rec = await getConfirm(env, cid, hostOf(request));
  if (!rec || Date.now() >= rec.expiresAtMs) return err(410, "expired", "This link has expired.");
  if ((rec.answers || 0) >= CONFIRM_MAX_ANSWERS) return err(409, "too_many_changes", "This answer can't be changed again.");
  let note = typeof o.note === "string" ? o.note.replace(/[\u0000-\u0008\u000B-\u001F\u007F]/g, "").trim() : "";
  if (note.length > MAX_NOTE_CHARS) note = note.slice(0, MAX_NOTE_CHARS);
  rec.status = o.answer;
  rec.answeredAt = new Date().toISOString();
  rec.answers = (rec.answers || 0) + 1;
  if (note) rec.note = note; else delete rec.note;
  if (!(await tryPutConfirm(env, cid, rec))) return busy();
  return json(200, { ok: true, status: rec.status });
}

// Runs in the browser. The details come from the #fragment; everything goes through textContent.
// Build 79 (audit SIG-21): Urdu words when the details say so ("l": "ur", sent only by a studio
// working in Pakistan), and every name or place the studio typed is marked dir="auto".
function confirmMain() {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const cid = (location.pathname.match(/^\/c\/([A-Za-z0-9_-]{22})\/?$/) || [])[1];
  let d = null;
  try {
    let s = location.hash.slice(1).replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    const bin = atob(s);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    d = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch { d = null; }
  const str = (v, max) => (typeof v === "string" ? v.slice(0, max) : "");
  if (!cid || !d || typeof d !== "object") { $("bad").hidden = false; return; }
  const urdu = d.l === "ur";
  const W = urdu ? {
    title: "اپنی شوٹ کی تصدیق کریں",
    hi: (who) => (who ? `السلام علیکم ${who}،` : "السلام علیکم،"),
    intro: "ہماری شوٹ کی تفصیلات یہ ہیں:",
    yes: "جی ہاں، میں آؤں گا/گی",
    other: "کیا وقت بدل سکتے ہیں؟",
    cant: "میں نہیں آ سکتا/سکتی",
    note: "کوئی بات لکھیں (اختیاری)",
    close: "اب آپ یہ صفحہ بند کر سکتے ہیں۔",
    change: "اپنا جواب بدلیں",
    photographer: "آپ کے فوٹوگرافر",
    done: {
      confirmed: (x) => ["پھر ملاقات ہوگی!", `تصدیق کا شکریہ۔ ${x} کو بتا دیا گیا ہے۔`],
      cantMake: (x) => ["بتانے کا شکریہ", `${x} کو بتا دیا گیا ہے کہ آپ نہیں آ سکتے۔`],
      newTime: (x) => ["شکریہ، ہم کوئی اور وقت طے کر لیں گے", `${x} کو بتا دیا گیا ہے اور وہ آپ سے رابطہ کریں گے۔`],
    },
    expired: "اس لنک کی مدت ختم ہو چکی ہے۔ براہ کرم اپنے فوٹوگرافر کو پیغام بھیجیں۔",
    capped: "یہ جواب اب مزید نہیں بدلا جا سکتا۔ براہ کرم اپنے فوٹوگرافر کو پیغام بھیجیں۔",
    wait: "براہ کرم ایک لمحہ انتظار کریں اور دوبارہ کوشش کریں۔",
    failed: "کچھ غلط ہو گیا۔ براہ کرم دوبارہ کوشش کریں۔",
    network: "سرور سے رابطہ نہیں ہو سکا۔ اپنا انٹرنیٹ چیک کریں اور دوبارہ کوشش کریں۔",
  } : {
    title: "Confirm your shoot",
    hi: (who) => (who ? `Hi ${who},` : "Hi,"),
    intro: "Here are the details for our shoot:",
    yes: "Yes, I'll be there",
    other: "Can we change the time?",
    cant: "I can't make it",
    note: "Add a note (optional)",
    close: "You can close this page now.",
    change: "Change my answer",
    photographer: "Your photographer",
    done: {
      confirmed: (x) => ["See you then!", `Thanks for confirming. ${x} has been told.`],
      cantMake: (x) => ["Thanks for letting us know", `${x} has been told you can't make it.`],
      newTime: (x) => ["Thanks, we'll find another time", `${x} has been told and will be in touch.`],
    },
    expired: "This link has expired. Please message your photographer instead.",
    capped: "This answer can't be changed again. Please message your photographer instead.",
    wait: "Please wait a moment and try again.",
    failed: "Something went wrong. Please try again.",
    network: "We couldn't reach the server. Check your connection and try again.",
  };
  if (urdu) { document.documentElement.lang = "ur"; document.documentElement.dir = "rtl"; }
  for (const id of ["intro", "yes", "other", "cant", "close", "change"]) $(id).textContent = W[id];
  $("note").placeholder = W.note;
  $("note").setAttribute("aria-label", W.note);
  const studio = str(d.s, 120), who = str(d.w, 80), when = str(d.t, 160), place = str(d.p, 200), what = str(d.k, 120), by = str(d.b, 120);
  $("studio").textContent = studio;
  $("hello").textContent = W.hi(who);
  $("when").textContent = when;
  if (place) { $("place").textContent = place; $("place-row").hidden = false; }
  if (what) { $("what").textContent = what; $("what-row").hidden = false; }
  $("sign").textContent = by || studio;
  $("main").hidden = false;
  document.title = studio ? `${studio} · ${W.title}` : W.title;

  const busy = (on) => { for (const b of document.querySelectorAll("button.answer")) b.disabled = on; };
  const show = (answer) => {
    const msg = W.done[answer](by || studio || W.photographer);
    $("done-title").textContent = msg[0];
    $("done-body").textContent = msg[1];
    $("ask").hidden = true;
    $("done").hidden = false;
  };
  async function send(answer) {
    $("err").hidden = true;
    busy(true);
    try {
      const r = await fetch(`/api/confirms/${cid}/answer`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ answer, note: $("note").value || "" }),
      });
      if (r.ok) { show(answer); return; }
      const e = await r.json().catch(() => ({}));
      $("err").textContent = r.status === 410 ? W.expired
        : r.status === 409 ? W.capped
        : r.status === 429 ? W.wait
        : (!urdu && e && e.message) || W.failed;
      $("err").hidden = false;
    } catch {
      $("err").textContent = W.network;
      $("err").hidden = false;
    } finally { busy(false); }
  }
  $("yes").addEventListener("click", () => send("confirmed"));
  $("cant").addEventListener("click", () => send("cantMake"));
  $("other").addEventListener("click", () => send("newTime"));
  $("change").addEventListener("click", () => { $("done").hidden = true; $("ask").hidden = false; });
}

const CONFIRM_CSS = `
:root{--bg:#F4EFE6;--paper:#FBF8F2;--ink:#1E1A16;--muted:#6B6157;--line:#E2D8C8;--gold:#A8792E;--gold-ink:#7E5A1F;--bad:#9A2B1E;--ok:#2F6B3A;
--serif:ui-serif,"New York","Iowan Old Style","Palatino Linotype",Palatino,Georgia,serif;
--sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;color-scheme:light}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:18px/1.55 var(--sans)}
[hidden]{display:none!important}
.wrap{max-width:480px;margin:0 auto;padding:28px 16px 48px;min-height:92vh;display:flex;align-items:center}
.card{width:100%;background:var(--paper);border:1px solid var(--line);border-radius:16px;padding:28px 22px;box-shadow:0 8px 28px rgba(30,26,22,.07)}
.studio{font:600 15px var(--sans);letter-spacing:.08em;text-transform:uppercase;color:var(--gold-ink);text-align:center}
.mark{width:44px;height:2px;background:var(--gold);margin:12px auto 18px;border:0}
h1{font:600 26px/1.2 var(--serif);margin:0 0 6px}
.row{display:flex;gap:12px;align-items:flex-start;padding:12px 0;border-top:1px solid var(--line)}
.row:first-of-type{border-top:0}
.ico{flex:none;width:26px;text-align:center;color:var(--gold);font-size:18px;line-height:1.5}
.big{font:600 20px/1.35 var(--serif)}
.btn{appearance:none;border:0;border-radius:12px;font:600 18px/1.2 var(--sans);padding:15px 18px;min-height:54px;width:100%;cursor:pointer;margin-top:10px}
.yes{background:var(--ink);color:#FBF8F2}
.alt{background:transparent;color:var(--ink);border:1.5px solid var(--line)}
.btn:disabled{opacity:.5;cursor:default}
textarea{width:100%;font:17px/1.4 var(--sans);padding:12px;border:1.5px solid var(--line);border-radius:12px;background:#fff;color:var(--ink);margin-top:16px;resize:vertical;min-height:52px}
textarea:focus{outline:none;border-color:var(--gold);box-shadow:0 0 0 3px rgba(168,121,46,.22)}
.err{color:var(--bad);background:#F6E3DE;border-radius:10px;padding:10px 12px;margin-top:12px;font-size:16px}
.seal{width:64px;height:64px;border-radius:50%;margin:0 auto 12px;border:2px solid var(--gold);display:flex;align-items:center;justify-content:center;color:var(--gold);font:600 30px var(--serif)}
.center{text-align:center}
.muted{color:var(--muted)}
.link{appearance:none;background:none;border:0;color:var(--gold-ink);font:600 16px var(--sans);text-decoration:underline;cursor:pointer;margin-top:14px}
.sign{margin-top:18px;color:var(--muted);font-size:16px}
`;

function confirmHTML(nonce) {
  return `<!doctype html>
<html lang="en" dir="ltr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex, nofollow">
<title>Confirm your shoot</title>
<style>${CONFIRM_CSS}</style>
</head>
<body>
<div class="wrap"><div class="card">
  <div id="bad" class="center" hidden><h1>Link incomplete</h1><p class="muted">Please open the full link you were sent, or reply to your photographer's message instead.</p></div>
  <div id="main" hidden>
    <div class="studio" id="studio" dir="auto"></div>
    <hr class="mark">
    <div id="ask">
      <h1 id="hello" dir="auto"></h1>
      <p class="muted" id="intro" style="margin:0 0 10px">Here are the details for our shoot:</p>
      <div class="row"><div class="ico" aria-hidden="true">&#9719;</div><div class="big" id="when" dir="auto"></div></div>
      <div class="row" id="place-row" hidden><div class="ico" aria-hidden="true">&#9906;</div><div id="place" dir="auto"></div></div>
      <div class="row" id="what-row" hidden><div class="ico" aria-hidden="true">&#9673;</div><div id="what" dir="auto"></div></div>
      <button class="btn yes answer" id="yes" type="button">Yes, I'll be there</button>
      <button class="btn alt answer" id="other" type="button">Can we change the time?</button>
      <button class="btn alt answer" id="cant" type="button">I can't make it</button>
      <textarea id="note" maxlength="300" placeholder="Add a note (optional)" aria-label="Add a note (optional)" dir="auto"></textarea>
      <div class="err" id="err" role="alert" hidden></div>
      <div class="sign" id="sign" dir="auto"></div>
    </div>
    <div id="done" class="center" hidden>
      <div class="seal" aria-hidden="true">&#10003;</div>
      <h1 id="done-title"></h1>
      <p class="muted" id="done-body" dir="auto"></p>
      <p class="muted" id="close" style="font-size:15px">You can close this page now.</p>
      <button class="link" id="change" type="button">Change my answer</button>
    </div>
  </div>
</div></div>
<script nonce="${nonce}">(${confirmMain.toString()})();</script>
</body>
</html>`;
}

function serveConfirmPage() {
  const nonce = b64uEncode(crypto.getRandomValues(new Uint8Array(18)));
  const csp = [
    "default-src 'none'", `script-src 'nonce-${nonce}'`, "style-src 'unsafe-inline'",
    "connect-src 'self'", "base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'",
  ].join("; ");
  return new Response(confirmHTML(nonce), {
    status: 200,
    headers: { ...BASE_HEADERS, "Content-Security-Policy": csp, "Content-Type": "text/html; charset=utf-8" },
  });
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------
async function route(request, env) {
  const url = new URL(request.url);
  if (url.protocol === "http:") {
    url.protocol = "https:";
    return new Response(null, { status: 308, headers: { ...BASE_HEADERS, Location: url.toString() } });
  }
  const path = url.pathname;
  const method = request.method.toUpperCase();
  if (!hostAllowed(env, url.hostname.toLowerCase())) return err(404, "not_found", "Not found.");

  if (path === "/robots.txt") return text(200, "User-agent: *\nDisallow: /\n");
  if (path === "/favicon.ico") return new Response(null, { status: 204, headers: BASE_HEADERS });
  if (path === "/" && (method === "GET" || method === "HEAD")) return text(200, "Kallos One signing address. Open the full link you were sent.\n");

  if (path === "/api/health") {
    if (method !== "GET" && method !== "HEAD") return err(405, "method", "Method not allowed.");
    // No auth. "ready" tells the app both the storage and the Connection Key are in place.
    const ready = !!env.SIGNING && typeof env.SIGN_KEY === "string" && env.SIGN_KEY.trim().length >= 16;
    // Build 78: "confirms" tells the app this copy has Tap to confirm links.
    // Build 79: "langHint" tells the app this copy accepts "#<key>.ur" links (audit SIG-11).
    return json(200, { ok: true, v: 1, ready, confirms: true, langHint: true });
  }

  if (!env.SIGNING) return err(500, "not_set_up", "This signing address isn't set up yet (the SIGNING storage isn't connected).");

  let m;
  if ((m = /^\/s\/([A-Za-z0-9_-]{22})\/?$/.exec(path))) {
    if (method !== "GET" && method !== "HEAD") return err(405, "method", "Method not allowed.");
    return servePage();
  }
  if ((m = /^\/c\/([A-Za-z0-9_-]{22})\/?$/.exec(path))) {
    if (method !== "GET" && method !== "HEAD") return err(405, "method", "Method not allowed.");
    return serveConfirmPage();
  }
  if (path === "/api/confirms") {
    if (method !== "POST") return err(405, "method", "Method not allowed.");
    return handleConfirmCreate(request, env, path);
  }
  if ((m = /^\/api\/confirms\/([^/]+)(\/answer)?$/.exec(path))) {
    const cid = m[1], sub = m[2] || "";
    if (!RID_RE.test(cid)) return err(404, "not_found", "No such confirm link.");
    if (sub === "/answer") return method === "POST" ? handleConfirmAnswer(request, env, cid) : err(405, "method", "Method not allowed.");
    if (method === "GET") return handleConfirmStatus(request, env, path, cid);
    if (method === "DELETE") return handleConfirmDelete(request, env, path, cid);
    return err(405, "method", "Method not allowed.");
  }
  if (path === "/api/requests") {
    if (method !== "POST") return err(405, "method", "Method not allowed.");
    return handleCreate(request, env, path);
  }
  if ((m = /^\/api\/requests\/([^/]+)(\/open|\/sign)?$/.exec(path))) {
    const rid = m[1], sub = m[2] || "";
    if (!RID_RE.test(rid)) return err(404, "not_found", "No such request.");
    if (sub === "/open") return method === "POST" ? handleOpen(request, env, rid) : err(405, "method", "Method not allowed.");
    if (sub === "/sign") return method === "POST" ? handleSign(request, env, rid) : err(405, "method", "Method not allowed.");
    if (method === "GET") return handleStatus(request, env, path, rid);
    if (method === "DELETE") return handleDelete(request, env, path, rid);
    return err(405, "method", "Method not allowed.");
  }
  return err(404, "not_found", "Not found.");
}

export default {
  async fetch(request, env, ctx) {
    try {
      return await route(request, env);
    } catch (e) {
      return err(500, "server_error", "Something went wrong.");
    }
  },
};
