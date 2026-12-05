// End-to-end test for the Kallos One signing Worker.
// Run:  node --test Website/remote-signing/test.mjs     (Node 20+)
//
// The "app side" here is written independently of worker.js (plain WebCrypto), so it checks
// the wire protocol in FIX-RULES-71.md, not just that the worker agrees with itself.
// The "page side" uses the exact functions the signing page runs (exported as _test).

import { test } from "node:test";
import assert from "node:assert/strict";
import worker, { _test as page } from "./worker.js";

const { subtle } = globalThis.crypto;
const enc = new TextEncoder();
const dec = new TextDecoder();

// ---------- clock control ----------
const realNow = Date.now.bind(Date);
let clockOffsetMs = 0;
Date.now = () => realNow() + clockOffsetMs;
const nowS = () => Math.floor(Date.now() / 1000);

// ---------- in-memory KV (get/put/delete with expirationTtl) ----------
class MemoryKV {
  constructor() { this.m = new Map(); this.writes = 0; this.failPuts = 0; }
  async get(key, opt) {
    const e = this.m.get(key);
    if (!e) return null;
    if (e.exp && Date.now() >= e.exp) { this.m.delete(key); return null; }
    const type = typeof opt === "string" ? opt : opt && opt.type;
    return type === "json" ? JSON.parse(e.v) : e.v;
  }
  async put(key, value, opt) {
    if (opt && opt.expirationTtl !== undefined && opt.expirationTtl < 60) throw new Error("KV: expirationTtl must be >= 60");
    if (this.failPuts > 0) { this.failPuts--; throw new Error("KV PUT failed: 429 Too Many Requests"); }
    this.writes++;
    this.m.set(key, { v: String(value), exp: opt && opt.expirationTtl ? Date.now() + opt.expirationTtl * 1000 : 0 });
  }
  async delete(key) { this.m.delete(key); }
}

// ---------- app-side helpers (independent implementation) ----------
const b64u = (u8) => Buffer.from(u8).toString("base64url");
const unb64u = (s) => new Uint8Array(Buffer.from(s, "base64url"));
const hex = (buf) => Buffer.from(new Uint8Array(buf)).toString("hex");
const sha256hex = async (data) => hex(await subtle.digest("SHA-256", typeof data === "string" ? enc.encode(data) : data));
const randRid = () => b64u(crypto.getRandomValues(new Uint8Array(16))); // 22 chars

const SIGN_KEY = b64u(crypto.getRandomValues(new Uint8Array(32))); // "Make a Connection Key"
const DOMAIN = "kallos-sign.example.workers.dev";

async function hmacHeaders(method, path, bodyBytes, { key = SIGN_KEY, time = nowS(), keyBytes } = {}) {
  const k = await subtle.importKey("raw", keyBytes || enc.encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const msg = `${time}\n${method}\n${path}\n${await sha256hex(bodyBytes)}`;
  return { "X-Kallos-Time": String(time), "X-Kallos-Sig": hex(await subtle.sign("HMAC", k, enc.encode(msg))) };
}

function makeEnv() { page.resetRateLimits(); return { SIGNING: new MemoryKV(), SIGN_KEY }; }

async function call(env, method, path, { body, headers = {}, ip = "203.0.113.7", country = "AU", scheme = "https", host = DOMAIN } = {}) {
  const init = { method, headers: { "CF-Connecting-IP": ip, ...headers } };
  if (body !== undefined) {
    init.body = typeof body === "string" || body instanceof Uint8Array ? body : JSON.stringify(body);
    init.headers["Content-Type"] = "application/json";
  }
  const req = new Request(`${scheme}://${host}${path}`, init);
  Object.defineProperty(req, "cf", { value: { country } });
  const res = await worker.fetch(req, env, {});
  const ct = res.headers.get("Content-Type") || "";
  const data = ct.includes("json") ? await res.json() : await res.text();
  return { status: res.status, data, headers: res.headers };
}

async function appCall(env, method, path, bodyObj, opts = {}) {
  const bytes = bodyObj === undefined ? new Uint8Array(0) : enc.encode(JSON.stringify(bodyObj));
  const headers = { ...(await hmacHeaders(method, path, bytes, opts)), ...(opts.headers || {}) };
  return call(env, method, path, { body: bodyObj === undefined ? undefined : bytes, headers, host: opts.host });
}

const TEXT = "# Client Agreement\n\nThis agreement is between **Studio** and the Client.\n\n## Fees\n- Deposit 30%\n- Balance on the day\n1. First\n2. Second\n<img src=x onerror=alert(1)>";
const SCHEDULE = "10:00 Getting ready\n14:00 Ceremony";

// Build a request exactly as the app would. Returns everything the app keeps.
const DETAILS = "Client: Sara Khan\nEmail: sara@example.com\nSigned for the Client by: Sara Khan, Director";

async function appMakeRequest(env, { language = "en", expiresInS = 7 * 86400, text = TEXT, schedule = SCHEDULE, details = DETAILS, padDoc = 0 } = {}) {
  const rid = randRid();
  const code = String(Math.floor(Math.random() * 1e6)).padStart(6, "0");
  const K = crypto.getRandomValues(new Uint8Array(32));
  const kp = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const appPub = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
  assert.equal(appPub.length, 65);
  const expiresAt = new Date(Date.now() + expiresInS * 1000).toISOString();
  const textHash = await sha256hex(text + "\n" + (schedule ?? "") + "\n" + (details ?? ""));
  const docObj = {
    v: 1, kind: "client", title: "Client Agreement",
    studio: { name: "Ahmad Junaid Photography", brandHex: "#A8792E", logoPNGBase64: "iVBORw0KGgo=" + "A".repeat(padDoc) },
    signer: { name: "Sara  Khan", role: "Client" },
    language, text, ...(schedule != null ? { schedule } : {}), ...(details != null ? { details } : {}),
    consentText: "I agree that my electronic signature is as valid as a handwritten one.",
    textHash, appPublicKey: b64u(appPub), expiresAt,
  };
  const aes = await subtle.importKey("raw", K, "AES-GCM", false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv }, aes, enc.encode(JSON.stringify(docObj))));
  const blob = new Uint8Array(12 + ct.length); blob.set(iv); blob.set(ct, 12);
  const body = { rid, doc: b64u(blob), codeHash: await sha256hex(`${rid}:${code}`), expiresAt };
  const res = await appCall(env, "POST", "/api/requests", body);
  return { res, rid, code, K, kp, textHash, docObj, link: `https://${DOMAIN}/s/${rid}#${b64u(K)}` };
}

// App: decrypt the box with its private key (ECDH + HKDF-SHA256, salt rid, info "kallos-sign-v1").
async function appOpenBox(kp, rid, epkB64u, boxB64u) {
  const epk = await subtle.importKey("raw", unb64u(epkB64u), { name: "ECDH", namedCurve: "P-256" }, false, []);
  const bits = await subtle.deriveBits({ name: "ECDH", public: epk }, kp.privateKey, 256);
  const hk = await subtle.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
  const key = await subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: enc.encode(rid), info: enc.encode("kallos-sign-v1") },
    hk, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  const box = unb64u(boxB64u);
  const pt = await subtle.decrypt({ name: "AES-GCM", iv: box.subarray(0, 12) }, key, box.subarray(12));
  return JSON.parse(dec.decode(pt));
}

// Page: open with the code, decrypt with the fragment key.
async function pageOpen(env, rid, code, opts) {
  return call(env, "POST", `/api/requests/${rid}/open`, { body: { code }, ...(opts || {}) });
}

const wrongCode = (code) => String((Number(code) + 1) % 1e6).padStart(6, "0");

// =====================================================================

test("health needs no auth and says ready", async () => {
  const r = await call(makeEnv(), "GET", "/api/health");
  assert.equal(r.status, 200);
  assert.deepEqual(r.data, { ok: true, v: 1, ready: true, confirms: true, langHint: true });
  const r2 = await call({ SIGNING: new MemoryKV() }, "GET", "/api/health");
  assert.equal(r2.data.ready, false);
});

test("signing page: same HTML, strict headers, nonce CSP, no external requests, script parses", async () => {
  const env = makeEnv();
  const r = await call(env, "GET", `/s/${randRid()}`);
  assert.equal(r.status, 200);
  const h = r.headers;
  assert.equal(h.get("Cache-Control"), "no-store");
  assert.match(h.get("X-Robots-Tag"), /noindex/);
  assert.equal(h.get("Referrer-Policy"), "no-referrer");
  const csp = h.get("Content-Security-Policy");
  for (const part of ["default-src 'none'", "style-src 'unsafe-inline'", "img-src data: blob:", "connect-src 'self'", "form-action 'none'", "frame-ancestors 'none'"]) {
    assert.ok(csp.includes(part), part);
  }
  const nonce = /script-src 'nonce-([A-Za-z0-9_-]+)'/.exec(csp)[1];
  assert.ok(r.data.includes(`<script nonce="${nonce}">`));
  assert.ok(!/(src|href)\s*=\s*["']?(https?:)?\/\//i.test(r.data), "no external src/href");
  assert.ok(!/@import|url\(\s*["']?https?:/i.test(r.data), "no external CSS");
  assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML|document\.write/.test(r.data), "no HTML sinks");
  const script = r.data.split(`<script nonce="${nonce}">`)[1].split("</script>")[0];
  assert.doesNotThrow(() => new Function(script));
  // new nonce each time
  const r2 = await call(env, "GET", `/s/${randRid()}`);
  assert.notEqual(/nonce-([^']+)/.exec(r2.headers.get("Content-Security-Policy"))[1], nonce);
});

test("http redirects to https; unknown paths 404", async () => {
  const env = makeEnv();
  const r = await call(env, "GET", "/s/" + randRid(), { scheme: "http" });
  assert.equal(r.status, 308);
  assert.ok(r.headers.get("Location").startsWith("https://"));
  assert.equal((await call(env, "GET", "/nope")).status, 404);
  assert.equal((await call(env, "GET", "/s/short")).status, 404);
});

test("whole flow: create → wrong code → open → decrypt → sign → collect → delete", async () => {
  const env = makeEnv();
  const app = await appMakeRequest(env);
  assert.equal(app.res.status, 201);
  assert.equal(app.res.data.status, "waiting");

  let st = await appCall(env, "GET", `/api/requests/${app.rid}`);
  assert.equal(st.status, 200);
  assert.equal(st.data.status, "waiting");
  assert.equal(st.data.box, undefined);

  // page side: one wrong code first
  let o = await pageOpen(env, app.rid, wrongCode(app.code));
  assert.equal(o.status, 403);
  assert.equal(o.data.error, "wrong_code");
  assert.equal(o.data.attemptsLeft, 2);

  o = await pageOpen(env, app.rid, app.code);
  assert.equal(o.status, 200);
  assert.ok(o.data.token);
  const keyFromFragment = new URL(app.link).hash.slice(1);
  assert.equal(keyFromFragment.length, 43);
  const doc = await page.kallosDecryptDoc(keyFromFragment, o.data.doc);
  assert.deepEqual(doc, app.docObj);
  assert.equal(await page.kallosTextHash(doc.text, doc.schedule, doc.details), app.textHash);
  assert.equal(page.kallosNormName("  sara KHAN "), page.kallosNormName(doc.signer.name));

  st = await appCall(env, "GET", `/api/requests/${app.rid}`);
  assert.equal(st.data.status, "opened");

  // sign without the page token is refused
  const payload = {
    v: 1, rid: app.rid, textHash: await page.kallosTextHash(doc.text, doc.schedule, doc.details), typedName: "Sara Khan",
    consentAt: new Date().toISOString(), signaturePNGBase64: Buffer.from("fake png").toString("base64"), userAgent: "node-test",
  };
  const sealed = await page.kallosSealBox(doc.appPublicKey, app.rid, payload);
  assert.equal(unb64u(sealed.epk).length, 65);
  let s = await call(env, "POST", `/api/requests/${app.rid}/sign`, { body: { ...sealed, token: "x".repeat(22) } });
  assert.equal(s.status, 403);

  s = await call(env, "POST", `/api/requests/${app.rid}/sign`, { body: { ...sealed, token: o.data.token }, ip: "198.51.100.9", country: "PK" });
  assert.equal(s.status, 200);

  // only one sign
  s = await call(env, "POST", `/api/requests/${app.rid}/sign`, { body: { ...sealed, token: o.data.token } });
  assert.equal(s.status, 409);
  // and the page can't open it again
  assert.equal((await pageOpen(env, app.rid, app.code)).status, 409);

  // the document is gone from storage once signed
  const raw = JSON.parse((await env.SIGNING.m.get(`r:${app.rid}`)).v);
  assert.equal(raw.doc, undefined);
  assert.equal(raw.codeHash, undefined);

  // collect
  st = await appCall(env, "GET", `/api/requests/${app.rid}`);
  assert.equal(st.status, 200);
  assert.equal(st.data.status, "signed");
  assert.equal(st.data.ip, "198.51.100.9");
  assert.equal(st.data.country, "PK");
  assert.ok(!isNaN(Date.parse(st.data.signedAt)));
  const got = await appOpenBox(app.kp, app.rid, st.data.epk, st.data.box);
  assert.deepEqual(got, payload);
  assert.equal(got.textHash, app.textHash, "content fingerprint matched");

  // delete → gone
  assert.equal((await appCall(env, "DELETE", `/api/requests/${app.rid}`)).status, 200);
  assert.equal((await appCall(env, "GET", `/api/requests/${app.rid}`)).status, 404);
  assert.equal((await appCall(env, "DELETE", `/api/requests/${app.rid}`)).status, 404);
});

test("no schedule and no details hash as text + \"\\n\\n\"; Urdu doc round-trips", async () => {
  const env = makeEnv();
  const app = await appMakeRequest(env, { language: "ur", schedule: null, details: null, text: "# معاہدہ\nیہ معاہدہ **اسٹوڈیو** اور کلائنٹ کے درمیان ہے۔" });
  assert.equal(app.res.status, 201);
  const o = await pageOpen(env, app.rid, app.code);
  const doc = await page.kallosDecryptDoc(b64u(app.K), o.data.doc);
  assert.equal(doc.language, "ur");
  assert.equal(await page.kallosTextHash(doc.text, doc.schedule, doc.details), await sha256hex(doc.text + "\n\n"));
});

test("details are part of the fingerprint: changing them changes textHash", async () => {
  const h = (d) => page.kallosTextHash("T", "S", d);
  assert.equal(await h("D"), await sha256hex("T\nS\nD"));
  assert.notEqual(await h("Client: A"), await h("Client: B"));
  assert.equal(await h(undefined), await h(null));
  assert.equal(await h(undefined), await sha256hex("T\nS\n"));
  // the page renders details with textContent, never as HTML
  const script = page.pageScript();
  assert.ok(script.includes('$("details-body"); box.textContent = docObj.details'));
});

test("three wrong codes delete the request (410), right code no longer works", async () => {
  const env = makeEnv();
  const app = await appMakeRequest(env);
  const w = wrongCode(app.code);
  assert.equal((await pageOpen(env, app.rid, w)).data.attemptsLeft, 2);
  assert.equal((await pageOpen(env, app.rid, w)).data.attemptsLeft, 1);
  const third = await pageOpen(env, app.rid, w);
  assert.equal(third.status, 410);
  assert.equal(third.data.error, "locked");
  const after = await pageOpen(env, app.rid, app.code);
  assert.equal(after.status, 410);
  const raw = JSON.parse((await env.SIGNING.m.get(`r:${app.rid}`)).v);
  assert.equal(raw.doc, undefined, "document deleted");
  const st = await appCall(env, "GET", `/api/requests/${app.rid}`);
  assert.equal(st.status, 410);
  assert.equal(st.data.status, "expired");
  assert.equal(st.data.reason, "too_many_wrong_codes");
});

test("right code resets the wrong-code count", async () => {
  const env = makeEnv();
  const app = await appMakeRequest(env);
  const w = wrongCode(app.code);
  await pageOpen(env, app.rid, w); await pageOpen(env, app.rid, w);
  assert.equal((await pageOpen(env, app.rid, app.code)).status, 200);
  assert.equal((await pageOpen(env, app.rid, w)).data.attemptsLeft, 2);
});

test("expiry: the request and its locked document are deleted when it expires (404 for app and page)", async () => {
  const env = makeEnv();
  const app = await appMakeRequest(env, { expiresInS: 3600 });
  assert.equal(app.res.status, 201);
  // stored for exactly the link's lifetime
  const e = env.SIGNING.m.get(`r:${app.rid}`);
  assert.ok(Math.abs(e.exp - Date.parse(app.docObj.expiresAt)) < 2000, "KV TTL = expiry");
  try {
    clockOffsetMs = 3601 * 1000;
    assert.equal((await appCall(env, "GET", `/api/requests/${app.rid}`)).status, 404);
    assert.equal((await pageOpen(env, app.rid, app.code)).status, 404);
    assert.equal(env.SIGNING.m.size, 0, "nothing kept");
  } finally { clockOffsetMs = 0; }
});

test("too many wrong codes: only a small note (no document) outlives the expiry", async () => {
  const env = makeEnv();
  const app = await appMakeRequest(env, { expiresInS: 3600 });
  const w = wrongCode(app.code);
  for (let i = 0; i < 3; i++) await pageOpen(env, app.rid, w);
  try {
    clockOffsetMs = 2 * 3600 * 1000;
    const st = await appCall(env, "GET", `/api/requests/${app.rid}`);
    assert.equal(st.status, 410);
    assert.equal(st.data.reason, "too_many_wrong_codes");
    const raw = JSON.parse(env.SIGNING.m.get(`r:${app.rid}`).v);
    assert.equal(raw.doc, undefined);
    assert.equal(raw.codeHash, undefined);
  } finally { clockOffsetMs = 0; }
});

test("rate-limit counters forget the IP after 2 minutes", async () => {
  const env = makeEnv();
  await pageOpen(env, randRid(), "123456", { ip: "192.0.2.99" });
  try {
    clockOffsetMs = 121 * 1000;
    await pageOpen(env, randRid(), "123456", { ip: "192.0.2.100" });
  } finally { clockOffsetMs = 0; }
  // only the newest IP is still remembered
  assert.equal(page.rateLimitKeys().some((k) => k.includes("192.0.2.99")), false);
  assert.equal(page.rateLimitKeys().some((k) => k.includes("192.0.2.100")), true);
});

test("signed box outlives the link's expiry so the app can still collect", async () => {
  const env = makeEnv();
  const app = await appMakeRequest(env, { expiresInS: 3600 });
  const o = await pageOpen(env, app.rid, app.code);
  const doc = await page.kallosDecryptDoc(b64u(app.K), o.data.doc);
  const sealed = await page.kallosSealBox(doc.appPublicKey, app.rid, { v: 1, rid: app.rid, textHash: doc.textHash });
  assert.equal((await call(env, "POST", `/api/requests/${app.rid}/sign`, { body: { ...sealed, token: o.data.token } })).status, 200);
  try {
    clockOffsetMs = 10 * 86400 * 1000;
    const st = await appCall(env, "GET", `/api/requests/${app.rid}`);
    assert.equal(st.status, 200);
    assert.equal(st.data.status, "signed");
  } finally { clockOffsetMs = 0; }
});

test("HMAC: Test Connection (404 = connected), wrong key 401, tampered body 401, clock skew 401", async () => {
  const env = makeEnv();
  const rid = randRid();
  assert.equal((await appCall(env, "GET", `/api/requests/${rid}`)).status, 404);
  const wrong = await appCall(env, "GET", `/api/requests/${rid}`, undefined, { key: b64u(crypto.getRandomValues(new Uint8Array(32))) });
  assert.equal(wrong.status, 401);
  assert.equal(wrong.data.error, "unauthorized");
  // decoded-bytes form of the same key is also accepted
  assert.equal((await appCall(env, "GET", `/api/requests/${rid}`, undefined, { keyBytes: unb64u(SIGN_KEY) })).status, 404);
  // no headers
  assert.equal((await call(env, "GET", `/api/requests/${rid}`)).status, 401);
  // signature for a different path
  const hdr = await hmacHeaders("GET", `/api/requests/${randRid()}`, new Uint8Array(0));
  assert.equal((await call(env, "GET", `/api/requests/${rid}`, { headers: hdr })).status, 401);
  // tampered body
  const body = enc.encode(JSON.stringify({ rid, doc: "A".repeat(64), codeHash: "0".repeat(64), expiresAt: new Date(Date.now() + 86400e3).toISOString() }));
  const h2 = await hmacHeaders("POST", "/api/requests", body);
  const tampered = enc.encode(dec.decode(body).replace("A".repeat(64), "B".repeat(64)));
  assert.equal((await call(env, "POST", "/api/requests", { body: tampered, headers: h2 })).status, 401);
  // clock skew
  for (const off of [-301, 301]) {
    const r = await appCall(env, "GET", `/api/requests/${rid}`, undefined, { time: nowS() + off });
    assert.equal(r.status, 401);
    assert.equal(r.data.error, "clock_skew");
  }
  assert.equal((await appCall(env, "GET", `/api/requests/${rid}`, undefined, { time: nowS() - 290 })).status, 404);
  // missing SIGN_KEY → not set up
  const r = await appCall({ SIGNING: new MemoryKV() }, "GET", `/api/requests/${rid}`);
  assert.equal(r.status, 500);
  assert.equal(r.data.error, "not_set_up");
});

test("create validation: rid, codeHash, expiry, duplicates, sizes", async () => {
  const env = makeEnv();
  const good = { rid: randRid(), doc: "A".repeat(64), codeHash: "a".repeat(64), expiresAt: new Date(Date.now() + 86400e3).toISOString() };
  assert.equal((await appCall(env, "POST", "/api/requests", { ...good, rid: "short" })).status, 400);
  assert.equal((await appCall(env, "POST", "/api/requests", { ...good, codeHash: "xyz" })).status, 400);
  assert.equal((await appCall(env, "POST", "/api/requests", { ...good, expiresAt: new Date(Date.now() - 1000).toISOString() })).status, 400);
  assert.equal((await appCall(env, "POST", "/api/requests", { ...good, expiresAt: new Date(Date.now() + 16 * 86400e3).toISOString() })).status, 400);
  assert.equal((await appCall(env, "POST", "/api/requests", { ...good, expiresAt: "soon" })).status, 400);
  assert.equal((await appCall(env, "POST", "/api/requests", good)).status, 201);
  assert.equal((await appCall(env, "POST", "/api/requests", good)).status, 409);
  // 14 days exactly is allowed
  assert.equal((await appCall(env, "POST", "/api/requests", { ...good, rid: randRid(), expiresAt: new Date(Date.now() + 14 * 86400e3).toISOString() })).status, 201);
  // doc over 2 MB
  const big = await appMakeRequest(env, { padDoc: 2 * 1024 * 1024 });
  assert.equal(big.res.status, 413);
  // ~1.9 MB is fine
  const ok = await appMakeRequest(env, { padDoc: 1900 * 1024 });
  assert.equal(ok.res.status, 201);
});

test("sign validation: needs open first, box ≤ 1 MB, epk 65 bytes", async () => {
  const env = makeEnv();
  const app = await appMakeRequest(env);
  const epk = b64u(new Uint8Array(65).fill(4));
  // before open
  assert.equal((await call(env, "POST", `/api/requests/${app.rid}/sign`, { body: { epk, box: b64u(new Uint8Array(64)), token: "x" } })).status, 403);
  const o = await pageOpen(env, app.rid, app.code);
  const token = o.data.token;
  assert.equal((await call(env, "POST", `/api/requests/${app.rid}/sign`, { body: { epk: b64u(new Uint8Array(33)), box: b64u(new Uint8Array(64)), token } })).status, 400);
  const tooBig = b64u(new Uint8Array(1024 * 1024 + 1));
  assert.equal((await call(env, "POST", `/api/requests/${app.rid}/sign`, { body: { epk, box: tooBig, token } })).status, 413);
  // still signable afterwards
  const doc = await page.kallosDecryptDoc(b64u(app.K), o.data.doc);
  const sealed = await page.kallosSealBox(doc.appPublicKey, app.rid, { v: 1 });
  assert.equal((await call(env, "POST", `/api/requests/${app.rid}/sign`, { body: { ...sealed, token } })).status, 200);
});

test("open: bad code format is 400 and doesn't count; unknown rid 404", async () => {
  const env = makeEnv();
  const app = await appMakeRequest(env);
  assert.equal((await pageOpen(env, app.rid, "12ab56")).status, 400);
  assert.equal((await pageOpen(env, app.rid, wrongCode(app.code))).data.attemptsLeft, 2);
  assert.equal((await pageOpen(env, randRid(), "123456")).status, 404);
});

test("unknown rids never write to KV (open, sign, wrong codes, rate limit)", async () => {
  const env = makeEnv();
  const before = env.SIGNING.writes;
  for (let i = 0; i < 15; i++) assert.equal((await pageOpen(env, randRid(), "123456", { ip: "192.0.2.50" })).status, 404);
  const epk = b64u(new Uint8Array(65).fill(4));
  assert.equal((await call(env, "POST", `/api/requests/${randRid()}/sign`, { body: { epk, box: b64u(new Uint8Array(64)), token: "x" }, ip: "192.0.2.50" })).status, 404);
  assert.equal(env.SIGNING.writes, before, "no KV writes");
  assert.equal(env.SIGNING.m.size, 0, "nothing stored");
  // wrong codes on a real rid are counted on the request (one write each)
  const app = await appMakeRequest(env);
  const w0 = env.SIGNING.writes;
  await pageOpen(env, app.rid, wrongCode(app.code));
  assert.equal(env.SIGNING.writes, w0 + 1);
  assert.ok([...env.SIGNING.m.keys()].every((k) => k.startsWith("r:")), "no rate-limit keys in KV");
});

test("rate limit: 20 page calls per IP per minute, then 429; other IPs unaffected", async () => {
  const env = makeEnv();
  const rid = randRid();
  for (let i = 0; i < 20; i++) assert.equal((await pageOpen(env, rid, "123456", { ip: "192.0.2.1" })).status, 404);
  assert.equal((await pageOpen(env, rid, "123456", { ip: "192.0.2.1" })).status, 429);
  assert.equal((await pageOpen(env, rid, "123456", { ip: "192.0.2.2" })).status, 404);
  try {
    clockOffsetMs = 61 * 1000;
    assert.equal((await pageOpen(env, rid, "123456", { ip: "192.0.2.1" })).status, 404);
  } finally { clockOffsetMs = 0; }
});

test("rate limit uses the Cache API when there is one (shared beyond this Worker's memory)", async () => {
  class FakeCache {
    constructor() { this.m = new Map(); this.puts = 0; }
    async match(req) { const v = this.m.get(req.url); return v === undefined ? undefined : new Response(v); }
    async put(req, res) { this.puts++; assert.match(res.headers.get("Cache-Control"), /max-age=120/); this.m.set(req.url, await res.text()); }
  }
  const fake = new FakeCache();
  const had = Object.getOwnPropertyDescriptor(globalThis, "caches");
  Object.defineProperty(globalThis, "caches", { value: { default: fake }, configurable: true, writable: true });
  try {
    const env = makeEnv();
    const rid = randRid();
    for (let i = 0; i < 20; i++) await pageOpen(env, rid, "123456", { ip: "192.0.2.77" });
    assert.equal(fake.puts, 20);
    // another Worker instance (empty memory) still sees the count through the cache
    page.resetRateLimits();
    assert.equal((await pageOpen(env, rid, "123456", { ip: "192.0.2.77" })).status, 429);
    assert.equal(env.SIGNING.writes, 0);
  } finally {
    if (had) Object.defineProperty(globalThis, "caches", had); else delete globalThis.caches;
  }
});

test("a KV write refused (1 write a second per key) answers 429 busy, not 500", async () => {
  const env = makeEnv();
  const app = await appMakeRequest(env);
  env.SIGNING.failPuts = 1;
  const o = await pageOpen(env, app.rid, app.code);
  assert.equal(o.status, 429);
  assert.equal(o.data.error, "busy");
  assert.equal((await pageOpen(env, app.rid, app.code)).status, 200);
  // create too
  env.SIGNING.failPuts = 1;
  const again = await appMakeRequest(env);
  assert.equal(again.res.status, 429);
  assert.equal(again.res.data.error, "busy");
});

test("signature size rule: a dot or a tiny scribble isn't a signature", () => {
  const ok = page.kallosInkOK;
  assert.equal(ok([], 300), false);
  assert.equal(ok([[[0.5, 0.2, 0.5]]], 300), false, "single dot");
  assert.equal(ok([[[0.5, 0.2, 0.5]], [[0.52, 0.2, 0.5]]], 300), false, "two dots 6 px apart");
  assert.equal(ok([[[0.1, 0.1, 0.5], [0.13, 0.1, 0.5]]], 300), false, "9 px line");
  assert.equal(ok([[[0.1, 0.1, 0.5], [0.15, 0.135, 0.5]]], 300), true, "15 + 10.5 px");
  assert.equal(ok([[[0, 0, 0.5], [0.0625, 0.0625, 0.5]]], 192), true, "12 + 12 = 24 px exactly");
  assert.equal(ok([[[0.1, 0.1, 0.5], [0.6, 0.3, 0.5]]], 300), true);
});

test("markup renderer builds DOM nodes only (no HTML parsing)", () => {
  // Minimal fake DOM.
  class N {
    constructor(tag, text) { this.tag = tag; this.children = []; this.attrs = {}; this._t = text; }
    appendChild(c) { this.children.push(c); return c; }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    set textContent(v) { this.children = [new N("#text", String(v))]; }
    get textContent() { return this.tag === "#text" ? this._t : this.children.map((c) => c.textContent).join(""); }
  }
  const fakeDoc = { createElement: (t) => new N(t), createTextNode: (t) => new N("#text", t) };
  const root = new N("div");
  page.kallosRenderMarkup(fakeDoc, root, TEXT, "auto");
  const tags = root.children.map((c) => c.tag);
  assert.deepEqual(tags, ["h2", "p", "h3", "ul", "ol", "p"]);
  assert.equal(root.children[1].children[1].tag, "strong");
  assert.equal(root.children[1].children[1].textContent, "Studio");
  assert.equal(root.children[3].children.length, 2);
  assert.equal(root.children[4].children[1].attrs.value, "2");
  const evil = root.children[5];
  assert.equal(evil.children.length, 1);
  assert.equal(evil.children[0].tag, "#text");
  assert.equal(evil.textContent, "<img src=x onerror=alert(1)>");
  assert.equal(evil.attrs.dir, "auto");
  // unbalanced bold stays literal
  const r2 = new N("div");
  page.kallosRenderMarkup(fakeDoc, r2, "a **b", "");
  assert.equal(r2.textContent, "a **b");
});

test("name check ignores case and extra spaces", () => {
  const n = page.kallosNormName;
  assert.equal(n("  Sara   KHAN "), n("sara khan"));
  assert.notEqual(n("Sara Kahn"), n("Sara Khan"));
  assert.equal(n("\u200Fسارہ  خان"), n("سارہ خان"));
});

test("base64url helpers round-trip", () => {
  for (const len of [0, 1, 2, 3, 31, 32, 33, 65, 70000]) {
    const u = crypto.getRandomValues(new Uint8Array(Math.min(len, 65536)));
    const s = page.b64uEncode(u);
    assert.equal(s, b64u(u));
    assert.deepEqual(page.b64uDecode(s), u);
  }
});

test("ALLOWED_HOSTS locks the Worker to listed addresses", async () => {
  const env = { ...makeEnv(), ALLOWED_HOSTS: " Sign.AhmadJunaid.com , https://sign.other.example/ " };
  assert.equal((await call(env, "GET", "/api/health", { host: "sign.ahmadjunaid.com" })).status, 200);
  assert.equal((await call(env, "GET", "/api/health", { host: "sign.other.example" })).status, 200);
  assert.equal((await call(env, "GET", "/api/health")).status, 404, "workers.dev not listed");
  assert.equal((await call(env, "GET", `/s/${randRid()}`)).status, 404);
  assert.equal((await appCall(env, "GET", `/api/requests/${randRid()}`)).status, 404);
  // empty = accept any
  assert.equal((await call({ ...makeEnv(), ALLOWED_HOSTS: "" }, "GET", "/api/health")).status, 200);
});

test("a link only works on the address that made it", async () => {
  const env = makeEnv(); // same Worker reachable on two hosts (workers.dev + custom domain)
  const app = await appMakeRequest(env);
  const other = "sign.ahmadjunaid.com";
  assert.equal((await pageOpen(env, app.rid, app.code, { host: other })).status, 404);
  assert.equal((await appCall(env, "GET", `/api/requests/${app.rid}`, undefined, { host: other })).status, 404);
  assert.equal((await appCall(env, "DELETE", `/api/requests/${app.rid}`, undefined, { host: other })).status, 404);
  const o = await pageOpen(env, app.rid, app.code);
  assert.equal(o.status, 200);
  const doc = await page.kallosDecryptDoc(b64u(app.K), o.data.doc);
  const sealed = await page.kallosSealBox(doc.appPublicKey, app.rid, { v: 1 });
  assert.equal((await call(env, "POST", `/api/requests/${app.rid}/sign`, { body: { ...sealed, token: o.data.token }, host: other })).status, 404);
  assert.equal((await call(env, "POST", `/api/requests/${app.rid}/sign`, { body: { ...sealed, token: o.data.token } })).status, 200);
  assert.equal((await appCall(env, "GET", `/api/requests/${app.rid}`, undefined, { host: other })).status, 404);
  assert.equal((await appCall(env, "GET", `/api/requests/${app.rid}`)).data.status, "signed");
});

test("DELETE with X-Kallos-Keep-Signed never removes a signed one; plain DELETE does", async () => {
  const env = makeEnv();
  const keep = { headers: { "X-Kallos-Keep-Signed": "1" } };
  // unsigned: deleted
  const a = await appMakeRequest(env);
  assert.equal((await appCall(env, "DELETE", `/api/requests/${a.rid}`, undefined, keep)).status, 200);
  assert.equal((await appCall(env, "GET", `/api/requests/${a.rid}`)).status, 404);
  // signed: kept (409), still collectable, then a plain DELETE removes it
  const b = await appMakeRequest(env);
  const o = await pageOpen(env, b.rid, b.code);
  const doc = await page.kallosDecryptDoc(b64u(b.K), o.data.doc);
  const sealed = await page.kallosSealBox(doc.appPublicKey, b.rid, { v: 1 });
  assert.equal((await call(env, "POST", `/api/requests/${b.rid}/sign`, { body: { ...sealed, token: o.data.token } })).status, 200);
  const d = await appCall(env, "DELETE", `/api/requests/${b.rid}`, undefined, keep);
  assert.equal(d.status, 409);
  assert.equal(d.data.error, "signed");
  assert.equal((await appCall(env, "GET", `/api/requests/${b.rid}`)).data.status, "signed");
  assert.equal((await appCall(env, "DELETE", `/api/requests/${b.rid}`)).status, 200);
  assert.equal((await appCall(env, "GET", `/api/requests/${b.rid}`)).status, 404);
});

test("two copies (two brands) don't accept each other's key", async () => {
  const a = makeEnv();
  const b = { SIGNING: new MemoryKV(), SIGN_KEY: b64u(crypto.getRandomValues(new Uint8Array(32))) };
  const rid = randRid();
  assert.equal((await appCall(a, "GET", `/api/requests/${rid}`)).status, 404);
  assert.equal((await appCall(b, "GET", `/api/requests/${rid}`)).status, 401);
});

// ===================================================================== build 78: confirm links

test("confirm link: create, page, answer, change, status, delete", async () => {
  const env = makeEnv();
  const cid = randRid();
  const expiresAt = new Date(Date.now() + 10 * 86400 * 1000).toISOString();
  assert.equal((await appCall(env, "POST", "/api/confirms", { cid, expiresAt })).status, 201);
  assert.equal((await appCall(env, "POST", "/api/confirms", { cid, expiresAt })).status, 409);
  let st = await appCall(env, "GET", `/api/confirms/${cid}`);
  assert.equal(st.status, 200);
  assert.equal(st.data.status, "waiting");
  const pg = await call(env, "GET", `/c/${cid}`);
  assert.equal(pg.status, 200);
  assert.match(pg.headers.get("Content-Security-Policy"), /script-src 'nonce-/);
  assert.ok(!/https?:\/\/(?!www\.w3)/.test(pg.data.replace(/xmlns="[^"]*"/g, "")), "no external URLs");
  // the page script parses
  const script = /<script nonce="[^"]+">([\s\S]*)<\/script>/.exec(pg.data)[1];
  new Function(script);
  assert.equal((await call(env, "POST", `/api/confirms/${cid}/answer`, { body: { answer: "maybe" } })).status, 400);
  assert.equal((await call(env, "POST", `/api/confirms/${cid}/answer`, { body: { answer: "confirmed", note: "See you!" } })).status, 200);
  st = await appCall(env, "GET", `/api/confirms/${cid}`);
  assert.equal(st.data.status, "confirmed");
  assert.equal(st.data.note, "See you!");
  assert.ok(st.data.answeredAt);
  assert.equal((await call(env, "POST", `/api/confirms/${cid}/answer`, { body: { answer: "newTime" } })).status, 200);
  st = await appCall(env, "GET", `/api/confirms/${cid}`);
  assert.equal(st.data.status, "newTime");
  assert.equal(st.data.note, undefined);
  // no key → refused
  assert.equal((await call(env, "GET", `/api/confirms/${cid}`)).status, 401);
  // another address → not found
  assert.equal((await appCall(env, "GET", `/api/confirms/${cid}`, undefined, { host: "sign.other.example" })).status, 404);
  assert.equal((await appCall(env, "DELETE", `/api/confirms/${cid}`)).status, 200);
  assert.equal((await appCall(env, "GET", `/api/confirms/${cid}`)).status, 404);
  assert.equal((await call(env, "POST", `/api/confirms/${cid}/answer`, { body: { answer: "confirmed" } })).status, 410);
});

test("confirm link: expiry limits, answer cap, expired link", async () => {
  const env = makeEnv();
  const far = new Date(Date.now() + 90 * 86400 * 1000).toISOString();
  assert.equal((await appCall(env, "POST", "/api/confirms", { cid: randRid(), expiresAt: far })).status, 400);
  assert.equal((await appCall(env, "POST", "/api/confirms", { cid: "short", expiresAt: far })).status, 400);
  const cid = randRid();
  await appCall(env, "POST", "/api/confirms", { cid, expiresAt: new Date(Date.now() + 3600 * 1000).toISOString() });
  for (let i = 0; i < 10; i++) {
    page.resetRateLimits();
    assert.equal((await call(env, "POST", `/api/confirms/${cid}/answer`, { body: { answer: i % 2 ? "confirmed" : "cantMake" } })).status, 200);
  }
  page.resetRateLimits();
  assert.equal((await call(env, "POST", `/api/confirms/${cid}/answer`, { body: { answer: "confirmed" } })).status, 409);
  clockOffsetMs = 2 * 3600 * 1000;
  try {
    assert.equal((await call(env, "POST", `/api/confirms/${cid}/answer`, { body: { answer: "confirmed" } })).status, 410);
  } finally { clockOffsetMs = 0; }
});

// ===================================================================== build 79

test("link fragment: the key, optionally with the .ur language hint (audit SIG-11)", () => {
  const key = b64u(crypto.getRandomValues(new Uint8Array(32)));
  assert.equal(key.length, 43);
  assert.deepEqual(page.kallosParseFragment("#" + key), { key, urdu: false });
  assert.deepEqual(page.kallosParseFragment(key), { key, urdu: false });
  assert.deepEqual(page.kallosParseFragment("#" + key + ".ur"), { key, urdu: true });
  for (const bad of ["", "#", "#" + key.slice(1), "#" + key + ".", "#" + key + ".en", "#" + key + ".urx", "#" + key + "x", "#" + key + ".ur.ur"]) {
    assert.equal(page.kallosParseFragment(bad), null, bad);
  }
  // the hinted key still decrypts like the plain one: the hint is only a language flag
  assert.equal(page.kallosParseFragment("#" + key + ".ur").key, page.kallosParseFragment("#" + key).key);
});

test("signing page: Urdu code line hidden unless the link says Urdu; consent is a switch (audit SIG-11, SIG-12)", async () => {
  const r = await call(makeEnv(), "GET", `/s/${randRid()}`);
  assert.match(r.data, /<p [^>]*id="code-ur"[^>]*\shidden>/, "the Urdu code line starts hidden");
  const script = page.pageScript();
  assert.ok(script.includes("kallosParseFragment"), "the page parses the fragment with the shared helper");
  assert.ok(/\$\("code-ur"\)\.hidden = !fragment\.urdu/.test(script));
  assert.match(r.data, /<input id="consent" type="checkbox" role="switch" aria-checked="false">/);
  assert.ok(!/tick the consent box/.test(r.data), "no checkbox wording");
  assert.ok(r.data.includes("turn on the consent switch"));
  assert.ok(script.includes('setAttribute("aria-checked"'), "aria-checked follows the switch");
});

test("confirm page: glyphs hidden from VoiceOver, typed text dir=auto, Urdu words available (audit SIG-21)", async () => {
  const env = makeEnv();
  const pg = await call(env, "GET", `/c/${randRid()}`);
  assert.equal(pg.status, 200);
  for (const m of pg.data.matchAll(/<div class="(ico|seal)"[^>]*>/g)) assert.match(m[0], /aria-hidden="true"/, m[0]);
  for (const id of ["studio", "hello", "when", "place", "what", "sign", "note"]) {
    assert.match(pg.data, new RegExp(`id="${id}"[^>]*dir="auto"`), id);
  }
  const script = /<script nonce="[^"]+">([\s\S]*)<\/script>/.exec(pg.data)[1];
  assert.doesNotThrow(() => new Function(script));
  assert.ok(script.includes('d.l === "ur"'), "Urdu only when the details ask for it");
  assert.ok(script.includes("اپنی شوٹ کی تصدیق کریں"));
});
