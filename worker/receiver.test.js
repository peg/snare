import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import worker from "./index.js";
import { D1Store } from "./store.js";
import { SQLiteD1 } from "./test-support/sqlite.js";

const NOW = Date.parse("2026-09-11T12:00:00Z");
const TOKEN = "receiver-token-12345678";
const WEBHOOK = "https://hooks.slack.com/services/LOCAL/TEST/NO-NETWORK";
const SECRET = "synthetic-device-secret-for-receiver-fixtures";
const databases = [];

beforeEach(() => {
  deviceBySecret.clear();
  vi.useFakeTimers();
  vi.setSystemTime(NOW);
  vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("unexpected external request in receiver fixture"); }));
});
afterEach(() => {
  databases.splice(0).forEach(db => db.close());
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function fixture(overrides = {}) {
  const db = new SQLiteD1();
  databases.push(db);
  const queued = [];
  const env = {
    SNARE_DB: db, STORAGE_BACKEND: "d1", ENROLLMENT_MODE: "open", RATE_LIMITS_REQUIRED: "true",
    WEBHOOK_DELIVERY_QUEUE: { send: vi.fn(async message => { queued.push(message); }) },
    ...Object.fromEntries(["ENROLLMENT_RATE_LIMITER", "API_SOURCE_RATE_LIMITER", "CALLBACK_SOURCE_RATE_LIMITER", "API_DEVICE_RATE_LIMITER", "NOTIFICATION_RATE_LIMITER"]
      .map(name => [name, { limit: vi.fn(async () => ({ success: true })) }])),
    ...overrides,
  };
  return { db, env, queued, store: new D1Store(db) };
}

async function invoke(env, request) {
  const pending = [];
  const response = await worker.fetch(request, env, { waitUntil(promise) { pending.push(promise); } });
  await Promise.all(pending);
  return response;
}

const deviceBySecret = new Map();

function api(path, body, secret = SECRET) {
  const device = deviceBySecret.get(secret);
  return new Request(`https://snare.invalid/api/${path}`, {
    method: body === undefined ? "GET" : "POST",
    headers: { "content-type": "application/json", "cf-connecting-ip": "192.0.2.1",
      ...(secret ? { authorization: `Bearer ${secret}` } : {}), ...(device ? { "x-snare-device-id": device } : {}) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
}

async function enroll(env, secret = SECRET) {
  const response = await invoke(env, api("devices", { device_secret: secret }, null));
  expect(response.status).toBe(200);
  const { device_id } = await response.json();
  deviceBySecret.set(secret, device_id);
  return device_id;
}

async function register(env, deviceId, options = {}, secret = SECRET) {
  return invoke(env, api("register", {
    token_id: TOKEN, device_id: deviceId, webhook_url: WEBHOOK, canary_type: "generic", label: "fixture", ...options,
  }, secret));
}

function callback(path = "", headers = {}, installPath = "c") {
  return new Request(`https://snare.invalid/${installPath}/${TOKEN}${path}`, {
    method: "POST", headers: { "user-agent": "curl/local-fixture", "cf-connecting-ip": "192.0.2.1", ...headers },
  });
}

describe("integrated receiver admission and evidence", () => {
  it("fails closed, including /health, when STORE_LIMITS is invalid", async () => {
    const { env, db } = fixture({ STORE_LIMITS: "{\"maxDevice\":1}" });
    for (const request of [new Request("https://snare.invalid/health"), api("devices", { device_secret: SECRET }, null)]) {
      expect((await invoke(env, request)).status).toBe(503);
    }
    expect(db.count("devices")).toBe(0);
  });

  it("hands out the callback base at enrollment only when configured", async () => {
    const { env } = fixture();
    let body = await (await invoke(env, api("devices", { device_secret: SECRET }, null))).json();
    expect(body).not.toHaveProperty("callback_base");
    env.CALLBACK_BASE = "https://edge.example.net/c";
    body = await (await invoke(env, api("devices", { device_secret: "b".repeat(64) }, null))).json();
    expect(body.callback_base).toBe("https://edge.example.net/c");
  });

  it("records a token's callbacks under any install path, including the legacy /c/", async () => {
    const { env, db } = fixture();
    const deviceId = await enroll(env);
    expect((await register(env, deviceId)).status).toBe(200);
    for (const installPath of ["c", "k3vq7z2m", "Q9"]) {
      expect((await invoke(env, callback("/ssh", {}, installPath))).status).toBe(200);
    }
    expect(db.count("events")).toBe(3);
    for (const installPath of ["api", "a-b", "x".repeat(65)]) {
      expect((await invoke(env, callback("", {}, installPath))).status).toBe(404);
    }
    expect(db.count("events")).toBe(3);
  });

  it("denies public use-global registration while keeping authorized public destinations usable", async () => {
    const { env, db, queued } = fixture({ WEBHOOK_URLS: WEBHOOK });
    const deviceId = await enroll(env);
    const denied = await register(env, deviceId, { webhook_url: "use-global" });
    expect(denied.status).toBe(403);
    expect(db.count("tokens")).toBe(0);
    expect((await invoke(env, callback())).status).toBe(200);
    expect(db.count("events")).toBe(0);
    expect(queued).toHaveLength(0);
    expect((await register(env, deviceId)).status).toBe(200);
    expect((await invoke(env, callback())).status).toBe(200);
    expect(db.count("events")).toBe(1);
    expect(queued).toHaveLength(1);
    expect(fetch).not.toHaveBeenCalled();
  });

  it("gates new enrollment without disabling existing device management", async () => {
    const { env, db } = fixture();
    const deviceId = await enroll(env);
    env.ENROLLMENT_MODE = "closed";
    expect((await invoke(env, api("devices", { device_secret: SECRET }, null))).status).toBe(403);
    expect(db.count("devices")).toBe(1);
    expect((await register(env, deviceId)).status).toBe(200);
    expect((await invoke(env, api(`events/${TOKEN}`))).status).toBe(200);
  });

  it("fails closed without persistent side effects when configured burst protection is unavailable", async () => {
    const { env, db } = fixture();
    env.ENROLLMENT_RATE_LIMITER.limit.mockRejectedValueOnce(new Error("fixture limiter unavailable"));
    const failed = await invoke(env, api("devices", { device_secret: SECRET }, null));
    expect(failed.status).toBe(503);
    expect(db.count("devices")).toBe(0);
    const owner = await enroll(env);
    env.API_DEVICE_RATE_LIMITER.limit.mockRejectedValueOnce(new Error("fixture limiter unavailable"));
    expect((await register(env, owner)).status).toBe(503);
    expect(db.count("tokens")).toBe(0);
    expect(fetch).not.toHaveBeenCalled();
  });

  it("keeps original history private after revoke and refuses another enrolled owner's claim", async () => {
    const { env, store } = fixture();
    const owner = await enroll(env);
    const otherSecret = `${SECRET}-other`;
    const other = await enroll(env, otherSecret);
    expect((await register(env, owner)).status).toBe(200);
    await invoke(env, callback());
    expect((await invoke(env, api("revoke", { token_id: TOKEN, device_id: owner }))).status).toBe(200);
    expect((await register(env, other, {}, otherSecret)).status).toBe(403);
    expect((await invoke(env, api(`events/${TOKEN}`, undefined, otherSecret))).status).toBe(401);
    const response = await invoke(env, api(`events/${TOKEN}`));
    expect(response.status).toBe(200);
    const result = await response.json();
    expect(result.events).toHaveLength(1);
    expect(result.events[0].device_id).toBe(owner);
    expect(result.events[0].deliveries[0].state).toBe("cancelled");
    expect((await store.getToken(TOKEN)).device_id).toBe(owner);
  });

  it("alerts the previous destination when a token is revoked or redirected, once per destination window", async () => {
    const { env } = fixture();
    const seen = new Set();
    env.NOTIFICATION_RATE_LIMITER.limit.mockImplementation(async ({ key }) => ({ success: !seen.has(key) && Boolean(seen.add(key)) }));
    fetch.mockImplementation(async () => new Response(null, { status: 204 }));
    const owner = await enroll(env);
    const second = "receiver-token-87654321";
    expect((await register(env, owner)).status).toBe(200);
    expect((await register(env, owner, { token_id: second })).status).toBe(200);
    expect((await register(env, owner)).status).toBe(200);
    expect(fetch).not.toHaveBeenCalled();
    const evil = "https://discord.com/api/webhooks/1/attacker-secret-path";
    expect((await register(env, owner, { webhook_url: evil, label: "moved" })).status).toBe(200);
    expect(fetch).toHaveBeenCalledTimes(1);
    const [url, init] = fetch.mock.calls[0];
    expect(url).toBe(WEBHOOK);
    expect(init.body).toContain("canary alert destination changed");
    expect(init.body).toContain("discord.com");
    expect(init.body).toContain("192.0.2.1");
    expect(init.body).not.toContain("attacker-secret-path");
    expect(init.body).not.toContain(SECRET);
    expect((await invoke(env, api("revoke", { token_id: second, device_id: owner }))).status).toBe(200);
    expect(fetch).toHaveBeenCalledTimes(1);
    seen.clear();
    expect((await invoke(env, api("revoke", { token_id: second, device_id: owner }))).status).toBe(200);
    expect((await invoke(env, api("revoke", { token_id: TOKEN, device_id: owner }))).status).toBe(200);
    expect(fetch).toHaveBeenCalledTimes(2);
    expect(fetch.mock.calls[1][0]).toBe(evil);
    expect(fetch.mock.calls[1][1].body).toContain("canary revoked");
    expect(fetch.mock.calls[1][1].body).toContain("within 60s are not alerted separately");
  });

  it("alerts the destination when a token's type changes", async () => {
    const { env } = fixture();
    fetch.mockImplementation(async () => new Response(null, { status: 204 }));
    const owner = await enroll(env);
    expect((await register(env, owner)).status).toBe(200);
    expect((await register(env, owner, { canary_type: "k8s" })).status).toBe(200);
    expect(fetch).not.toHaveBeenCalled();
    expect((await register(env, owner, { canary_type: "gcp" })).status).toBe(200);
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(fetch.mock.calls[0][0]).toBe(WEBHOOK);
    expect(fetch.mock.calls[0][1].body).toContain("canary type changed");
  });

  it("does not let a decoy destination or exhausted delivery budget silence real tamper alerts", async () => {
    const { env, db } = fixture({ STORE_LIMITS: JSON.stringify({ dailyAttemptsPerDevice: 1 }) });
    const seen = new Set();
    env.NOTIFICATION_RATE_LIMITER.limit.mockImplementation(async ({ key }) => ({ success: !seen.has(key) && Boolean(seen.add(key)) }));
    fetch.mockImplementation(async () => new Response(null, { status: 204 }));
    const owner = await enroll(env);
    const decoy = "receiver-token-decoy0001";
    const attacker = "https://discord.com/api/webhooks/1/attacker";
    expect((await register(env, owner)).status).toBe(200);
    expect((await register(env, owner, { token_id: decoy, webhook_url: attacker })).status).toBe(200);
    expect((await register(env, owner, { token_id: decoy, webhook_url: `${attacker}-2` })).status).toBe(200);
    expect((await register(env, owner, { token_id: decoy, webhook_url: attacker })).status).toBe(200);
    expect(fetch.mock.calls.map(call => call[0])).toEqual([attacker, `${attacker}-2`]);
    expect((await invoke(env, api("revoke", { token_id: TOKEN, device_id: owner }))).status).toBe(200);
    expect(fetch).toHaveBeenCalledTimes(3);
    expect(fetch.mock.calls[2][0]).toBe(WEBHOOK);
    expect(fetch.mock.calls[2][1].body).toContain("canary revoked");
    expect(db.count("delivery_attempts")).toBe(0);
  });

  it("coalesces tamper alerts per destination across devices", async () => {
    const { env } = fixture();
    const seen = new Set();
    env.NOTIFICATION_RATE_LIMITER.limit.mockImplementation(async ({ key }) => ({ success: !seen.has(key) && Boolean(seen.add(key)) }));
    fetch.mockImplementation(async () => new Response(null, { status: 204 }));
    const owner = await enroll(env);
    const otherSecret = `${SECRET}-other`;
    const other = await enroll(env, otherSecret);
    const second = "receiver-token-87654321";
    expect((await register(env, owner)).status).toBe(200);
    expect((await register(env, other, { token_id: second }, otherSecret)).status).toBe(200);
    expect((await invoke(env, api("revoke", { token_id: TOKEN, device_id: owner }))).status).toBe(200);
    expect((await invoke(env, api("revoke", { token_id: second, device_id: other }, otherSecret))).status).toBe(200);
    expect(fetch).toHaveBeenCalledTimes(1);
    expect([...seen].every(key => /^tamper:[0-9a-f]{16}$/.test(key))).toBe(true);
  });

  it("sends tamper alerts when the notification limiter is unavailable", async () => {
    const { env } = fixture();
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    env.NOTIFICATION_RATE_LIMITER.limit.mockRejectedValue(new Error("fixture limiter unavailable"));
    fetch.mockImplementation(async () => new Response(null, { status: 204 }));
    const owner = await enroll(env);
    expect((await register(env, owner)).status).toBe(200);
    expect((await invoke(env, api("revoke", { token_id: TOKEN, device_id: owner }))).status).toBe(200);
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(errors).toHaveBeenCalledWith("TAMPER_ALERT_FAILED reason=limiter_unavailable");
  });

  it("alerts each token destination once when the device secret is rotated", async () => {
    const { env } = fixture();
    fetch.mockImplementation(async () => new Response(null, { status: 204 }));
    const owner = await enroll(env);
    const other = "https://discord.com/api/webhooks/2/second";
    expect((await register(env, owner)).status).toBe(200);
    expect((await register(env, owner, { token_id: "receiver-token-87654321" })).status).toBe(200);
    expect((await register(env, owner, { token_id: "receiver-token-other0001", webhook_url: other })).status).toBe(200);
    const rotated = await invoke(env, api("rotate", { device_id: owner, new_secret: "n".repeat(64) }));
    expect(rotated.status).toBe(200);
    expect(fetch.mock.calls.map(call => call[0]).sort()).toEqual([other, WEBHOOK].sort());
    expect(fetch.mock.calls[0][1].body).toContain("device secret rotated");
    expect(fetch.mock.calls[0][1].body).not.toContain("n".repeat(64));
  });

  it("keeps an older token inside the rotation cap after a label change", async () => {
    const { env } = fixture();
    fetch.mockImplementation(async () => new Response(null, { status: 204 }));
    const owner = await enroll(env);
    expect((await register(env, owner)).status).toBe(200);
    for (let i = 0; i < 10; i++) {
      vi.setSystemTime(NOW + (i + 1) * 1000);
      expect((await register(env, owner, { token_id: `receiver-decoy-${String(i).padStart(4, "0")}`,
        webhook_url: `https://discord.com/api/webhooks/${i}/decoy` })).status).toBe(200);
    }
    vi.setSystemTime(NOW + 20000);
    expect((await register(env, owner, { label: "relabelled" })).status).toBe(200);
    expect((await invoke(env, api("rotate", { device_id: owner, new_secret: "n".repeat(64) }))).status).toBe(200);
    expect(fetch).toHaveBeenCalledTimes(10);
    expect(fetch.mock.calls.map(call => call[0])).toContain(WEBHOOK);
  });

  it("commits a rotation when the tamper lookup fails", async () => {
    const { env } = fixture();
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    const owner = await enroll(env);
    expect((await register(env, owner)).status).toBe(200);
    vi.spyOn(D1Store.prototype, "activeTokens").mockRejectedValue(new Error("fixture d1 down"));
    expect((await invoke(env, api("rotate", { device_id: owner, new_secret: "n".repeat(64) }))).status).toBe(200);
    expect(errors).toHaveBeenCalledWith("TAMPER_ALERT_FAILED reason=lookup");
    expect(fetch).not.toHaveBeenCalled();
  });

  it("keeps management working when a tamper alert cannot be delivered", async () => {
    const { env, store } = fixture();
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    fetch.mockRejectedValue(new Error("fixture network down"));
    const owner = await enroll(env);
    expect((await register(env, owner)).status).toBe(200);
    expect((await invoke(env, api("revoke", { token_id: TOKEN, device_id: owner }))).status).toBe(200);
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(errors).toHaveBeenCalledWith("TAMPER_ALERT_FAILED reason=delivery");
    expect((await store.getToken(TOKEN)).revoked).toBe(true);
  });

  it("returns the newest page and finds an old proof before limiting a 40-event history", async () => {
    const { env } = fixture();
    const owner = await enroll(env);
    await register(env, owner);
    const proof = "a".repeat(32);
    for (let i = 0; i < 40; i++) {
      vi.setSystemTime(NOW + i * 1000);
      const suffix = i === 1 ? `/proof/${proof}/v1/test` : `/sample/${i}`;
      expect((await invoke(env, callback(suffix))).status).toBe(200);
    }
    const recent = await (await invoke(env, api(`events/${TOKEN}`))).json();
    expect(recent.events).toHaveLength(10);
    expect(recent.events.map(event => event.path.split("/").at(-1))).toEqual(Array.from({ length: 10 }, (_, i) => String(39 - i)));
    const found = await (await invoke(env, api(`events/${TOKEN}?proof_id=${proof}`))).json();
    expect(found.events).toHaveLength(1);
    expect(found.events[0].proof_id).toBe(proof);
    expect((await invoke(env, api(`events/${TOKEN}?proof_id=invalid`))).status).toBe(400);
  });

  it("never accesses callback body properties or readers, including durable ingestion", async () => {
    const { env, db, queued } = fixture();
    const owner = await enroll(env);
    await register(env, owner);
    const req = callback("/v1/messages", { authorization: "Bearer real-sensitive-value-not-stored" });
    const touched = vi.fn(() => { throw new Error("body must not be read"); });
    for (const property of ["body", "bodyUsed"]) Object.defineProperty(req, property, { get: touched });
    for (const method of ["text", "json", "arrayBuffer", "formData", "blob", "clone"]) req[method] = touched;
    expect((await invoke(env, req)).status).toBe(200);
    expect(touched).not.toHaveBeenCalled();
    expect(db.count("events")).toBe(1);
    expect(JSON.stringify(queued)).not.toContain("real-sensitive-value-not-stored");
    expect(JSON.stringify(queued)).not.toContain(WEBHOOK);
  });

  it("retains spoofed preview evidence and prevents unsigned AWS probes from poisoning signed callbacks", async () => {
    const { env, db, store, queued } = fixture();
    const owner = await enroll(env);
    await register(env, owner, { canary_type: "aws" });
    expect((await invoke(env, callback("/preview", { "user-agent": "Slackbot" }))).status).toBe(200);
    expect((await invoke(env, callback("/unsigned"))).status).toBe(200);
    expect((await invoke(env, callback("/signed", { authorization: "AWS4-HMAC-SHA256 credential-not-stored" }))).status).toBe(403);
    expect(db.count("events")).toBe(3);
    const events = await store.getEvents(TOKEN);
    expect(events.map(event => event.classification).sort()).toEqual(["activity", "preview", "probe"]);
    expect(events.find(event => event.classification === "activity").notification_suppressed).toBeNull();
    expect(queued).toHaveLength(1);
    expect(queued[0].event.path).toContain("/signed");
  });

  it("limits suppressed preview storage while leaving capacity for signed activity on another token", async () => {
    const { env, db, queued, store } = fixture();
    const owner = await enroll(env);
    await register(env, owner);
    const activityToken = "activity-token-12345678";
    expect((await register(env, owner, { token_id: activityToken, canary_type: "aws" })).status).toBe(200);
    for (let i = 0; i < 10; i++) {
      expect((await invoke(env, callback(`/preview/${i}`, { "user-agent": "Slackbot" }))).status).toBe(200);
    }
    const changes = db.changes();
    for (let i = 0; i < 10; i++) {
      expect((await invoke(env, callback(`/preview/rejected/${i}`, { "user-agent": "Slackbot" }))).status).toBe(429);
    }
    expect(db.changes()).toBe(changes);
    expect(db.count("events")).toBe(10);
    expect(queued).toHaveLength(0);
    const signed = new Request(`https://snare.invalid/c/${activityToken}/signed`, {
      method: "POST", headers: {
        "user-agent": "aws-sdk-go/fixture", "cf-connecting-ip": "192.0.2.1",
        authorization: "AWS4-HMAC-SHA256 synthetic-credentials-not-retained",
      },
    });
    expect((await invoke(env, signed)).status).toBe(403);
    expect(db.count("events")).toBe(11);
    expect(queued).toHaveLength(1);
    expect((await store.getEvents(activityToken))[0]).toMatchObject({ classification: "activity", notification_suppressed: null });
    expect(JSON.stringify(queued)).not.toContain("synthetic-credentials-not-retained");
  });

  it("returns a service error instead of acknowledging unpersisted callback evidence", async () => {
    const { env, db } = fixture();
    const owner = await enroll(env);
    await register(env, owner);
    db.sqlite.exec("CREATE TRIGGER fail_event BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'injected storage failure'); END;");
    const response = await invoke(env, callback());
    expect(response.status).toBe(503);
    expect(db.count("events")).toBe(0);
    expect(db.count("deliveries")).toBe(0);
    expect(fetch).not.toHaveBeenCalled();
  });

  it("bounds a known-token flood and performs no persistent writes for rejected callbacks", async () => {
    const { env, db, queued } = fixture();
    const owner = await enroll(env);
    await register(env, owner);
    for (let i = 0; i < 50; i++) expect((await invoke(env, callback(`/flood/${i}`))).status).toBe(200);
    const before = db.changes();
    for (let i = 0; i < 20; i++) {
      const response = await invoke(env, callback(`/over-limit/${i}`));
      expect(response.status).toBe(429);
      expect((await response.json()).code).toBe("event_admission_limited");
    }
    expect(db.count("events")).toBe(50);
    expect(db.count("deliveries")).toBe(50);
    expect(queued).toHaveLength(50);
    expect(db.changes()).toBe(before);
    expect(fetch).not.toHaveBeenCalled();
  });

  it("keeps repeated legacy event reads free of KV counter writes", async () => {
    deviceBySecret.set(SECRET, "legacy-owner");
    const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(SECRET)));
    const secretHash = Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
    const data = new Map([
      ["device:legacy-owner", JSON.stringify({ secret_hash: secretHash })],
      [`webhook:${TOKEN}`, JSON.stringify({ device_id: "legacy-owner", webhook_url: WEBHOOK, persistent: true })],
      [`event:${TOKEN}:1:legacy-event`, JSON.stringify({ id: "legacy-event", device_id: "legacy-owner", timestamp: new Date(NOW).toISOString() })],
    ]);
    const put = vi.fn();
    const env = { SNARE_KV: {
      get: vi.fn(async key => data.get(key) ?? null), put,
      list: vi.fn(async ({ prefix }) => ({ keys: [...data.keys()].filter(name => name.startsWith(prefix)).map(name => ({ name })), list_complete: true })),
    } };
    for (let i = 0; i < 12; i++) expect((await invoke(env, api(`events/${TOKEN}`))).status).toBe(200);
    expect(put).not.toHaveBeenCalled();
    expect(env.SNARE_KV.get.mock.calls.flat().some(key => key.startsWith("rl:"))).toBe(false);
  });

  it("authenticates the caller before any token lookup", async () => {
    const get = vi.fn(async () => null);
    const env = { SNARE_KV: { get, put: vi.fn(), list: vi.fn() } };
    deviceBySecret.delete(SECRET);
    expect((await invoke(env, api(`events/${TOKEN}`))).status).toBe(401);
    expect(get.mock.calls.flat().some(key => key.startsWith("webhook:") || key.startsWith("event:"))).toBe(false);
    expect(env.SNARE_KV.list).not.toHaveBeenCalled();
  });

  it("bounds legacy history reads within the Free subrequest budget", async () => {
    deviceBySecret.set(SECRET, "legacy-owner");
    const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(SECRET)));
    const secretHash = Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
    const data = new Map([
      ["device:legacy-owner", JSON.stringify({ secret_hash: secretHash })],
      [`webhook:${TOKEN}`, JSON.stringify({ device_id: "legacy-owner", webhook_url: WEBHOOK })],
    ]);
    const env = { SNARE_KV: {
      get: vi.fn(async key => data.get(key) ?? null), put: vi.fn(),
      list: vi.fn(async ({ prefix }) => ({
        keys: prefix.startsWith("event:") ? Array.from({ length: 901 }, (_, i) => ({ name: `event:${TOKEN}:${i}:legacy-event` })) : [],
        list_complete: true,
      })),
    } };
    const response = await invoke(env, api(`events/${TOKEN}`));
    expect(response.status).toBe(200);
    expect(env.SNARE_KV.get.mock.calls.flat().filter(key => key.startsWith("event:")).length).toBeLessThanOrEqual(20);

    // Listed keys can disappear before get(); count those reads too.
    env.SNARE_KV.get.mockClear();
    env.SNARE_KV.list.mockImplementation(async ({ prefix, cursor }) => {
      if (!prefix.startsWith("event:")) return { keys: [], list_complete: true };
      const page = Number(cursor || 0);
      return { keys: Array.from({ length: 100 }, (_, i) => ({ name: `event:${TOKEN}:${page * 100 + i}:expired` })),
        list_complete: false, cursor: String(page + 1) };
    });
    const expired = await invoke(env, api(`events/${TOKEN}`));
    expect(expired.status).toBe(503);
    expect((await expired.json()).code).toBe("history_migration_required");
    expect(env.SNARE_KV.get.mock.calls.length).toBeLessThan(1000);
  });
});
