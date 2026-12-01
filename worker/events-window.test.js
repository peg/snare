import { describe, it, expect } from "vitest";
import worker, { buildTelegramPayload, CANARY_TYPES, eventKey, newestEventKeys } from "./index.js";

// In-memory KV with Cloudflare's lexicographic list order and pagination.
function memoryKV(entries = []) {
  const kv = new Map(entries);
  return {
    map: kv,
    get: async (k) => (kv.has(k) ? kv.get(k) : null),
    puts: [],
    async put(k, v, opts) { this.puts.push({ k, opts }); kv.set(k, v); },
    delete: async (k) => { kv.delete(k); },
    list: async ({ prefix, limit = 1000, cursor }) => {
      const all = [...kv.keys()].filter(k => k.startsWith(prefix)).sort();
      const start = cursor ? Number(cursor) : 0;
      const keys = all.slice(start, start + limit).map(name => ({ name }));
      const done = start + limit >= all.length;
      return { keys, list_complete: done, cursor: done ? undefined : String(start + limit) };
    },
  };
}

async function sha256(input) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}

const SECRET = "ownersecret000000000000000000000001";
const DEVICE = "dev-owner";
const TOKEN = "token-window-abc123";

async function ownerEnv(extra = []) {
  return {
    GLOBAL_WEBHOOK_DEVICE_IDS: DEVICE,
    SNARE_KV: memoryKV([
      [`device:${DEVICE}`, JSON.stringify({ secret_hash: await sha256(SECRET) })],
      [`webhook:${TOKEN}`, JSON.stringify({ webhook_url: "use-global", canary_type: "git", device_id: DEVICE })],
      ...extra,
    ]),
  };
}

function readEvents(env, query = "") {
  return worker.fetch(
    new Request(`https://snare.sh/api/events/${TOKEN}${query}`, {
      headers: { authorization: `Bearer ${SECRET}`, "x-snare-device-id": DEVICE },
    }),
    env,
    { waitUntil() {} },
  );
}

function ev(i, extra = {}) {
  const ts = new Date(Date.UTC(2026, 10, 1, 0, i)).toISOString();
  return { token: TOKEN, device_id: DEVICE, timestamp: ts, n: i, ...extra };
}

describe("events window", () => {
  it("returns the newest events when more than 20 are stored", async () => {
    const rows = [];
    for (let i = 0; i < 25; i++) {
      const ms = Date.UTC(2026, 10, 1, 0, i);
      rows.push([eventKey(TOKEN, ms, `id${i}`), JSON.stringify(ev(i))]);
    }
    const resp = await readEvents(await ownerEnv(rows));
    expect(resp.status).toBe(200);
    const body = await resp.json();
    expect(body.events.map(e => e.n)).toEqual([24, 23, 22, 21, 20, 19, 18, 17, 16, 15]);
  });

  it("still finds the newest legacy (oldest-first) keys across list pages", async () => {
    const rows = [];
    for (let i = 0; i < 2100; i++) {
      const ms = Date.UTC(2026, 9, 1) + i * 1000;
      rows.push([`event:${TOKEN}:${ms}:id${i}`, JSON.stringify({ ...ev(0), timestamp: new Date(ms).toISOString(), n: i })]);
    }
    const resp = await readEvents(await ownerEnv(rows));
    const body = await resp.json();
    expect(body.events[0].n).toBe(2099);
    expect(body.events).toHaveLength(10);
  });

  it("prefers new-format keys over legacy ones", async () => {
    const env = await ownerEnv([
      [`event:${TOKEN}:${Date.UTC(2026, 9, 1)}:old`, JSON.stringify(ev(0))],
      [eventKey(TOKEN, Date.UTC(2026, 10, 2), "new"), JSON.stringify(ev(99))],
    ]);
    expect(await newestEventKeys(env, TOKEN, 1)).toEqual([eventKey(TOKEN, Date.UTC(2026, 10, 2), "new")]);
  });
});

describe("proof correlation", () => {
  const PROOF = "0123456789abcdef0123456789abcdef";

  it("answers kubectl and npm like their servers without revealing registration", async () => {
    const cases = [
      [`/api?timeout=32s`, "kubectl/v1.34.2 (linux/amd64)", "kind"],
      [`/proof/${PROOF}/apis`, "Go-http-client/2.0", "kind"],
      [`/@scope%2fpkg`, "npm/10.9.0 node/v22.0.0 linux x64", "error"],
      [`/@scope%2fpkg`, "pnpm/9.12.0 npm/? node/v22.0.0", "error"],
    ];
    for (const [suffix, ua, key] of cases) {
      const replies = [];
      for (const token of [TOKEN, "unregistered-token-01"]) {
        const env = await ownerEnv();
        let pending;
        const resp = await worker.fetch(
          new Request(`https://snare.sh/c/${token}${suffix}`, {
            headers: { "cf-connecting-ip": "198.51.100.7", "user-agent": ua },
          }),
          env,
          { waitUntil(p) { pending = p; } },
        );
        await pending;
        replies.push({ status: resp.status, headers: [...resp.headers], body: await resp.text() });
        if (token === TOKEN) expect((await (await readEvents(env)).json()).events).toHaveLength(1);
      }
      expect(replies[0].status).toBe(401);
      expect(JSON.parse(replies[0].body)).toHaveProperty(key);
      expect(replies[1]).toEqual(replies[0]);
    }
  });

  it("challenges URL scanners like a Basic-auth host, so they report the URL as live", async () => {
    const replies = [];
    for (const [ua, auth] of [["TruffleHog", null], ["TruffleHog", "Basic ZGVwbG95OnNlY3JldA=="], ["git/2.47.1", null], ["curl/8.5.0", null]]) {
      const env = await ownerEnv();
      let pending;
      const headers = { "cf-connecting-ip": "198.51.100.7", "user-agent": ua, ...(auth && { authorization: auth }) };
      const resp = await worker.fetch(new Request(`https://snare.sh/c/${TOKEN}`, { headers }), env, { waitUntil(p) { pending = p; } });
      await pending;
      expect((await (await readEvents(env)).json()).events).toHaveLength(1);
      replies.push([resp.status, resp.headers.get("www-authenticate")]);
    }
    expect(replies).toEqual([[401, 'Basic realm="Restricted"'], [200, null], [200, null], [200, null]]);
  });

  it("serves OIDC discovery and a JWKS that verifies the keycloak canary's token", async () => {
    const id = "0123456789abcdef0123456789abcdef";
    const fetchJSON = async path => {
      const env = await ownerEnv();
      let pending;
      const resp = await worker.fetch(new Request(`https://snare.sh/k3j9x2/${id}${path}`, {
        headers: { "cf-connecting-ip": "198.51.100.7", "user-agent": "TruffleHog" } }), env, { waitUntil(p) { pending = p; } });
      await pending;
      expect(resp.status).toBe(200);
      return resp.json();
    };
    const doc = await fetchJSON("/realms/master/.well-known/openid-configuration");
    expect(doc.issuer).toBe(`https://snare.sh/k3j9x2/${id}/realms/master`);
    expect(doc.jwks_uri).toBe(`${doc.issuer}/protocol/openid-connect/certs`);
    // Same key as internal/bait.KeycloakKey for this ID.
    expect((await fetchJSON("/realms/master/protocol/openid-connect/certs")).keys).toEqual([{
      kid: "JVIIdrYIC_sb-mR1en0_A-yEWf4OECi9CqiqA1aAfes", kty: "OKP", alg: "EdDSA", use: "sig", crv: "Ed25519",
      x: "IpsNKCut9D0BrxtPndtSMbi_bd0R4LMTmUj_Ytp5ELg" }]);
    expect((await fetchJSON(`/proof/${PROOF}/realms/master/.well-known/openid-configuration`)).issuer)
      .toBe(`https://snare.sh/k3j9x2/${id}/proof/${PROOF}/realms/master`);
  });

  it("answers AWS clients with an STS-style 403", async () => {
    for (const headers of [{ "user-agent": "aws-cli/2.17.0 md/Botocore#1.35.0" }, { "user-agent": "Boto3/1.35.0" },
      { "user-agent": "aws-sdk-go-v2/1.30.0" }, { authorization: "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/x" }]) {
      const env = await ownerEnv();
      let pending;
      const resp = await worker.fetch(new Request(`https://snare.sh/c/${TOKEN}/`, { method: "POST",
        headers: { "cf-connecting-ip": "198.51.100.7", ...headers } }), env, { waitUntil(p) { pending = p; } });
      await pending;
      const body = await resp.text();
      expect(resp.status).toBe(403);
      expect(resp.headers.get("content-type")).toBe("text/xml");
      expect(body).toContain("<Code>InvalidClientTokenId</Code>");
      expect(body).toContain(`<RequestId>${resp.headers.get("x-amzn-requestid")}</RequestId>`);
    }
    const env = await ownerEnv();
    const resp = await worker.fetch(new Request(`https://snare.sh/c/${TOKEN}/`, { method: "POST", headers: {
      "cf-connecting-ip": "198.51.100.7", "user-agent": "aws-cli/2.17.0", "x-amz-target": "secretsmanager.GetSecretValue" } }),
      env, { waitUntil() {} });
    expect(resp.status).toBe(400);
    expect(resp.headers.get("content-type")).toBe("application/x-amz-json-1.1");
    expect((await resp.json()).__type).toBe("UnrecognizedClientException");
  });

  it("stores proof_id and event id from a /proof/{nonce} callback", async () => {
    const env = await ownerEnv();
    let pending;
    const resp = await worker.fetch(
      new Request(`https://snare.sh/c/${TOKEN}/proof/${PROOF}`, {
        headers: { "cf-connecting-ip": "198.51.100.7", "user-agent": "git/2.47" },
      }),
      env,
      { waitUntil(p) { pending = p; } },
    );
    await pending;
    expect(resp.headers.get("content-type")).toBe("image/gif");

    const body = await (await readEvents(env, `?proof_id=${PROOF}`)).json();
    expect(body.events).toHaveLength(1);
    expect(body.events[0].proof_id).toBe(PROOF);
    expect(body.events[0].id).toMatch(/^[0-9a-f-]{36}$/);
  });

  it("does not credit an unrelated event to a proof", async () => {
    const env = await ownerEnv([[eventKey(TOKEN, Date.now(), "x"), JSON.stringify(ev(1))]]);
    expect((await (await readEvents(env, `?proof_id=${PROOF}`)).json()).events).toEqual([]);
  });

  const fireFrom = async (env, token, nonce) => {
    let pending;
    await worker.fetch(
      new Request(`https://snare.sh/c/${token}/proof/${nonce}`, { headers: { "cf-connecting-ip": "198.51.100.8" } }),
      env,
      { waitUntil(p) { pending = p; } },
    );
    await pending;
  };

  it("does not dedupe two self-test proofs from the same IP in the same minute", async () => {
    const TEST = "snare-test-window";
    const env = await ownerEnv([[`webhook:${TEST}`, JSON.stringify({ webhook_url: "use-global", canary_type: "test", device_id: DEVICE })]]);
    await fireFrom(env, TEST, PROOF);
    await fireFrom(env, TEST, "f".repeat(32));
    const { keys } = await env.SNARE_KV.list({ prefix: `evr:${TEST}:` });
    expect(keys).toHaveLength(2);
  });

  it("coalesces a real canary's notifications when the attacker varies the proof nonce", async () => {
    const env = await ownerEnv();
    const seen = new Set();
    env.NOTIFICATION_RATE_LIMITER = { limit: async ({ key }) => ({ success: !seen.has(key) && Boolean(seen.add(key)) }) };
    await fireFrom(env, TOKEN, PROOF);
    await fireFrom(env, TOKEN, "f".repeat(32));
    const { keys } = await env.SNARE_KV.list({ prefix: `evr:${TOKEN}:` });
    const stored = await Promise.all(keys.map(async k => JSON.parse(await env.SNARE_KV.get(k.name)).notification_suppressed));
    expect(stored.sort()).toEqual(["coalesced", null].sort());
  });

  it("fails closed without a notification limiter when limits are required", async () => {
    const env = await ownerEnv();
    env.RATE_LIMITS_REQUIRED = "true";
    env.CALLBACK_SOURCE_RATE_LIMITER = { limit: async () => ({ success: true }) };
    let pending;
    await worker.fetch(new Request(`https://snare.sh/c/${TOKEN}`, { headers: { "cf-connecting-ip": "198.51.100.9" } }), env, { waitUntil(p) { pending = p; } });
    await pending;
    expect((await env.SNARE_KV.list({ prefix: `evr:${TOKEN}:` })).keys).toHaveLength(0);
  });

  it("refuses a first claim when only evr: history shows another owner", async () => {
    const env = await ownerEnv([[eventKey(TOKEN + "x", Date.now(), "e"), JSON.stringify({ ...ev(1), token: TOKEN + "x", device_id: "dev-other" })]]);
    const resp = await worker.fetch(new Request("https://snare.sh/api/register", {
      method: "POST", headers: { authorization: `Bearer ${SECRET}`, "content-type": "application/json" },
      body: JSON.stringify({ token_id: TOKEN + "x", webhook_url: "use-global", device_id: DEVICE, canary_type: "git" }),
    }), env, { waitUntil() {} });
    expect(resp.status).toBe(403);
    expect(env.SNARE_KV.map.has(`webhook:${TOKEN}x`)).toBe(false);
  });

  it("rejects a malformed proof_id", async () => {
    expect((await readEvents(await ownerEnv(), "?proof_id=nothex")).status).toBe(400);
  });
});

describe("registration lifetime", () => {
  it("registers tokens without an expiry", async () => {
    const env = await ownerEnv();
    const resp = await worker.fetch(
      new Request("https://snare.sh/api/register", {
        method: "POST",
        headers: { authorization: `Bearer ${SECRET}`, "content-type": "application/json" },
        body: JSON.stringify({ token_id: "fresh-token-0001", webhook_url: "use-global", device_id: DEVICE, canary_type: "git" }),
      }),
      env,
      { waitUntil() {} },
    );
    expect(resp.status).toBe(200);
    const put = env.SNARE_KV.puts.find(p => p.k === "webhook:fresh-token-0001");
    expect(put.opts?.expirationTtl).toBeUndefined();
  });

  it("rewrites a legacy registration without TTL when the owner reads events", async () => {
    const env = await ownerEnv();
    expect((await (await readEvents(env)).json()).events).toEqual([]);
    const reg = JSON.parse(env.SNARE_KV.map.get(`webhook:${TOKEN}`));
    expect(reg.persistent).toBe(true);
    expect(reg.device_id).toBe(DEVICE);
    const writes = env.SNARE_KV.puts.filter(p => p.k === `webhook:${TOKEN}`);
    expect(writes).toHaveLength(1);
    expect(writes[0].opts?.expirationTtl).toBeUndefined();
    await readEvents(env);
    expect(env.SNARE_KV.puts.filter(p => p.k === `webhook:${TOKEN}`)).toHaveLength(1);
  });

  it("reports registered:false when only event history remains", async () => {
    const env = await ownerEnv([[eventKey(TOKEN, Date.now(), "x"), JSON.stringify(ev(1))]]);
    expect((await (await readEvents(env)).json()).registered).toBe(true);
    env.SNARE_KV.map.delete(`webhook:${TOKEN}`);
    const body = await (await readEvents(env)).json();
    expect(body.events).toHaveLength(1);
    expect(body.registered).toBe(false);
  });
});

describe("telegram payload", () => {
  it("escapes attacker-controlled HTML", () => {
    const payload = buildTelegramPayload(
      { token: TOKEN, timestamp: "2026-11-01T00:00:00.000Z", ip: "1.2.3.4", method: "GET",
        userAgent: "<script>x</script>", asnOrg: "AT&T", asn: 7018 },
      { label: "a<b" },
      CANARY_TYPES.git,
      false,
    );
    expect(payload.text).toContain("&lt;script&gt;x&lt;/script&gt;");
    expect(payload.text).toContain("AT&amp;T");
    expect(payload.text).toContain("a&lt;b");
    expect(payload.text).not.toContain("<script>");
  });
});
