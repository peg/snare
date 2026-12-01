import { afterEach, describe, it, expect } from "vitest";
import worker, { buildTelegramPayload, CANARY_TYPES } from "./index.js";
import { D1Store } from "./store.js";
import { SQLiteD1 } from "./test-support/sqlite.js";

async function sha256(input) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}

const SECRET = "ownersecret000000000000000000000001";
const DEVICE = "dev-owner";
const TOKEN = "token-window-abc123";
const databases = [];

afterEach(() => databases.splice(0).forEach(db => db.close()));

async function ownerEnv(tokens = [[TOKEN, "git"]]) {
  const db = new SQLiteD1();
  databases.push(db);
  const store = new D1Store(db);
  await store.createDevice(DEVICE, await sha256(SECRET));
  for (const [token, canary_type] of tokens) await store.registerToken(token, { device_id: DEVICE, webhook_url: "use-global", canary_type });
  return { GLOBAL_WEBHOOK_DEVICE_IDS: DEVICE, SNARE_DB: db };
}

function readEvents(env, query = "", token = TOKEN) {
  return worker.fetch(
    new Request(`https://snare.sh/api/events/${token}${query}`, {
      headers: { authorization: `Bearer ${SECRET}`, "x-snare-device-id": DEVICE },
    }),
    env,
    { waitUntil() {} },
  );
}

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
    const env = await ownerEnv();
    await worker.fetch(new Request(`https://snare.sh/c/${TOKEN}`, { headers: { "cf-connecting-ip": "198.51.100.7" } }), env, { waitUntil() {} });
    expect((await (await readEvents(env)).json()).events).toHaveLength(1);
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
    const env = await ownerEnv([[TEST, "test"]]);
    await fireFrom(env, TEST, PROOF);
    await fireFrom(env, TEST, "f".repeat(32));
    const { events } = await (await readEvents(env, "", TEST)).json();
    expect(events).toHaveLength(2);
    expect(events.every(event => event.is_test)).toBe(true);
  });

  it("coalesces a real canary's notifications when the attacker varies the proof nonce", async () => {
    const env = await ownerEnv();
    const seen = new Set();
    env.NOTIFICATION_RATE_LIMITER = { limit: async ({ key }) => ({ success: !seen.has(key) && Boolean(seen.add(key)) }) };
    await fireFrom(env, TOKEN, PROOF);
    await fireFrom(env, TOKEN, "f".repeat(32));
    const stored = (await (await readEvents(env)).json()).events.map(event => event.notification_suppressed);
    expect(stored.sort()).toEqual(["coalesced", null].sort());
  });

  it("stores nothing without a notification limiter when limits are required, but still answers as a decoy", async () => {
    const env = await ownerEnv();
    env.RATE_LIMITS_REQUIRED = "true";
    env.CALLBACK_SOURCE_RATE_LIMITER = { limit: async () => ({ success: true }) };
    const resp = await worker.fetch(new Request(`https://snare.sh/c/${TOKEN}`, { headers: { "cf-connecting-ip": "198.51.100.9" } }), env, { waitUntil() {} });
    expect(resp.status).toBe(200);
    expect(resp.headers.get("content-type")).toBe("image/gif");
    expect(env.SNARE_DB.count("events")).toBe(0);
  });

  it("rejects a malformed proof_id", async () => {
    expect((await readEvents(await ownerEnv(), "?proof_id=nothex")).status).toBe(400);
  });
});

describe("registration state", () => {
  it("reports registered:false when only event history remains", async () => {
    const env = await ownerEnv();
    await worker.fetch(new Request(`https://snare.sh/c/${TOKEN}`, { headers: { "cf-connecting-ip": "198.51.100.7" } }), env, { waitUntil() {} });
    expect((await (await readEvents(env)).json()).registered).toBe(true);
    expect(await new D1Store(env.SNARE_DB).revokeToken(TOKEN, DEVICE)).toBe(true);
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
