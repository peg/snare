import { afterEach, describe, it, expect, vi } from "vitest";
import { readFileSync } from "node:fs";
import worker, {
  CANARY_TYPES,
  SCANNER_ORGS,
  buildDiscordPayload,
  buildSlackPayload,
  forwardAlert,
  isAllowedWebhookURL,
  resolveWebhooks,
  shouldFilter,
  validateAuth,
} from "./index.js";
import { D1Store } from "./store.js";
import { SQLiteD1 } from "./test-support/sqlite.js";

const databases = [];
afterEach(() => {
  vi.unstubAllGlobals();
  databases.splice(0).forEach(db => db.close());
});

function d1Env(overrides = {}) {
  const db = new SQLiteD1();
  databases.push(db);
  return { SNARE_DB: db, ...overrides };
}

const storeOf = env => new D1Store(env.SNARE_DB);

async function sha256(input) {
  const hashBuf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return Array.from(new Uint8Array(hashBuf)).map(b => b.toString(16).padStart(2, "0")).join("");
}

async function seedToken(env, token, record) {
  if (!await storeOf(env).getDevice(record.device_id)) await storeOf(env).createDevice(record.device_id, await sha256(`${record.device_id}-secret`));
  expect(await storeOf(env).registerToken(token, record)).toBe("registered");
}

// ─── Log hygiene ────────────────────────────────────────────────────────────

describe("log hygiene", () => {
  it("does not log raw webhook URLs or canary token IDs in failure paths", () => {
    const source = readFileSync(new URL("./index.js", import.meta.url), "utf8");

    expect(source).not.toContain("ALERT_ERROR token=${token}");
    expect(source).not.toContain('console.log("UNREGISTERED_TOKEN", token');
    expect(source).not.toContain("WEBHOOK_FAILED url=${webhooks[i]} token=${token}");
  });
});

describe("maintenance", () => {
  it("refuses API writes, answers callbacks as a decoy, and keeps health up", async () => {
    const env = d1Env({ MAINTENANCE: "1" });
    const response = await worker.fetch(new Request("https://snare.sh/api/devices", { method: "POST" }), env, { waitUntil() {} });
    expect(response.status).toBe(503);
    expect(response.headers.get("retry-after")).toBe("300");
    expect(await response.json()).toMatchObject({ code: "maintenance" });
    const callback = await worker.fetch(new Request("https://snare.sh/c/tok_maintenance01", { method: "POST" }), env, { waitUntil() {} });
    expect(callback.status).toBe(200);
    expect(callback.headers.get("content-type")).toBe("image/gif");
    const health = await worker.fetch(new Request("https://snare.sh/health"), env, { waitUntil() {} });
    expect(await health.json()).toMatchObject({ status: "ok", maintenance: true });
    const other = await worker.fetch(new Request("https://snare.sh/api/events/tok_maintenance01"), d1Env({ MAINTENANCE: "true" }), { waitUntil() {} });
    expect(other.status).not.toBe(503);
  });
});

describe("storage binding", () => {
  it("fails closed without D1, keeps unknown paths a plain 404 and callbacks a decoy", async () => {
    const env = {};
    for (const path of ["/health", "/api/devices", "/api/unknown"]) {
      const response = await worker.fetch(new Request(`https://snare.sh${path}`, { method: "POST" }), env, { waitUntil() {} });
      expect(response.status).toBe(503);
      expect(await response.json()).toMatchObject({ code: "storage_unavailable" });
    }
    const callback = await worker.fetch(new Request("https://snare.sh/c/tok_storage0001"), env, { waitUntil() {} });
    expect(callback.status).toBe(200);
    expect(callback.headers.get("content-type")).toBe("image/gif");
    const other = await worker.fetch(new Request("https://snare.sh/robots.txt"), {}, { waitUntil() {} });
    expect(other.status).toBe(404);
    expect(await other.text()).toBe("not found");
  });
});

describe("health", () => {
  it("reports the active Cloudflare Worker version", async () => {
    const version = {
      id: "11111111-2222-3333-4444-555555555555",
      tag: "security-release",
      timestamp: "2026-07-25T00:00:00.000Z",
    };

    const response = await worker.fetch(
      new Request("https://snare.sh/health"),
      d1Env({ CF_VERSION_METADATA: version }),
      { waitUntil() {} },
    );

    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store, max-age=0");
    expect(await response.json()).toMatchObject({
      status: "ok",
      environment: "production",
      version,
      storage: "d1",
      delivery: "outbox",
    });
  });

  it("identifies the staging environment", async () => {
    const response = await worker.fetch(
      new Request("https://staging.snare.sh/health"),
      d1Env({
        CF_VERSION_METADATA: {
          id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
          tag: "staging",
          timestamp: "2026-07-27T00:00:00.000Z",
        },
        SNARE_ENVIRONMENT: "staging",
      }),
      { waitUntil() {} },
    );

    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      status: "ok",
      environment: "staging",
    });
  });
});

// ─── Token pattern validation ────────────────────────────────────────────────
// The worker uses this regex for canary callback matching:
//   /^\/c\/([a-zA-Z0-9_-]{8,80})(\/.*)?$/
const TOKEN_RE = /^[a-zA-Z0-9_-]{8,80}$/;

describe("token pattern validation", () => {
  it("accepts valid alphanumeric+dash tokens (8-80 chars)", () => {
    expect(TOKEN_RE.test("agent-01-abc123def456")).toBe(true);
  });

  it("accepts snare-test tokens", () => {
    expect(TOKEN_RE.test("snare-test-abc123")).toBe(true);
  });

  it("accepts tokens with underscores", () => {
    expect(TOKEN_RE.test("my_token_12345678")).toBe(true);
  });

  it("accepts exactly 8 characters", () => {
    expect(TOKEN_RE.test("abcd1234")).toBe(true);
  });

  it("accepts exactly 80 characters", () => {
    expect(TOKEN_RE.test("a".repeat(80))).toBe(true);
  });

  it("rejects empty string", () => {
    expect(TOKEN_RE.test("")).toBe(false);
  });

  it("rejects too-short tokens (< 8 chars)", () => {
    expect(TOKEN_RE.test("ab")).toBe(false);
    expect(TOKEN_RE.test("abcdefg")).toBe(false); // 7 chars
  });

  it("rejects tokens longer than 80 chars", () => {
    expect(TOKEN_RE.test("a".repeat(81))).toBe(false);
  });

  it("rejects tokens with invalid characters", () => {
    expect(TOKEN_RE.test("agent-01-abc!@#$")).toBe(false);
    expect(TOKEN_RE.test("token with spaces")).toBe(false);
    expect(TOKEN_RE.test("token.with.dots")).toBe(false);
  });

  it("accepts 'agent-01-' (9 chars, valid)", () => {
    // trailing dash is a valid character in [a-zA-Z0-9_-]
    expect(TOKEN_RE.test("agent-01-")).toBe(true);
  });
});

// ─── shouldFilter ────────────────────────────────────────────────────────────

function makeMeta(overrides = {}) {
  return {
    userAgent: "",
    asnOrg: "",
    sdkHints: { hasAwsSig: false, isPost: false },
    ...overrides,
  };
}

describe("shouldFilter", () => {
  describe("scanner ASN filtering (all canary types)", () => {
    it("filters known scanner ASN: Shodan", () => {
      expect(shouldFilter("generic", makeMeta({ asnOrg: "Shodan.io" }))).toBe(true);
    });

    it("filters known scanner ASN: Censys", () => {
      expect(shouldFilter("aws", makeMeta({ asnOrg: "Censys, Inc." }))).toBe(true);
    });

    it("filters known scanner ASN: Rapid7", () => {
      expect(shouldFilter("github", makeMeta({ asnOrg: "Rapid7" }))).toBe(true);
    });

    it("does not filter unknown ASN", () => {
      expect(shouldFilter("generic", makeMeta({ asnOrg: "Comcast Cable" }))).toBe(false);
    });
  });

  describe("aws canary type", () => {
    it("filters requests WITHOUT AWS4-HMAC-SHA256 signature", () => {
      expect(shouldFilter("aws", makeMeta({ asnOrg: "Comcast", sdkHints: { hasAwsSig: false } }))).toBe(true);
    });

    it("does NOT filter requests WITH AWS SDK signature", () => {
      expect(shouldFilter("aws", makeMeta({ asnOrg: "Comcast", sdkHints: { hasAwsSig: true } }))).toBe(false);
    });
  });

  describe("awsproc canary type", () => {
    it("filters browser-like UA without AWS sig", () => {
      expect(shouldFilter("awsproc", makeMeta({
        userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
        sdkHints: { hasAwsSig: false },
      }))).toBe(true);
    });

    it("does NOT filter browser-like UA WITH AWS sig", () => {
      expect(shouldFilter("awsproc", makeMeta({
        userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
        sdkHints: { hasAwsSig: true },
      }))).toBe(false);
    });

    it("does NOT filter non-browser UA (e.g. curl)", () => {
      expect(shouldFilter("awsproc", makeMeta({
        userAgent: "curl/7.68.0",
        sdkHints: { hasAwsSig: false },
      }))).toBe(false);
    });
  });

  describe("gcp canary type", () => {
    it("filters non-POST requests (crawlers)", () => {
      expect(shouldFilter("gcp", makeMeta({ sdkHints: { isPost: false } }))).toBe(true);
    });

    it("does NOT filter POST requests", () => {
      expect(shouldFilter("gcp", makeMeta({ sdkHints: { isPost: true } }))).toBe(false);
    });
  });

  describe("default/other types", () => {
    for (const type of ["github", "openai", "anthropic", "ssh", "k8s", "npm", "mcp", "pypi", "stripe", "generic"]) {
      it(`does NOT filter '${type}' with unknown ASN`, () => {
        expect(shouldFilter(type, makeMeta({ asnOrg: "Some ISP" }))).toBe(false);
      });
    }
  });
});

// ─── CANARY_TYPES completeness ───────────────────────────────────────────────

describe("CANARY_TYPES completeness", () => {
  const EXPECTED_TYPES = [
    "aws", "awsproc", "gcp", "github", "stripe", "openai", "anthropic",
    "ssh", "k8s", "npm", "mcp", "pypi", "pypi-upload", "docker", "generic",
    "huggingface", "azure", "git", "terraform",
  ];

  it("has all 18 expected canary types", () => {
    for (const t of EXPECTED_TYPES) {
      expect(CANARY_TYPES).toHaveProperty(t);
    }
  });

  it("each type has emoji, color, and name", () => {
    for (const [key, val] of Object.entries(CANARY_TYPES)) {
      expect(val).toHaveProperty("emoji");
      expect(val).toHaveProperty("color");
      expect(val).toHaveProperty("name");
      expect(typeof val.color).toBe("number");
      expect(typeof val.name).toBe("string");
    }
  });
});

// ─── Webhook destination policy ──────────────────────────────────────────────

describe("webhook destination policy", () => {
  it("accepts approved HTTPS webhook hosts", () => {
    expect(isAllowedWebhookURL("https://discord.com/api/webhooks/1/2")).toBe(true);
    expect(isAllowedWebhookURL("https://hooks.slack.com/services/a/b/c")).toBe(true);
    expect(isAllowedWebhookURL("https://api.telegram.org/bot123/sendMessage")).toBe(true);
  });

  it("accepts exact operator-configured domains and their subdomains", () => {
    const env = { WEBHOOK_ALLOWED_DOMAINS: "alerts.example.com" };
    expect(isAllowedWebhookURL("https://alerts.example.com/hook", env)).toBe(true);
    expect(isAllowedWebhookURL("https://tenant.alerts.example.com/hook", env)).toBe(true);
  });

  it("rejects lookalike hosts, credentials, non-HTTPS URLs, and malformed URLs", () => {
    const rejected = [
      "https://hooks.slack.com.attacker.example/services/a/b/c",
      "https://tenant.hooks.slack.com/services/a/b/c",
      "https://hooks.slack.com@attacker.example/services/a/b/c",
      "https://attacker.example/?next=hooks.slack.com",
      "http://hooks.slack.com/services/a/b/c",
      "not-a-url",
    ];
    for (const url of rejected) {
      expect(isAllowedWebhookURL(url)).toBe(false);
    }
  });

  it("revalidates and canonicalizes immediately before fetch without redirects", async () => {
    const fetchMock = vi.fn(async () => new Response(null, { status: 204 }));
    vi.stubGlobal("fetch", fetchMock);

    await forwardAlert(
      "https://hooks.slack.com/services/a/b/c",
      {
        token: "token-123",
        is_test: false,
        timestamp: "2026-07-25T00:00:00Z",
        ip: "192.0.2.1",
        method: "GET",
      },
    );

    expect(fetchMock).toHaveBeenCalledOnce();
    const [url, options] = fetchMock.mock.calls[0];
    expect(url).toBe("https://hooks.slack.com/services/a/b/c");
    expect(options.redirect).toBe("manual");
    expect(JSON.parse(options.body)).toHaveProperty("attachments");
  });

  it("rejects an unapproved destination before fetch", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    await expect(forwardAlert(
      "https://attacker.example/?next=hooks.slack.com",
      { timestamp: "2026-07-25T00:00:00Z" },
    )).rejects.toThrow("webhook destination is not allowed");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("does not follow or accept webhook redirects", async () => {
    const fetchMock = vi.fn(async () => new Response(null, {
      status: 302,
      headers: { location: "https://attacker.example/collect" },
    }));
    vi.stubGlobal("fetch", fetchMock);

    await expect(forwardAlert(
      "https://hooks.slack.com/services/a/b/c",
      { timestamp: "2026-07-25T00:00:00Z" },
    )).rejects.toThrow("webhook returned 302");
    expect(fetchMock.mock.calls[0][1].redirect).toBe("manual");
  });
});

describe("outbound failure and formatting boundaries", () => {
  it("never sends an unsigned request when configured signing fails", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    vi.stubGlobal("crypto", { subtle: { importKey: vi.fn().mockRejectedValue(new Error("private failure")) } });
    await expect(forwardAlert("https://hooks.slack.com/services/a/b/c",
      { timestamp: "2026-09-11T00:00:00Z" }, {}, { WEBHOOK_SIGNING_SECRET: "configured-secret" }))
      .rejects.toThrow("webhook signing unavailable");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("escapes callback text in Telegram HTML", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 204 }));
    vi.stubGlobal("fetch", fetchMock);
    await forwardAlert("https://api.telegram.org/bot-example/sendMessage?chat_id=123",
      { token: "token-123", timestamp: "2026-09-11T00:00:00Z", method: "GET",
        userAgent: "<broken & input>", city: "A&B", ip: "203.0.113.1" },
      { label: "<production>" });
    const payload = JSON.parse(fetchMock.mock.calls[0][1].body);
    expect(payload.text).toContain("&lt;broken &amp; input&gt;");
    expect(payload.text).toContain("&lt;production&gt;");
    expect(payload.text).toContain("A&amp;B");
    expect(payload.text).not.toContain("<broken");
  });
});

describe("validateAuth", () => {
  it("rejects unknown devices instead of auto-registering them", async () => {
    const req = new Request("https://snare.sh/api/register", {
      headers: { authorization: "Bearer supersecret-supersecret-supersecret!!" },
    });
    const env = d1Env();

    const result = await validateAuth(req, env, "dev-missing");
    expect(result.ok).toBe(false);
    expect(result.error).toBe("unknown device_id");
    expect(env.SNARE_DB.count("devices")).toBe(0);
  });

  it("accepts an existing device with the correct secret", async () => {
    const req = new Request("https://snare.sh/api/register", {
      headers: { authorization: "Bearer supersecret-supersecret-supersecret!!" },
    });
    const env = d1Env();
    await storeOf(env).createDevice("dev-known", await sha256("supersecret-supersecret-supersecret!!"));

    const result = await validateAuth(req, env, "dev-known");
    expect(result.ok).toBe(true);
    expect(result.deviceId).toBe("dev-known");
  });
});

describe("event ownership after revoke", () => {
  const ownerSecret = "ownersecret000000000000000000000001";
  const otherSecret = "othersecret000000000000000000000001";
  const events = (token, secret, device) => new Request(`https://snare.sh/api/events/${token}`, {
    headers: { authorization: `Bearer ${secret}`, "x-snare-device-id": device },
  });

  it("still requires the original owner device to read stored events", async () => {
    const token = "token-events-abc123";
    const env = d1Env();
    await storeOf(env).createDevice("dev-owner", await sha256(ownerSecret));
    await storeOf(env).createDevice("dev-other", await sha256(otherSecret));
    await seedToken(env, token, { device_id: "dev-owner", webhook_url: "use-global" });
    await worker.fetch(new Request(`https://snare.sh/c/${token}`, { headers: { "cf-connecting-ip": "1.2.3.4" } }), env, { waitUntil() {} });
    expect(await storeOf(env).revokeToken(token, "dev-owner")).toBe(true);

    expect((await worker.fetch(events(token, otherSecret, "dev-other"), env, { waitUntil() {} })).status).toBe(401);
    const ownerResp = await worker.fetch(events(token, ownerSecret, "dev-owner"), env, { waitUntil() {} });
    expect(ownerResp.status).toBe(200);
    const body = await ownerResp.json();
    expect(body.events).toHaveLength(1);
    expect(body.events[0].token).toBe(token);
  });

  it("rejects unregistered tokens even with a valid device header", async () => {
    const env = d1Env();
    await storeOf(env).createDevice("dev-owner", await sha256(ownerSecret));
    const resp = await worker.fetch(events("unregistered-token-001", ownerSecret, "dev-owner"), env, { waitUntil() {} });
    expect(resp.status).toBe(401);
    const body = await resp.json();
    expect(body.error).toBe("token not registered");
  });
});

describe("resolveWebhooks", () => {
  it("returns registered=true for a registered token", async () => {
    const env = d1Env();
    await seedToken(env, "my-token-123", { webhook_url: "https://discord.com/api/webhooks/123/abc",
      canary_type: "aws", label: "prod-key", device_id: "dev-abc" });

    const result = await resolveWebhooks("my-token-123", env);
    expect(result.registered).toBe(true);
    expect(result.meta.canaryType).toBe("aws");
    expect(result.meta.label).toBe("prod-key");
    expect(result.webhooks).toEqual(["https://discord.com/api/webhooks/123/abc"]);
  });

  it("returns registered=false for an unregistered token", async () => {
    const result = await resolveWebhooks("unknown-token-xyz", d1Env());
    expect(result.registered).toBe(false);
    expect(result.webhooks).toEqual([]);
    expect(result.meta).toEqual({});
  });

  it("falls back to global WEBHOOK_URLS when per-token uses 'use-global'", async () => {
    const env = d1Env({ WEBHOOK_URLS: "https://hooks.slack.com/services/a/b/c,https://discord.com/api/webhooks/1/2" });
    await seedToken(env, "some-token-456", { webhook_url: "use-global", canary_type: "github", device_id: "dev-x" });

    const result = await resolveWebhooks("some-token-456", env);
    expect(result.registered).toBe(true);
    expect(result.webhooks).toEqual([
      "https://hooks.slack.com/services/a/b/c",
      "https://discord.com/api/webhooks/1/2",
    ]);
  });

  it("does not fall back to operator webhooks for an invalid legacy per-token URL", async () => {
    const env = d1Env({
      WEBHOOK_URLS: [
        "https://hooks.slack.com/services/a/b/c",
        "https://attacker.example/?next=discord.com/api/webhooks",
      ].join(","),
    });
    await seedToken(env, "some-token-456", { webhook_url: "https://hooks.slack.com.attacker.example/services/a/b/c",
      canary_type: "github", device_id: "dev-x" });

    const result = await resolveWebhooks("some-token-456", env);
    expect(result.registered).toBe(true);
    expect(result.webhooks).toEqual([]);
  });
});

describe("callback registration boundary", () => {
  it("serves only callbacks on hosts outside API_HOSTS", async () => {
    const env = d1Env({ API_HOSTS: "snare.sh" });
    await seedToken(env, "tok_neutral0001", { device_id: "dev-neutral", webhook_url: "", canary_type: "ssh", label: "" });
    const ctx = { waitUntil() {} };
    for (const path of ["/", "/health", "/api/devices", "/api/events/tok_neutral0001"]) {
      const response = await worker.fetch(new Request(`https://edge.example.net${path}`, { method: "POST" }), env, ctx);
      expect(response.status).toBe(404);
      expect(await response.text()).toBe("not found");
    }
    for (const path of ["/api/tok_neutral0001", "/k3vq7z2m/!!", "/k3vq7z2m/", "/a-b/tok_neutral0001"]) {
      const response = await worker.fetch(new Request(`https://edge.example.net${path}`), env, ctx);
      expect(response.status).toBe(404);
      expect(await response.text()).toBe("not found");
    }
    for (const installPath of ["c", "k3vq7z2m"]) {
      const callback = await worker.fetch(new Request(`https://edge.example.net/${installPath}/tok_neutral0001/ssh`), env, ctx);
      expect(callback.headers.get("content-type")).toBe("image/gif");
      expect(new Uint8Array(await callback.arrayBuffer())).toHaveLength(37);
    }
    expect(env.SNARE_DB.count("events")).toBe(2);
    expect((await worker.fetch(new Request("https://snare.sh/health"), env, ctx)).status).toBe(200);
  });

  it("does not create state or deliver webhooks for an unregistered test token", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const env = d1Env({ WEBHOOK_URLS: "https://hooks.slack.com/services/a/b/c" });
    const before = env.SNARE_DB.changes();
    const request = new Request("https://snare.sh/c/snare-test-unregistered123", {
      headers: { "cf-connecting-ip": "198.51.100.2", "user-agent": "TestAgent/1.0" },
    });

    const response = await worker.fetch(request, env, { waitUntil() {} });

    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("image/gif");
    expect(env.SNARE_DB.changes()).toBe(before);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("continues processing a registered test token", async () => {
    const token = "snare-test-registered123";
    const env = d1Env();
    await seedToken(env, token, { webhook_url: "use-global", canary_type: "test", label: "test", device_id: "dev-test" });

    const response = await worker.fetch(new Request(`https://snare.sh/c/${token}`, {
      headers: { "cf-connecting-ip": "198.51.100.3", "user-agent": "TestAgent/1.0" },
    }), env, { waitUntil() {} });

    expect(response.status).toBe(200);
    const events = await storeOf(env).getEvents(token);
    expect(events).toHaveLength(1);
    expect(events[0].is_test).toBe(true);
  });
});

describe("alert formatting", () => {
  it("keeps a hostile user agent inert in Discord and Slack alerts", () => {
    const ua = "x` [click](https://evil.example) @everyone <https://evil.example|ok> &";
    const event = { token: "tok_fmt00001", timestamp: "2026-12-01T00:00:00Z", method: "GET", userAgent: ua, botScore: null };
    const type = CANARY_TYPES.aws;
    const discord = buildDiscordPayload(event, {}, type, false);
    const field = discord.embeds[0].fields.find(f => f.name === "UA").value;
    expect(field.match(/`/g)).toHaveLength(2);
    expect(discord.allowed_mentions).toEqual({ parse: [] });
    const slack = buildSlackPayload(event, {}, type, false).attachments[0].fields.find(f => f.title === "UA").value;
    expect(slack).not.toMatch(/[<>]/);
    expect(slack).toContain("&lt;https://evil.example|ok&gt; &amp;");
  });

  it("escapes AS names, which whoever registers the AS chooses", () => {
    const event = { token: "tok_fmt00003", timestamp: "2026-12-01T00:00:00Z", method: "GET", userAgent: "curl",
      asnOrg: "Evil [x](https://evil.example) <b>", asn: 64512, botScore: null };
    const discord = buildDiscordPayload(event, {}, CANARY_TYPES.aws, true).embeds[0].fields;
    for (const f of discord.filter(f => f.value.includes("Evil"))) expect(f.value).toContain("\\[x\\]\\(https\\://evil.example\\)");
    const slack = buildSlackPayload(event, {}, CANARY_TYPES.aws, true).attachments[0].fields;
    expect(slack.find(f => f.value.includes("Evil")).value).toContain("&lt;b&gt;");
  });

  it("tells the owner a git-credentials hit may be their own secret scanner", () => {
    const event = { token: "tok_fmt00002", timestamp: "2026-12-01T00:00:00Z", method: "GET", userAgent: "TruffleHog", botScore: null };
    const discord = buildDiscordPayload(event, {}, CANARY_TYPES["git-credentials"], false);
    expect(discord.embeds[0].fields.find(f => f.name === "Likely cause").value).toMatch(/secret scanners/i);
    expect(buildDiscordPayload(event, {}, CANARY_TYPES.ssh, false).embeds[0].fields.some(f => f.name === "Likely cause")).toBe(false);
  });
});
