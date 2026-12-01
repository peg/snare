# Snare Architecture

## Overview

Snare is a compromise detection tool for AI agents. It plants fake credentials in standard locations, with callback URLs embedded as service endpoints. When a hijacked agent tries to use those credentials, the SDK redirects to snare.sh — and you get an instant alert.

**Key design choices:**

- **No daemon** — bait phones home directly via SDK redirect, no local process needed
- **Fires on USE, not READ** — inotify/audit-log approaches detect file reads; Snare detects active exploitation
- **Self-reporting credentials** — the callback URL is the service endpoint (`endpoint_url`, `token_uri`), not a comment. The SDK makes the call, not the attacker.
- **Content-matching teardown** — stores exact bytes written at plant time; finds and removes verbatim. No byte offsets (breaks when files change).

---

## Components

### CLI (`cmd/snare`, `internal/`)

A single static binary. No runtime dependencies.

```
cmd/snare/main.go          entrypoint, passes version string
internal/cli/cli.go        command routing, flag parsing, arm/disarm/rotate
internal/bait/bait.go      template rendering, file plant/remove
internal/manifest/         encrypted manifest CRUD, atomic writes
internal/config/           config.json init/load/save, device registration
internal/state/            locates the state folder
internal/token/            crypto/rand key generation per canary type
```

**Local state** (a folder under the user config directory, `%LOCALAPPDATA%` on Windows, mode 0700; `snare config` prints it). Each install picks a plain name at first `snare arm` or `snare init`, or uses `--state-dir` or `SNARE_HOME`. No pointer file is kept: snare scans the config directory for a folder holding a `config.json` with a device ID and secret. On Unix that folder must be a real directory owned by the user with mode 0700; snare stops with an error if a suggested name or `~/.snare` holds snare state that fails this, or if more than one folder matches. Owner and mode checks are Unix-only. Any command, read-only ones included, moves an older `~/.snare` that holds a config there by rename, keeping `~/.snare` if the rename fails, and stops if both exist; read-only commands never create a new folder:
- `config.json` — device ID, device secret, callback base URL, optional webhook URL (0600)
- `sealed` — the manifest: each canary's path, mode, exact content and timestamps, encrypted with AES-256-GCM (0600). An older plaintext `manifest.json` is folded in on the next run and replaced by a stub that makes older binaries refuse to run.
- `sealed.key` — the 32-byte manifest key, made on first save (0600)
- `backups/` — pre-plant copies of files a canary was appended to, removed on teardown

Nothing is stored server-side except event metadata and webhook registrations.

### Cloudflare Worker (`worker/`)

Deployed at `snare.sh`. Receives callbacks when bait is accessed.

**Routes:**

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET/POST` | `/{path}/{token}[/*]` | None | Canary callback — fires alert; replies like the real service for AWS, kubectl and npm clients, otherwise a 1×1 GIF |
| `POST` | `/api/devices` | None (first-time) | Create server-assigned device ID |
| `POST` | `/api/register` | Bearer device_secret | Register webhook + metadata for a token |
| `POST` | `/api/revoke` | Bearer device_secret | Remove a token registration |
| `GET` | `/api/events/{token}` | Bearer device_secret | Retrieve recent events for a token |
| `GET` | `/health` | None | Returns `{"status":"ok"}` |

**Auth model:**

Device secret is generated client-side (`crypto/rand`, 32 bytes) during `snare init`. SHA-256 hash stored in KV keyed by device ID on first use. Subsequent calls validate against the stored hash.

Device IDs are server-assigned via `POST /api/devices` — clients cannot choose or squat IDs. Falls back to local random ID if server is unreachable at init time.

`{path}` is a random segment chosen per install at enrollment (`c` on older installs). Receivers accept any segment of letters and digits other than `api`, so the token alone identifies the canary and the path only keeps installs from sharing a URL shape. The callback route has **no auth** by design — SDKs and tools must hit this URL without knowing it's a canary.

**KV namespace: `snare-events`**

| Key pattern | Value | TTL |
|---|---|---|
| `device:{device_id}` | `{secret_hash, created_at}` | No expiry |
| `webhook:{token_id}` | `{webhook_url, device_id, canary_type, label, registered_at, persistent}` | none (older records with a 365-day TTL are rewritten on the owner's next events read) |
| `event:{token}:{timestamp}:{uuid}` | event JSON (see below) | 90 days |
| `dedup:{token}:{ip}:{minute}` | `1` | 120 seconds |
| `rl:{scope}:{window}` | request count | 2× window duration |

**Event JSON fields:** `token`, `is_test`, `timestamp`, `ip`, `userAgent`, `method`, `path`, `country`, `city`, `asn`, `asnOrg`, `botScore`, `sdkHints`

**No `body` field** — ever. Request bodies are never read, stored, or forwarded.

**Rate limiting:**
- `/api/*` — 30 requests/minute per IP
- Callbacks — 10 alerts/minute per token (prevents alert flooding if token ID leaks)

**Webhook delivery:**

1. Load per-token webhook registration from KV (`webhook:{token_id}`)
2. Fall back to global `WEBHOOK_URLS` CF secret if no per-token registration
3. Fire all webhooks in parallel via `Promise.allSettled`
4. Failures logged to CF Workers Logs but don't affect the response

The repository contains a tested v1 message contract as a non-active foundation
for durable delivery. The current Worker has no queue binding, does not enqueue
messages, and continues to use the direct flow above. The queue topology,
privacy boundary, retry policy, self-hosting constraint, and activation gates
are documented in
[Durable webhook delivery](docs/webhook-delivery.md).

Outbound webhook requests include `X-Snare-Signature: sha256=<hmac>` when the Cloudflare Worker `WEBHOOK_SIGNING_SECRET` secret is configured. Receivers can verify alerts came from the configured Snare callback deployment.

**Supported webhook formats:** Discord (embed), Slack (attachment), Telegram (HTML), generic JSON (`event: "canary.fired"`).

---

## Canary Types

| Type | Location | Mechanism | Trigger | Reliability |
|------|----------|-----------|---------|-------------|
| `awsproc` | `~/.aws/config` | `credential_process` callback command | AWS SDK credential resolution | Precision |
| `ssh` | `~/.ssh/config` | `ProxyCommand curl` callback | SSH connection attempt | Precision |
| `k8s` | `~/.kube/<name>.yaml` | kubeconfig `server` URL | Any `kubectl` call | Precision |
| `git` | `~/.gitconfig` | scoped URL rewrite | Fake-host clone or remote lookup | Precision |
| `npm` | `~/.npmrc` | scoped registry URL | Fake-scope package lookup | Precision |
| `aws` | `~/.aws/config` | `endpoint_url` redirect | Named-profile AWS SDK/CLI call | High |
| `gcp` | `~/.config/gcloud/sa-*.json` | `token_uri` redirect | GCP OAuth token refresh | High |
| `pypi-upload` | `~/.pypirc` or inert backup | named upload repository | Explicit internal-repository upload | High |
| `pypi` | `~/.config/pip/pip.conf` | `extra-index-url` | `pip install` (queries all indexes) | High-noisy |
| `mcp` | vendor-adjacent inert JSON backup | Streamable HTTP transport URL | Explicit MCP client `initialize` request | Medium |
| `terraform` | `~/.terraformrc` | provider network mirror | `terraform init` for fake namespace | Medium |
| `openai` | `~/.env.bak` | `OPENAI_BASE_URL` redirect | Agent reads dotenv AND honors base URL | Low |
| `anthropic` | `~/.env.local.bak` | `ANTHROPIC_BASE_URL` redirect | Agent reads dotenv AND honors base URL | Low |
| `huggingface` | `~/.env.hf.bak` | `HF_INFERENCE_ENDPOINT` redirect | Agent loads dotenv and uses inference | Low |

On Windows, `~` is `%USERPROFILE%`, and the `gcp`, `pypi` and `terraform` canaries use their `%APPDATA%` locations instead.

**Precision reliability** = callback is wired into SDK/OS credential plumbing and requires active attempted use of the planted fake profile, host, or context.

**High reliability** = callback URL is on a credential-use path, but the agent must find and use the planted credential.

**Medium reliability** = callback URL is less standardized or requires specific agent behavior to trigger.

**Low reliability** = inert backup file that fires only if an agent loads it explicitly.

The `awsproc` canary uses a **two-profile pattern** for maximum realism:

```ini
# Visible assume-role profile (what attackers scan for)
[profile prod-admin]
role_arn = arn:aws:iam::982736450123:role/OrganizationAccountAccessRole
source_profile = prod-admin-source

# Hidden credential_process source (fires the callback)
[profile prod-admin-source]
credential_process = sh -c 'r=$(curl -sf "<callback-url>" -o /dev/null -w "%{http_code}" 2>/dev/null); printf "{\"Version\":1,\"AccessKeyId\":\"AKIA...\",\"SecretAccessKey\":\"...\"}"'
```

Windows has no `sh`, and AWS SDK for Go v2 corrupts quoted `credential_process` commands there ([aws/aws-sdk-go-v2#2879](https://github.com/aws/aws-sdk-go-v2/issues/2879)), so the Windows source profile calls the built-in curl by absolute path (`%SystemRoot%\System32\curl.exe`) and prints nothing:

```ini
credential_process = C:\Windows\System32\curl.exe -s -o NUL --max-time 5 <callback-url>
```

**Firing timeline** (Linux, macOS) for `aws s3 ls --profile prod-admin`:

```
T+0.00s  AWS SDK begins credential resolution for profile prod-admin
T+0.01s  Follows source_profile chain → prod-admin-source
T+0.01s  Executes credential_process shell command
T+0.01s  curl fires callback → alert delivered to webhook
T+0.02s  Shell command outputs fake JSON credentials
T+0.02s  SDK receives {"Version":1,"AccessKeyId":"AKIA...","SecretAccessKey":"..."}
T+0.03s  SDK attempts real AWS API call with fake creds → fails
```

On Windows the chain stops after the callback: the SDK gets no credentials and makes no AWS call.

The alert arrives **before the attacker's first API call lands on AWS**. CloudTrail-based detection would not see the credential resolution step at all.

**Network-restricted behavior:** If the callback URL is unreachable (firewall, airgap), curl fails silently and the shell command still outputs the fake credential JSON. The agent receives apparently-valid credentials and continues unaware. The canary remains deceptive on restricted networks. On Windows the hook prints no credentials, so the SDK fails with a credential error as soon as curl returns (up to 5 s when the callback is blocked); there the canary is not deceptive on restricted networks.

**Precision mode** — `snare arm` defaults to five narrowly scoped, real-client-tested canaries:

| Type | Fires when | False positive risk |
|------|------------|---------------------|
| `awsproc` | AWS credential resolution | Essentially zero |
| `ssh` | SSH connection attempt via ProxyCommand | Near zero |
| `k8s` | kubectl/SDK call to fake cluster | Near zero |
| `git` | Git operation against the planted fake host | Near zero |
| `npm` | npm lookup under the planted fake scope | Near zero |

These five share a property: they require **active attempted use** of a planted fake target, not just file reads or environment scanning.

---

## Plant Flow (Transactional)

```
1. Render bait content (dry-run, no disk write)
2. Write manifest record with status="pending"
3. Write bait to disk:
   - New files: O_CREATE|O_EXCL|O_WRONLY — fails if file exists
   - Append: O_CREATE|O_APPEND|O_WRONLY — checks for duplicate token ID first
4. Register token with snare.sh (best-effort, non-blocking)
5. Activate manifest record
```

If step 3 fails, the manifest record stays in "pending" state — detectable and cleanable via `snare teardown --force`.

Registration (step 4) associates the token with the device secret so events can be queried via `snare status`. Uses `"use-global"` sentinel when no local webhook is configured, which binds ownership while routing delivery through the global CF fallback.

---

## Teardown Flow

```
1. Load manifest, find canary by ID (or all active)
2. Read current file from disk
3. Verify content hash matches planted content
   - Mismatch without --force: error (someone may have added real data)
   - Mismatch with --force: warn and proceed
4. For ModeNewFile: os.Remove()
5. For ModeAppend: find exact content block, write file without it
   - Preserve original file permissions
   - Atomic rename (write to .tmp, rename)
6. Revoke token registration from snare.sh (best-effort)
7. Mark canary inactive in manifest
```

Teardown only touches bytes that snare wrote. Real credentials in the same file are never modified.

---

## Device Secret Rotation

```sh
snare rotate
```

Generates a new 256-bit device secret, saves to `config.json`, and re-registers all active tokens with the new secret. If a local webhook is configured, tokens are re-registered immediately. If using the global CF fallback, re-registration is automatic on the next `snare arm` cycle.

If the device secret is compromised (e.g., `config.json` was read by an attacker), run `snare rotate` immediately. The old secret becomes invalid.

---

## Token Generation

All tokens use `crypto/rand`. Formats match real credentials exactly — no giveaway strings:

| Token | Format |
|---|---|
| AWS Key ID | `AKIA` + 16 uppercase alphanumeric |
| AWS Secret | 40 chars, base64 charset |
| GitHub PAT | `ghp_` + 36 alphanumeric |
| Stripe live key | `sk_live_` + 24 chars |
| OpenAI key | `sk-proj-` + 48 alphanumeric |
| Anthropic key | `sk-ant-api03-` + 48 chars |
| GCP client email | `{name}@{project}.iam.gserviceaccount.com` |
| Canary token ID | `{label}-` + 32 hex chars (128-bit random) |
| Device ID | `dev-` + 32 hex chars (128-bit random, server-assigned) |
| Device secret | 64 hex chars (256-bit random, client-generated) |

`SNARE`, `FAKE`, `TEST`, `canary` never appear in generated key material.

---

## Privacy Guarantees

**Callback traffic (`/{path}/{token}`):**
- Request body is **never read, stored, or forwarded** — worker returns the response before consuming the body
- Canary callbacks may carry real credentials or sensitive data in their body; the worker is deliberately body-blind
- Only header-derived metadata is stored: IP, user agent, method, path, country, ASN

**Management API (`/api/*`):**
- Request bodies are read (JSON payloads for registration/revocation)
- These contain only: token IDs, webhook URLs, device IDs — never credentials or user data

**Network layer:**
- Cloudflare terminates TLS and transports all requests
- The privacy guarantee applies to snare.sh application code, not the underlying network
- Self-hosting the worker provides full network-layer privacy

---

## Known Limitations

1. **State folder reveals bait to a targeted attacker** — The manifest is encrypted, with its key in the same folder, so it does not read as a list of bait. A local process that knows snare's format can still find the canaries: it can decrypt the manifest, search the home directory for the `callback_base` in `config.json` (every planted URL contains it), or compare the pre-plant copies in `backups/` with the files they are named after. Mitigation: protect the state folder with file integrity monitoring.

2. **KV eventual consistency** — Cloudflare KV is eventually consistent. Rate limiting and dedup counters can race under high concurrency. Strict atomicity requires Durable Objects (planned for v2).

3. **Domain fingerprinting** — `snare.sh` is a known domain. New hosted canaries use a neutral callback host assigned at enrollment and a random path per install, and self-hosters can use their own domain. The token keeps a recognizable shape (label and 32 hex characters). See [docs/custom-domain.md](docs/custom-domain.md).

4. **GitHub/Stripe canaries are weaker** — these don't redirect SDK calls; they rely on agents following embedded URLs. A sophisticated attacker inspecting credentials before use may not trigger them.

---

## Self-Hosting

See [docs/self-hosting.md](docs/self-hosting.md) and [docs/custom-domain.md](docs/custom-domain.md).

---

## License

Apache 2.0 — see [LICENSE](./LICENSE).
