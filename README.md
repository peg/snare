# snare

[![CI](https://github.com/peg/snare/actions/workflows/ci.yml/badge.svg)](https://github.com/peg/snare/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/peg/snare)](https://github.com/peg/snare/releases/latest)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

**Credential canaries for AI agents.**

Snare plants fake AWS, SSH, Kubernetes, Git and npm credentials where real ones live. Normal work doesn't touch them. When something does, whether a hijacked agent, a malicious package or a person, the tool's own configuration calls home and you get an alert.

No daemon, proxy or policy changes. `snare arm` plants, `snare disarm` removes.

```sh
curl -fsSL https://snare.sh/install | sh
snare arm
```

---

## How it works

A hijacked agent does something a healthy one doesn't: it goes looking for credentials it was never given, and tries them.

Snare puts bait where it looks, using hooks the tools already support. The default `awsproc` canary is an AWS profile whose `credential_process` makes a callback while the SDK is still resolving credentials, before any request reaches AWS:

```ini
# ~/.aws/config
[profile prod-admin]
role_arn = arn:aws:iam::123456789012:role/OrganizationAccountAccessRole
source_profile = prod-admin-source
region = us-east-1

[profile prod-admin-source]
credential_process = sh -c 'r=$(curl -sf "https://<callback-host>/<path>/<token>" -o /dev/null -w "%{http_code}" 2>/dev/null); printf "{\"Version\":1,\"AccessKeyId\":\"AKIA...\",\"SecretAccessKey\":\"...\"}"'
```

It reads like an ordinary assume-role chain. Profile names and comments vary per install. On Windows the hook is a plain `curl.exe` call that returns no credentials, so the AWS client fails right after the callback.

The agent sees a flaky AWS response. You see this:

```
⚙️ AWS (credential_process) canary fired — agent-01
Token   agent-01-••••••••
Time    2026-03-14 04:07:33 UTC
IP      34.121.8.92       Location  Council Bluffs, US
Network Amazon Technologies Inc (AS16509)
UA      curl/8.0
Cloud infrastructure   Request originated from Amazon Technologies Inc
```

The user agent is the callback helper's (here, curl), not the SDK or the agent behind it. **The planted hook is the sensor.** Snare reports that the bait was used, and from where; it does not claim who or what used it.

Anyone who reads the file can see the callback URL, and anyone who calls it raises an alert. New hosted installs call back to a neutral host assigned at enrollment, not to `snare.sh`, under a random path chosen per install, so canaries share no fixed URL. Older canaries keep their `/c/` URLs and still alert; `snare rotate --path` moves them. For a host nobody else shares, see [Callback domains](docs/custom-domain.md).

---

## Install

```sh
curl -fsSL https://snare.sh/install | sh      # Linux, macOS
brew install peg/tap/snare                    # Homebrew
```

```powershell
irm https://snare.sh/install.ps1 | iex        # Windows PowerShell
```

Or download a binary from [releases](https://github.com/peg/snare/releases) and [verify it](#verifying-releases).

Runs on Linux, macOS and Windows 10 (1803) or later, with no other dependencies. On Windows the `awsproc` and `ssh` hooks call the built-in `curl.exe`, and the `terraform`, `pypi` and `gcp` canaries use their `%APPDATA%` locations. The `git` canary needs Git for Windows, `snare prove --run` needs Git Bash, and `arm --select` needs a Linux or macOS terminal for now.

---

## Quick start

```sh
snare arm
```

The first run asks where alerts should go (Discord, Slack or Telegram), walks you through getting the URL, plants the canaries and sends a test alert. With a webhook URL already in hand:

```sh
snare arm --webhook https://discord.com/api/webhooks/YOUR/WEBHOOK
```

```
  ✓ initialized (device: dev-2146102a5849a7b3)

  Planting canaries...
  Precision mode: planting active-use canaries only (awsproc, ssh, k8s, git, npm)
  These stay quiet unless a planted fake target is explicitly used.
    ✓ awsproc      ~/.aws/config
    ✓ ssh          ~/.ssh/config
    ✓ k8s          ~/.kube/staging-deploy.yaml
    ✓ git          ~/.gitconfig
    ✓ npm          ~/.npmrc

  ✓ test callback recorded — check your alert channel for the test alert

  🪤 5 canaries armed.

  Precision mode is safe for first run: alerts require active use of the fake
  profile, host, cluster, repository, or package scope. Passive reads do not fire them.

  Next:
    snare prove --run   safely trip each precision canary and confirm snare recorded it
    snare doctor        check health any time; it says what to fix
  Remove everything with `snare disarm`.
```

`snare status` shows `never fired` until something uses a canary. That is normal.

### Get a webhook

- **Discord:** Server Settings → Integrations → Webhooks → New Webhook → pick a channel → Copy Webhook URL.
- **Slack:** [api.slack.com/apps](https://api.slack.com/apps) → Create New App → From scratch → Incoming Webhooks → turn on Activate Incoming Webhooks → Add New Webhook to Workspace → pick a channel → copy the URL.
- **Telegram:** create a bot with @BotFather and send it a message. Find your chat ID in `https://api.telegram.org/bot<TOKEN>/getUpdates`, then use `https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<CHAT_ID>`.
- **Anything else:** the hosted receiver also sends its generic JSON payload to Zapier catch hooks. For any other HTTPS endpoint, [self-host](docs/self-hosting.md): `snare serve` accepts any public HTTPS URL, and a self-hosted Worker needs the endpoint's domain in `WEBHOOK_ALLOWED_DOMAINS`.

Treat webhook URLs as secrets: don't commit, screenshot or share them. Change it later with `snare config set webhook <url>`.

Evaluating Snare for a team or lab? Start with the [enterprise evaluation guide](docs/enterprise-evaluation.md), then wire alerts to your SIEM with the [webhook integration docs](docs/integrations/generic-webhook.md).

---

## Canary types

`snare arm` plants the five precision canaries. They need active use of a fake profile, host, cluster, repository or package scope, so they stay quiet during normal work. Tests or automation that use those fake targets will fire them too.

| Type | Planted in | Fires when |
|------|------------|------------|
| `awsproc` | `~/.aws/config` | An AWS SDK or CLI resolves the fake profile, before any API call |
| `ssh` | `~/.ssh/config` | Something connects to the fake host (`ProxyCommand`) |
| `k8s` | `~/.kube/<name>.yaml` | `kubectl` contacts the fake cluster's API server |
| `git` | `~/.gitconfig` | Git accesses the fake host (scoped URL rewrite) |
| `npm` | `~/.npmrc` | npm looks up a package under the fake scope |

The rest are opt-in, with `snare arm --select`, `--all` or `snare plant --type <type>`. Deprecated types still plant when named, print a warning, and are left out of `--all`:

| Type | Planted in | Fires when | Tier |
|------|------------|------------|------|
| `aws` | `~/.aws/config` | The AWS CLI, or an SDK that supports `endpoint_url`, uses the profile | High |
| `gcp` | `~/.config/gcloud/sa-*.json` | Something explicitly loads the service-account file and google-auth refreshes via `token_uri` | High |
| `pypi-upload` | `~/.pypirc` or an inert backup | A publisher uploads to the named internal repository | High |
| `pypi` (deprecated) | `~/.config/pip/pip.conf` | pip queries the extra index; **this includes your own installs** | High-noisy |
| `mcp` | `~/.cursor/mcp.json.bak` or a similar inert backup | Only if a client is pointed at the backup and connects to its fake server | Medium |
| `terraform` (deprecated) | `~/.terraformrc` | `terraform init` resolves a provider under the fake namespace | Medium |
| `openai` (deprecated) | `~/.env.bak` | Only if a process loads the file and honors `OPENAI_BASE_URL` | Low |
| `anthropic` (deprecated) | `~/.env.local.bak` | Only if a process loads the file and honors `ANTHROPIC_BASE_URL` | Low |
| `huggingface` (deprecated) | `~/.env.hf.bak` | Only if a process loads the file and honors `HF_INFERENCE_ENDPOINT` | Low |

**High** canaries fire on active use by anyone: a person, a compromised agent or a scanner. **High-noisy** canaries also fire during normal development; use them only for aggressive monitoring. **Medium** canaries depend on the client: someone who copies the fake key and calls the real API directly will not trip them. **Low** canaries are inert backups that fire only if something loads them explicitly.

Which client behavior each type relies on, and how it was proven, is in [Detection contracts](docs/detection-contracts.md). `azure`, `docker`, `github`, `stripe` and `generic` were retired because they relied on unsupported client behavior; existing instances stay visible and removable.

### awsproc in detail

When a client runs `aws s3 ls --profile prod-admin`:

```
AWS CLI begins credential resolution
credential_process runs the callback helper
helper attempts a callback to the callback host
SDK receives synthetic credentials and attempts the AWS operation
notification delivery runs independently and may retry
```

The callback runs before the AWS operation. That is a detection opportunity, not a promise that the alert lands before the operation fails.

If egress blocks the callback, the hook still returns synthetic credentials but Snare sees nothing. Using those raw keys against real AWS later does not trigger Snare; a later alert needs the callback-bearing config to travel with them and run.

### mcp

Plants a fake MCP server config in a discoverable location that no client loads automatically. Its HTTP transport URL is the callback host. Your active MCP client configs are not touched.

To prove it without wiring it into a real client:

```sh
snare prove --pack mcp --run --report
```

This checks the planted snippet, sends a Streamable HTTP `initialize` probe to a copy of its fake server URL on a unique proof path, and waits for that exact callback through the events API.

---

## Limits

Snare fires on use, not on reads: an agent that only reads `~/.aws/config` triggers nothing. It detects and does not block. An alert reports that the bait was used and from where, not whether a person or a model used it, and the canary needs a network path to the callback host when it is used.

---

## Commands

Everyday:

```sh
snare arm [--webhook <url>]  # plant precision canaries; test alert when new ones are planted
snare prove --run            # safely trip each precision canary and confirm the hit was recorded
snare doctor                 # health check; says what to fix
snare status                 # canaries and when each last fired
snare events                 # alert history
snare disarm                 # remove all canaries (keep config)
```

`snare arm` is idempotent: running it again skips canaries already planted and adds any that are missing.

More:

```sh
snare arm --select | --all   # pick canaries, or plant all 9 non-deprecated types
snare plant --type k8s --label prod-cluster  # plant one canary
snare teardown --token <id>  # remove one canary (--dry-run to preview)
snare repair                 # re-register canaries when doctor reports drift (alias: sync)
snare scan                   # check planted files and agent auto-run settings, offline
snare scan --accept          # trust the current auto-run settings
snare test                   # send a test alert only
snare doctor --test          # health check plus a live callback test
snare prove --pack mcp|all   # include MCP canaries in the proof
snare prove --format json --redact --output proof.json  # share-safe proof report
snare events --summary       # ASN and user-agent breakdown
snare config                 # show config, including the callback base
snare config set webhook <url>  # change where alerts go
snare rotate                 # rotate the device secret if config.json leaked
snare rotate --path          # move canaries to a new random callback path, same tokens
snare serve                  # run the self-hosted receiver
snare disarm --purge         # remove canaries and the state folder
snare uninstall              # remove everything, including the binary
```

`snare scan` also watches settings that make AI agents and editors run commands on their own: Claude Code hooks and helper commands, MCP server entries (Claude Code, Claude Desktop, Cursor, Gemini CLI, Windsurf, VS Code) and VS Code tasks that run on folder open. It checks your user settings and repositories directly under `~/src`, `~/code`, `~/projects`, `~/dev`, `~/repos`, `~/work`, `~/git` and `~/workspace`. The first scan records a baseline of hashes; later scans list new or changed entries and exit 1 until you run `snare scan --accept`, which adds them to what is trusted (so settings that differ between branches stay quiet once accepted). Values under `env` and `headers` are never printed. Malware that persists through developer tools commonly adds entries like these. Repositories nested deeper, or symlinked, are not checked. It is a local check and sends no alert.

`snare prove --run` plants nothing new. It runs isolated temporary copies of your canaries on unique callback paths, checks the matching events arrive, and leaves your files unchanged. It proves the snippet fires, not how it interacts with the rest of your configuration or whether your webhook delivered; see [detection contracts](docs/detection-contracts.md#correlation-in-cli-proof-reports).

In `snare status`, `never fired` means the canary is registered and waiting. `events unavailable` means Snare could not read its events; run `snare doctor`, then `snare repair` if it suggests it.

---

## Alerts

Each alert includes:

- Which canary fired, and on which machine
- Timestamp (UTC)
- IP, city and country
- ASN and hosting organization, as network context
- User agent, as a client hint that can be forged or belong to a callback helper
- Whether the request came from cloud infrastructure

When webhook signing is configured, alerts carry an `X-Snare-Signature` (HMAC-SHA256) header so receivers can verify the sender.

See [generic webhooks](docs/integrations/generic-webhook.md), [Splunk](docs/integrations/splunk.md), [Datadog](docs/integrations/datadog.md) and [Microsoft Sentinel](docs/integrations/sentinel.md) for SIEM integration.

---

## Privacy

Callback handlers never read request bodies. A tripped canary can carry real credentials or prompts in its body, and the receiver does not inspect, store or forward them. Nor does it store or forward credential material in authorization headers; it records only whether an AWS signature is present. On the hosted receiver, Cloudflare still terminates the connection. Self-host if you need control of the network layer.

Stored evidence: token, device and event IDs, timestamp, IP, user agent, method, path, city and country, ASN, optional bot score, bounded SDK header hints, classification and suppression status, and proof correlation when present. Delivery state and registration metadata are stored separately. This metadata can be sensitive even without bodies.

Local state lives in a folder with a plain name under your user config directory (`~/.config`, `~/Library/Application Support` or `%LOCALAPPDATA%`); `snare config` prints it. Choose it at the first `snare arm`, with `--state-dir`, or with `SNARE_HOME`. The suggested names are public, so this only keeps a casual directory listing from naming snare. The manifest there (mode 0600) is never uploaded. Token IDs carry 128 bits of randomness, and reading events requires the owning device's secret.

---

## Side effects

> **PyPI:** `snare plant --type pypi` adds an `extra-index-url` to your pip config. Every `pip install` then queries the callback host as an extra index, so package names appear in request metadata when it fires. Remove it with `snare teardown --type pypi`.

> **npm:** `snare plant --type npm` adds a scoped registry entry. Only packages under the fake scope are affected. Remove it with `snare teardown --type npm`.

---

## Self-hosting

Self-host when you need your own callback domain, full network-layer control, private retention or SIEM relay. The repo has both the Cloudflare Worker (`worker/`) and a standalone `snare serve` with Docker Compose.

Standalone:

```sh
SNARE_DASHBOARD_TOKEN="$(openssl rand -hex 32)" \
SNARE_ENROLLMENT_TOKEN="$(openssl rand -hex 32)" \
  snare serve --port 8080 --db /var/lib/snare/snare.db
```

Docker Compose:

```sh
{
  echo "SNARE_DASHBOARD_TOKEN=$(openssl rand -hex 32)"
  echo "SNARE_ENROLLMENT_TOKEN=$(openssl rand -hex 32)"
  echo "SNARE_PORT=8080"
} > .env
docker compose up -d
curl -fsS http://localhost:8080/health
```

Callbacks need a publicly trusted TLS certificate; the `k8s` canary verifies it and sends nothing otherwise.

Expose `snare serve` only behind a reverse proxy you control. The server ignores `X-Forwarded-For` and `X-Real-IP` unless you set `--trusted-proxy <cidr,...>` for the proxy networks allowed to supply them.

The [self-hosting guide](docs/self-hosting.md) covers reverse proxies, backups, upgrades, the Cloudflare Worker and client `callback_base`. [Callback domains](docs/custom-domain.md) covers running callbacks on your own domain. For a Worker on D1, follow the [activation guide](docs/receiver-activation.md) and [abuse controls](docs/cloudflare-abuse-controls.md).

---

## Verifying releases

Release checksums are signed with [Sigstore/cosign](https://docs.sigstore.dev/) using keyless OIDC signing from GitHub Actions:

```sh
snare_release_tag=v0.6.0 # replace with the exact tag you downloaded
cosign verify-blob \
  --bundle checksums.txt.bundle \
  --certificate-identity "https://github.com/peg/snare/.github/workflows/release.yml@refs/tags/${snare_release_tag}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  checksums.txt
```

This checks that the checksums file is unchanged and was signed by Snare's release workflow for that exact tag. Then verify the archive with `sha256sum -c checksums.txt` on Linux or `shasum -a 256 -c checksums.txt` on macOS.

---

## License

Apache 2.0. See [LICENSE](./LICENSE).
