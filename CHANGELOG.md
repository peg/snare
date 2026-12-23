# Changelog

All notable changes to Snare are documented here.

Format: [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
Versioning: [Semantic Versioning](https://semver.org/)

---

## [Unreleased]

## [0.8.2] - 2026-12-23

### Security
- Go 1.26.12 and `golang.org/x/net` 0.64.0 (GO-2026-7049, GO-2026-7051, GO-2026-7052).
- `snare disarm --force` and `uninstall --force` no longer delete credentials added to a file Snare created. Snare removes only its own block, or keeps a copy beside the file if the block was edited.

### Fixed
- `snare arm` and `snare doctor` now fail when a self-hosted receiver has no webhook to alert (needs an updated receiver).
- `snare prove` works with AWS CLI v1.

### Changed
- Receivers on Cloudflare admit 600 events a day from devices under a week old (was 200), at most 25 from each (was 50).

## [0.8.1] - 2026-12-02

v0.8.0 was tagged but never published; v0.8.1 is the first release with its changes.

### Security
- Worker dev dependency `ws` pinned to 8.23.1 (GHSA-37g9-w4hg-h9qr). Not part of the CLI or the deployed Worker.

## [0.8.0] - 2026-12-01

### Added
- `git-credentials` canary: a credentialed URL in `~/.git-credentials` that fires when a secret scanner such as TruffleHog tests it, so a credential-harvesting worm trips it without using it. Opt-in (`--all`, `--select`, `plant --type git-credentials`).

### Changed
- New installs plant callback URLs under a random path instead of `/c/`, so canaries from different installs share no fixed URL. Receivers answer any such path, including `/c/`, so existing canaries keep alerting. A `SNARE_CALLBACK_BASE` with a path is still used as is; one without a path now gets a random path per machine, which needs an updated receiver and a proxy that forwards it (see [Callback domains](docs/custom-domain.md)).
- Receivers answer AWS CLI and SDK requests with the error AWS returns for an unknown key instead of an image.
- Receivers answer an uncredentialed TruffleHog request for a bare callback URL with a Basic-auth challenge.
- `snare repair` and `snare sync` are now aliases of `snare arm`, which re-registers every active canary and re-enrolls a device the receiver forgot. Unlike the old repair, they also set up an uninitialized machine and plant or restore missing canaries; scripts that ran `snare sync` will now plant.
- `snare arm` ends with one command that trips a canary for real, and `snare --help` leads with five commands.
- Hosted receivers give devices from the last 7 days their own daily event pool, and delete devices that register no canary within 30 days; `snare arm` re-enrolls such a device.
- `snare serve` ignores `--dashboard-token` with a warning.

### Removed
- The `snare serve` web dashboard, its login and `--dashboard-token`. Use `snare events` or your webhook destination.
- `snare prove --report`, `--format`, `--output`, `--redact` and `--pack`.
- The Ansible fleet role and the enterprise, Splunk, Datadog and Sentinel guides. `SNARE_WEBHOOK` and unattended `snare arm` remain.
- The Worker's KV storage mode and KV-to-D1 migration scripts; receivers need D1. A self-hosted Worker still on KV must migrate with the scripts in v0.7.0 before upgrading.
- The `openai`, `anthropic`, `huggingface`, `pypi`, `terraform` and `mcp` canaries can no longer be planted, and `snare prove --pack mcp` is gone. Existing ones keep alerting until removed with `snare disarm --type <type>`.

### Security
- Snare refuses to plant or restore a canary through a symlink below the home directory, inside a git work tree, or in a home managed by yadm, vcsh or a bare git repo directly under home, so a canary can't be committed to a dotfiles repo and leak its URL.
- Canaries no longer carry the hostname as their default label, and token IDs no longer carry any label.
- Receivers answer every callback the same way, including unknown tokens and callbacks refused by limits, storage or maintenance, so the reply reveals neither registration nor dropped alerts. The callback pixel is now a valid GIF.
- User agents and network operator names are escaped in Discord and Slack alerts, so they can't add links, markup or mentions.
- The local manifest is encrypted, so the state folder no longer holds a readable list of canaries or copies of their fake keys. Existing manifests convert on the next run, after which older releases refuse to arm or disarm. Filesystem snapshots may still hold the old plaintext.
- `snare scan` checks every planting spot and still lists canaries when the manifest cannot be read. `disarm --purge` and `uninstall` refuse to delete an unreadable manifest without `--force`.
- The state folder no longer keeps a plaintext copy of each file a canary was appended to; older copies go at the next plant or teardown of that file.

## [0.7.0] - 2026-11-29

### Added
- [Fleet deployment](https://github.com/peg/snare/blob/v0.7.0/docs/fleet.md) guide and an Ansible role for arming many machines and accounts.
- `SNARE_WEBHOOK` sets the `arm` webhook, and `SNARE_VERSION` pins the release the installers fetch.
- `snare arm` and `snare init` ask where to keep local state, offering plain folder names under the user config directory; `--state-dir` and `SNARE_HOME` set it for scripts. `snare config` and `snare status` print it.
- `SNARE_API_BASE` and `api_base` separate the receiver API from the planted callback host; see [Callback domains](docs/custom-domain.md) for running on your own domain. Older CLIs cannot read the split config; do not downgrade after upgrading.

### Changed
- `snare serve --tls-domain` keeps its certificate cache in `certs/` beside the database instead of `$HOME/.snare/serve/certs`.
- `snare arm` never prompts without a terminal and refuses a first unattended run without an alert destination. It exits non-zero when a canary fails to plant or register or the test alert fails, removes canaries that could not register, and sends a test alert only when it planted something or the webhook changed.
- `snare disarm` exits non-zero and keeps snare state when a canary cannot be removed.
- `snare plant` without `--type` plants `awsproc` instead of `aws`.
- `openai`, `anthropic`, `huggingface`, `pypi` and `terraform` are deprecated: they still plant when named, print a warning, and are left out of `--all`.

### Fixed
- Re-running `snare arm` no longer plants a second k8s, pypi-upload or mcp canary, restores deleted canary files with their original token, and moves existing canaries to a new webhook.
- `snare arm` retries a failed test alert on the next run and exits non-zero until it passes, so an unattended re-run cannot hide it.
- On Linux, local state under `~/.config` is found when `XDG_CONFIG_HOME` points elsewhere, and the reverse (for example a login shell and cron or sudo), instead of enrolling a second device.

### Removed
- The `generic` canary type can no longer be planted; existing `generic` canaries stay removable with `disarm`/`teardown`.

### Security
- Hosted canaries call back to a neutral host that the receiver assigns at enrollment, instead of `snare.sh`; the API stays on `snare.sh`. Existing configs and canaries keep working; see [Callback domains](docs/custom-domain.md) to move them.
- The hosted Worker answers only `/c/` paths on callback hosts, so probing one reveals nothing.
- Planted comments, account and server names vary per install, and the fallback label is no longer `snare`. Dropped `StrictHostKeyChecking no` (ssh), MCP `description` fields and the duplicate `verify:` line (generic).
- Local state moves from `~/.snare` to a plain-named folder under the user config directory (`%LOCALAPPDATA%` on Windows) on the next command, read-only ones included, so a casual home directory listing no longer names snare.
- Pre-plant backups live in the state folder's `backups/` (mode 0600) instead of a `.snare.bak` beside each credential file; disarm removes old `.snare.bak` files, and `disarm --purge` keeps backups of files it could not clean.
- Callback replies to kubectl and npm are a plain 401 JSON instead of an image, on the hosted Worker and `snare serve`.
- `pypi-upload` passwords use the `pypi-` token format, and npm tokens are alphanumeric like real ones.
- k8s canaries no longer set `insecure-skip-tls-verify`; self-hosted receivers need a publicly trusted certificate for them to fire.
- `openai`, `anthropic` and `huggingface` canaries are planted as inert backups (`~/.env.bak`, `~/.env.local.bak`, `~/.env.hf.bak`). The old `~/.env` paths were picked up by dotenv loaders that search parent directories, which could send a project's real API key to the canary base URL. `snare doctor` and `snare status` warn about canaries left at the old paths; move each with `snare disarm --type <type> && snare plant --type <type>`. `disarm` and `scan` still find the old paths.
- Revoking an active canary, changing its webhook or type, or rotating the device secret alerts the previous webhook, on the hosted Worker (D1 only for rotation) and `snare serve`, so a stolen device secret cannot silence canaries unnoticed. Each is a single best-effort attempt, coalesced to one per webhook per minute, so a full `snare disarm` sends one.
- `snare serve` no longer writes webhook URLs, which carry their secret, to its log when a delivery fails.

## [0.6.0] - 2026-11-28

### Added
- Windows release builds and a PowerShell installer (`irm https://snare.sh/install.ps1 | iex`).
- Windows `awsproc` and `ssh` canaries use `curl.exe` instead of `sh`; Terraform, pip and gcloud canaries use their `%APPDATA%` locations.

### Changed
- `snare arm` ends with two next steps (`prove --run`, `doctor`) instead of six; the README leads with guided setup and explains how to get a webhook.

### Security
- Refuse to plant canaries when the callback URL contains characters that are unsafe in shell or `cmd.exe` hooks.

## [0.5.1] - 2026-11-28

### Fixed
- `snare events` on the managed Worker now returns the newest events; event keys sort newest-first and older keys are still read.
- `snare prove` and `doctor --test` no longer fail once a token has 20 or more stored events: test callbacks carry a proof nonce and `prove` matches the new event by identity instead of counting.
- Escape every interpolated value in Telegram alerts so a crafted user agent can no longer make Telegram reject (and drop) the alert.
- `snare disarm` edits the target of a symlinked dotfile instead of replacing the symlink, so the canary no longer stays in the dotfiles repo.
- Worker registrations no longer expire after 365 days. Older registrations are rewritten without a TTL the next time their owner runs `snare status`, `doctor`, `events` or `prove`.
- `doctor` and `status` report a token whose registration lapsed as not registered instead of healthy.
- First-run enrollment with snare.sh retries transient failures and then fails without writing a config, instead of inventing a local device ID the receiver rejects forever. `snare repair` re-enrolls configs left in that state.

### Changed
- snare.sh moves to D1 storage with native rate limits and may briefly return 503 during the move.
- `arm` and `doctor` say a test callback was recorded and ask you to confirm the alert arrived, rather than claiming the webhook fired or the machine is protected; `arm` warns when some canaries failed to register.
- README: awsproc example matches the planted config and real alert (curl UA); hosted webhook destinations stated accurately; note that the callback URL is visible in the config.

## [0.5.0] - 2026-07-27

### Security
- Validate labels against a cross-format-safe character set before interpolating them into callback paths and credential configuration templates.
- Replace the Kubernetes shell-based exec credential plugin with a static fake bearer token and callback API server, preserving detection without executing planted shell commands.
- Move the AWS endpoint canary from `~/.aws/credentials` to the supported `~/.aws/config` endpoint configuration path.
- Retire new planting of the Azure, Docker, GitHub CLI, and Stripe canaries because their prior designs relied on unsupported client behavior. Existing instances remain visible and removable.
- Revalidate stored and global Worker webhook destinations at delivery time, reject embedded URL credentials and redirects, and require approved HTTPS destinations.
- Pin third-party GitHub Actions to reviewed commit SHAs and reduce workflow token permissions.

### Added
- Add a low-noise `pypi-upload` canary using a named, non-default `.pypirc` repository.
- Add explicit proof classifications for every supported detection: real client, manual probe, or template only.
- Run the real-client canary lab in strict CI mode so missing client dependencies fail instead of silently skipping coverage.
- Add a protected, manually approved Cloudflare Worker deployment workflow with tests, access validation, production health verification, version evidence, and rollback guidance.
- Report the active Cloudflare Worker version from the health endpoint.

### Changed
- Expand default precision mode to `awsproc`, `ssh`, `k8s`, `git`, and `npm` after adding real-client proof coverage for all five.
- Place inert MCP backup configurations beside recognizable vendor locations without modifying active MCP client configuration.
- Use the public `HF_INFERENCE_ENDPOINT` setting for the conditional Hugging Face canary.
- Document that Snare detects active fake-target use, not passive file reads.
- Treat non-success webhook responses as delivery failures and classify webhook providers from parsed hostnames instead of URL substrings.
- Move Worker configuration to `wrangler.jsonc`, disable preview and `workers.dev` URLs, and validate deployment bundles in CI.
- Refresh the supported Go toolchain, Go dependencies, and Worker development dependencies.

### Upgrade notes
- Running `snare arm` with no selection now plants Git and npm canaries in addition to AWS credential-process, SSH, and Kubernetes canaries.
- Existing Azure, Docker, GitHub CLI, and Stripe canaries remain tracked and removable, but Snare no longer plants new instances.
- Self-hosted Worker operators should deploy the updated Worker before rolling out the new `pypi-upload` canary so alerts use the correct display metadata.

## [0.4.1] - 2026-07-24

### Security
- Require every callback token, including `snare-test-*`, to have a valid registration before rate limiting, deduplication, event storage, or webhook delivery.
- Require a separate operator-controlled enrollment token for self-hosted `POST /api/devices`.
- Restrict self-hosted webhook delivery to public HTTPS destinations, reject private and reserved IP literals, revalidate DNS results on every connection, bypass environment proxies, and refuse redirects.
- Update `golang.org/x/text` to `v0.39.0`, which contains the fix for GO-2026-5970 / CVE-2026-56852.
- Move the runtime container from out-of-support Alpine 3.20 to the supported Alpine 3.24 release line.

### Changed
- Self-hosted clients can use `SNARE_CALLBACK_BASE` and the one-time `SNARE_ENROLLMENT_TOKEN` environment variable during initialization. Failed custom-server enrollment now fails closed instead of saving an unusable local device ID.
- CLI test commands no longer fire callbacks after test-token registration fails.

### Fixed
- Proof commands preserve the validated `PATH` instead of starting a login shell that could execute a different binary and make Kubernetes proof tests unreliable.

### Upgrade notes
- Self-hosted operators must configure a new `SNARE_ENROLLMENT_TOKEN` distinct from `SNARE_DASHBOARD_TOKEN` before starting the upgraded server.
- Known existing devices continue using their device secrets. If `/api/devices` was reachable from an untrusted network before this upgrade, treat the existing device inventory as untrusted and re-enroll approved clients against a fresh active database.

## [0.4.0] - 2026-05-27

### Added
- `snare prove --output <path>` for writing proof reports as shareable artifacts.
- `snare prove --redact` for share-safe proof reports that remove device IDs, token IDs, labels, cleanup tokens, and absolute local paths.
- Enterprise evaluation, self-hosting, and SIEM integration guides for security-review-friendly pilots.
- `snare serve --help` for self-hosted callback server flag discovery.
- `snare prove --pack mcp` to safely trigger planted MCP canaries with a Streamable HTTP `initialize` probe and verify callbacks through the events API.
- `snare prove --pack all` to run precision and MCP proof recipes in one report.

### Changed
- Proof reports now include event visibility, observed callback latency, and explicit “what this proves” / “what this does not prove” sections.

## [0.3.0] - 2026-05-26

### Added
- `snare prove` for guided precision canary proof commands covering `awsproc`, `ssh`, and `k8s` canaries.
- `snare prove --run` to execute safe precision triggers and confirm callback visibility through the events API.
- `snare prove --report` and `snare prove --format json` for first-success proof reports that capture precision trigger commands, observed callbacks, status, and cleanup commands.

## [0.2.1] - 2026-05-23

### Fixed
- Hardened release archives and self-hosted deployment packaging.

## [0.2.0] - 2026-05-01

### Added
- `snare serve --trusted-proxy <cidr,...>` so self-hosted deployments only trust `X-Forwarded-For` / `X-Real-IP` from explicitly configured reverse proxies
- Server-side `/api/rotate` endpoint and safer `snare rotate` flow that updates the hosted secret before replacing the local secret
- Device ownership on stored events, preserving event access for revoked tokens without opening reads to unrelated devices
- CI coverage for worker tests, plus additional canary inventory, rotation, and serve/event tests

### Changed
- `snare arm --all` and `snare plant --all` now use one canonical list of all 18 implemented canary types, including `git`, `terraform`, and `generic`
- Alert copy and privacy docs now say the precise guarantee: IP, user agent, timestamp, method/path, and coarse network metadata only — no request body inspection
- Webhook guidance now treats webhook URLs as secrets and documents custom JSON endpoints

### Fixed
- Worker and self-hosted webhook logs no longer print raw canary token IDs or webhook URLs on common failure paths
- Worker authentication no longer silently auto-registers unknown devices during authenticated API requests
- Docker registry generation returns errors instead of panicking on `crypto/rand` failure
- Self-hosted callback IP attribution no longer trusts spoofable proxy headers by default
- Discord/Slack alert metadata includes the full canary inventory labels for newer canary types

## [0.1.4] - 2026-03-24

### Fixed
- Worker: unregistered tokens no longer fire the global fallback webhook — probe traffic hitting partial/random token URLs (e.g. `/c/agent-01-`) is silently dropped
- Worker: alert footer text updated to "IP, UA, timestamp only — no request body" (matches website copy)
- Worker: test token callbacks now logged as `CANARY_TEST` instead of `CANARY_FIRED` for cleaner production logs
- Worker: added missing canary types to `CANARY_TYPES` map (huggingface, azure, git, terraform)
- README: replaced example AWS account ID `389844960505` with canonical `123456789012`


## [0.1.3] - 2026-03-18

### Fixed
- Unregistered tokens no longer fire the global fallback webhook — probe traffic hitting random/partial token URLs is silently dropped (#23)
- Added 15s timeout to all outbound HTTP clients — CLI no longer hangs forever if snare.sh is unreachable (#19)
- Write `.snare.bak` backup before appending canary content to existing config files; backup cleaned up on successful disarm (#18)
- Dashboard authentication replaced ?token= query param with HttpOnly session cookie — prevents token leakage to browser history and server logs (#22)
- Session cookie Secure flag is conditional on TLSDomain — plain HTTP self-hosted deployments now work correctly
- Release checksums signed with Sigstore/cosign for tamper verification (#21)

## [0.1.2] - 2026-03-18

### Added
- **`snare arm --select`** — interactive TUI checklist for picking canaries. Arrow keys/j/k, Space to toggle, Enter to confirm. Precision canaries pre-checked. No new dependencies (raw terminal via syscall).
- **`snare events --summary`** — ASN distribution, SDK/user-agent breakdown, likely-AI-agent count, and per-canary hit counts. Covers 12 cloud provider ASNs.
- **`git` canary** (high reliability) — `credential.helper` entry in `~/.gitconfig`, scoped to a fake internal git hostname. Fires on `git credential fill`.
- **`terraform` canary** (medium reliability) — `network_mirror` in `~/.terraformrc` with fake provider namespace. Fires on `terraform init`. New-file-only to avoid HCL conflicts.
- Three-tier reliability system: **precision** (awsproc, ssh, k8s), **high**, **medium**.
- `snare scan` — check canary integrity on disk; detects OK, MODIFIED, MISSING, and ORPHANED canaries.
- Hugging Face canary (`huggingface`) — `~/.env.hf` with `HF_TOKEN` + `HF_ENDPOINT` redirect.
- Docker canary (`docker`) — fake registry entry in `~/.docker/config.json`.
- Azure canary (`azure`) — fake service principal credentials with `tokenEndpoint` redirect (medium reliability).
- Homebrew tap: `brew install peg/tap/snare`.

### Changed
- `snare arm` defaults to precision mode (awsproc, ssh, k8s). Use `--select` for interactive picker or `--all` for all 18 types.
- `--precision` flag removed — precision is now the default.
- Azure moved from precision to medium — not in standard Azure SDK credential chain.
- `npm` promoted from medium to high — scoped registry fires reliably on `npm install`.
- Token generation: `randString()` centralizes giveaway-free generation. Generated credentials no longer contain SNARE, FAKE, TEST, CANARY, HONEY, DECOY, DUMMY, or EXAMPLE.

### Fixed
- Worker: false-positive filtering — AWS canaries require AWS4-HMAC-SHA256 signature, GCP require POST, known scanner orgs (Shodan, Censys, Rapid7) silently dropped.
- `install.sh`: checksum verification fails closed.
- `snare disarm`: revokes token registrations even when no local webhook configured.
- `awsproc`: removed `SessionToken: null` from credential JSON (broke strict SDK parsers).

## [0.1.1] - 2026-03-16

### Fixed
- Worker: false-positive filtering — AWS canaries require AWS4-HMAC-SHA256 signature, GCP canaries require POST, known scanner orgs (Shodan, Censys, Rapid7, etc.) silently dropped
- `install.sh`: checksum verification now fails closed — previously skipped silently if checksum lookup returned empty
- README: added missing commands (`snare doctor`, `snare events`, `snare config`, `snare serve`)
- CHANGELOG: correctly marked v0.1.0 release date

## [0.1.0] - 2026-03-15

### Added
- `snare arm --precision` — plants only the 3 highest-signal canaries (awsproc, ssh, k8s) with near-zero false positive risk
- `snare config` / `snare config set webhook <url>` — post-init webhook management
- `snare doctor [--test]` — validates configuration, canary health, and optionally fires a live test alert
- `snare rotate` — rotates device secret if `~/.snare/config.json` is compromised
- `snare serve --dashboard-token` — required token for self-hosted dashboard auth (was unauthenticated)
- Worker: `X-Snare-Signature` HMAC-SHA256 on outbound webhook requests
- Worker: server-assigned device IDs via `POST /api/devices`
- Worker: token hijack prevention — cross-device re-registration rejected
- Worker: webhook domain allowlist (Discord, Slack, Telegram, PagerDuty, Teams, `use-global`)
- Worker: rate limiting (30 req/min per IP on `/api/*`, 10 alerts/min per token)
- `awsproc` canary — two-profile `credential_process` pattern, fires at credential resolution
- `pypi` canary — `extra-index-url` in `~/.config/pip/pip.conf`
- `mcp` canary — first public MCP security canary
- `ssh` canary — `ProxyCommand` callback in `~/.ssh/config`
- `k8s` canary — kubeconfig with fake cluster server URL
- `npm` canary — scoped registry URL in `~/.npmrc`
- GCP canary: now uses real RSA-2048 key — confirmed fires `token_uri` OAuth redirect
- `install.sh` with SHA-256 checksum verification
- `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`

### Fixed
- `snare events` was sending unauthenticated requests (missing Bearer + Device-Id headers)
- `snare test` was firing an unregistered token — now registers first so worker routes to webhook
- `snare arm` was silently swallowing registration failures
- `snare uninstall` was force-deleting files that changed since planting (footgun)
- Worker `use-global` sentinel was rejected by HTTPS check before sentinel exception
- Worker `forwardAlert` wasn't receiving `env` — webhook signing silently failed
- PyPI template had `trusted-host = snare.sh` — dead giveaway removed
- GCP fake RSA key failed ASN.1 parse in google-auth library before `token_uri` call
- `.env` collision: OpenAI→`~/.env`, Anthropic→`~/.env.local`, Generic→`~/.env.production`
- `arm --dry-run` was mutating config

### Changed
- Canary reliability reclassification: `openai`, `anthropic`, `npm`, `mcp` → medium (were high)
  - These fire conditionally on dotenv loading + base URL override; honest labeling
- `snare serve` now requires `--dashboard-token` (was unauthenticated)
- Worker TTL: 90 days → 365 days for webhook registrations
- Device secret: 128-bit → 256-bit entropy

### Security
- All `/api/*` endpoints require device secret authentication
- Dashboard and dashboard API endpoints gated by `DashboardToken`
- Token hijack prevention: cross-device registration rejected
- Rate limiting on both API and callback endpoints
- Request body never read on `/c/{token}` callbacks (privacy guarantee)

---

## [0.1.0] — TBD

Initial public release.

### Added
- 13 canary types: `aws`, `awsproc`, `gcp`, `github`, `stripe`, `openai`, `anthropic`, `ssh`, `k8s`, `npm`, `mcp`, `pypi`, `generic`
- `snare arm` — one-command setup: init + plant all + test
- `snare disarm` — remove all canaries
- `snare status` — show active canaries with last-seen timestamps
- `snare events` — fetch recent alert events from snare.sh
- `snare test` — fire test alert to verify webhook
- `snare plant / teardown` — granular canary management
- `snare init` — initialize device config
- `snare uninstall` — complete removal
- Cloudflare Worker backend with KV event storage
- Webhook delivery: Discord, Slack, Telegram, PagerDuty, MS Teams
- Content-matching teardown (never touches real credentials)
- Transactional plant flow with manifest activation
- Apache 2.0 license
