# Callback domains

Every canary contains a callback URL. If that URL names the project, anyone who
finds one canary can search for the rest and skip them all. Snare therefore
keeps two receiver addresses apart:

| Setting | Used for | Hosted default |
|---|---|---|
| Callback base (`callback_base`) | The URL written into planted files | A neutral host, assigned at enrollment |
| API base (`api_base`) | Enrollment, registration, events | `https://snare.sh` |

A callback URL looks like `https://<host>/<path>/<token>`, sometimes with a
suffix such as `/ssh`. `<path>` is a random segment chosen for each install
when it enrolls, so installs share no fixed path. `<token>` is the canary's
label and 32 random hex characters; it alone identifies the canary. Receivers
accept any path of letters and digits (except `api`) in front of a token, so
older installs whose path is `c` keep working. The callback host answers every
callback-shaped request the same way, whether or not the token exists, and
returns a plain `404` for everything else, so probing it reveals nothing about
the receiver behind it.

You have three choices, from least to most effort:

1. **Shared neutral host (default).** Nothing to set up. The hosted receiver
   assigns it when the machine enrolls, so it is not in Snare's source, and new
   enrollments can move to another host without a CLI release. Every hosted user shares it, so anyone who
   enrolls can learn it.
2. **Your own domain on your own Cloudflare Worker** (free plan). Nobody else
   uses your host, so there is nothing public to match. See [Option A](#option-a-your-own-cloudflare-worker).
3. **Your own domain with `snare serve`** on a server you run. See [Option B](#option-b-snare-serve-on-your-own-server).

Pointing your own domain at the hosted receiver is not available yet.

## Check what you have

```sh
snare config
```

`Callback base` is what new canaries will contain. Configs enrolled before the
receiver assigned hosts show `https://snare.sh/c`, and configs enrolled before
per-install paths end in `/c`. Those canaries keep working; to move them, see
[Moving existing canaries](#moving-existing-canaries).

## Choosing a hostname

- Use a subdomain of a domain that already has a normal website. A bare,
  newly registered domain stands out more.
- Pick a dull name such as `edge`, `api`, `cdn`, `registry` or `sso`. Avoid
  `canary`, `honey`, `trap`, `decoy`, `snare` and your security team's name.
- On your own Worker, use a separate hostname for the API. Planted files
  should never contain the host that serves `/api` or `/health`.
- The host needs a publicly trusted TLS certificate. Some canaries, such as
  `k8s`, verify TLS and send nothing when the certificate is untrusted.
- Certificates are published in Certificate Transparency logs, so the hostname
  becomes public when it gets a certificate. That is fine as long as nothing
  links the name to Snare.

## Option A: your own Cloudflare Worker

You need a Cloudflare account (free plan is enough), a domain whose DNS is on
Cloudflare, a current Node.js LTS release, and a clone of this repository. The example
uses `edge.example.com` for callbacks and `ops.example.com` for the API.

1. **Install and sign in.**

   ```sh
   cd worker
   npm ci
   npx wrangler login
   ```

   On a machine without a browser, set `CLOUDFLARE_API_TOKEN` instead.

2. **Write a private config and create the database.** The copy is
   gitignored; do not commit it. Pass `-c` so Wrangler writes the new
   database into your copy, not into the tracked `wrangler.jsonc`.

   ```sh
   cp wrangler.d1.example.jsonc wrangler.private.jsonc
   npx wrangler d1 create snare-state --binding SNARE_DB -c wrangler.private.jsonc
   ```

   Wrangler fills in `database_name` and `database_id` in the existing
   `SNARE_DB` entry of your copy.

3. **Edit `wrangler.private.jsonc`:**

   - set `name` to a neutral Worker name;
   - add both hosts as custom domains, which also creates their DNS records
     and certificates:

     ```jsonc
     "routes": [
       { "pattern": "edge.example.com", "custom_domain": true },
       { "pattern": "ops.example.com", "custom_domain": true }
     ],
     ```

   - in `vars`, set `"API_HOSTS": "ops.example.com"` so the callback host serves
     only callbacks, set `"ENROLLMENT_MODE": "invite"`, and set
     `SNARE_ENVIRONMENT` to a name of your choice (it appears in `/health`);
   - give each rate limiter a `namespace_id` that is unused in your account.

4. **Create the tables.**

   ```sh
   npx wrangler d1 migrations apply snare-state --remote -c wrangler.private.jsonc
   ```

5. **Deploy and check.**

   ```sh
   npx wrangler deploy -c wrangler.private.jsonc
   curl -fsS https://ops.example.com/health           # {"status":"ok",...,"enrollment":"invite"}
   curl -s -o /dev/null -w '%{http_code}\n' https://edge.example.com/health   # 404
   curl -s -o /dev/null -w '%{http_code}\n' "https://edge.example.com/$(openssl rand -hex 5)/check-$(openssl rand -hex 16)"   # 200
   ```

   The first request to a new custom domain can take a minute while the
   certificate is issued.

6. **Add secrets.** Invite enrollment refuses every new device until the
   enrollment token exists. Save the printed token in your password manager.

   ```sh
   SNARE_ENROLLMENT_TOKEN="$(openssl rand -hex 32)"; echo "$SNARE_ENROLLMENT_TOKEN"
   printf %s "$SNARE_ENROLLMENT_TOKEN" | npx wrangler secret put SNARE_ENROLLMENT_TOKEN -c wrangler.private.jsonc
   npx wrangler secret put WEBHOOK_SIGNING_SECRET -c wrangler.private.jsonc   # optional
   npx wrangler secret put WEBHOOK_ALLOWED_DOMAINS -c wrangler.private.jsonc  # see below
   ```

   Webhooks must use `https://`. Discord, Slack, Telegram, Zapier and
   PagerDuty work as is. For any other destination, set
   `WEBHOOK_ALLOWED_DOMAINS` to a comma-separated list of domains, such as
   `hooks.example.com` (subdomains match). Otherwise `snare arm` plants
   canaries but warns that registration failed, and they will not alert.

7. **Enroll each machine.**

   ```sh
   SNARE_CALLBACK_BASE=https://edge.example.com \
   SNARE_API_BASE=https://ops.example.com \
   SNARE_ENROLLMENT_TOKEN=<token from step 6> \
     snare arm --webhook <your Discord, Slack or Telegram webhook>
   snare doctor --test
   ```

   A callback base without a path gives each machine its own random path.
   The token is sent only with the enrollment request and is not saved. Keep
   it: you need it for each new machine, for `snare init --force`, and when
   `snare repair` re-enrolls a device. Enrollment is
   limited to 3 requests per minute from one address.

[Receiver activation](receiver-activation.md) explains the storage limits and
[abuse controls](cloudflare-abuse-controls.md) explains enrollment modes and
rate limits.

## Option B: `snare serve` on your own server

`snare serve` is one process with SQLite storage. On its own it serves the
dashboard, `/health`, the API and callbacks on one host, and its login page
names Snare. To keep that out of planted files, put a reverse proxy in front
(step 2b).

1. Point DNS records such as `edge.example.com` (callbacks) and
   `ops.example.com` (API) at your server.
2. Generate and save both tokens. The dashboard token protects the dashboard,
   and the enrollment token admits new machines.

   ```sh
   export SNARE_DASHBOARD_TOKEN="$(openssl rand -hex 32)"
   export SNARE_ENROLLMENT_TOKEN="$(openssl rand -hex 32)"
   echo "$SNARE_DASHBOARD_TOKEN $SNARE_ENROLLMENT_TOKEN"   # store both
   sudo install -d -o "$USER" -m 700 /var/lib/snare
   ```

   Then choose one:

   a. **Built-in TLS, one host.** Serve gets a Let's Encrypt certificate for
      the host. It listens on ports 443 and 80 (`--port` is ignored), so both
      must be reachable from the internet. Grant the binary permission to
      bind them rather than running it with `sudo`, which drops the exported
      tokens. Certificates are cached in `certs/` next to the
      database. Planted files will contain this host, and a browser visit
      to it shows the login page.

      ```sh
      sudo setcap cap_net_bind_service=+ep "$(command -v snare)"
      snare serve --tls-domain edge.example.com --db /var/lib/snare/snare.db
      ```

   b. **Reverse proxy, two hosts (recommended).** Run serve on a local port,
      firewall that port from the internet (serve listens on all
      interfaces), and let the proxy send only callback paths on the callback
      host to it. For example, with Caddy:

      ```sh
      snare serve --port 8080 --db /var/lib/snare/snare.db --trusted-proxy 127.0.0.1/32
      ```

      ```caddyfile
      edge.example.com {
        @callback {
          path_regexp ^/[A-Za-z0-9]{1,64}/[A-Za-z0-9_-]{8,80}(/.*)?$
          not path /api/*
        }
        handle @callback {
          reverse_proxy 127.0.0.1:8080
        }
        respond 404
      }
      ops.example.com {
        reverse_proxy 127.0.0.1:8080
      }
      ```

      The ops host serves the dashboard login, so limit it to your own
      network or VPN where you can.

3. Enroll each machine. A callback base without a path gives each machine its
   own random path. With no `SNARE_API_BASE`, the API is the callback host,
   which fits option 2a. For option 2b, set it:

   ```sh
   SNARE_CALLBACK_BASE=https://edge.example.com \
   SNARE_API_BASE=https://ops.example.com \
   SNARE_ENROLLMENT_TOKEN=<enrollment token> \
     snare arm --webhook <webhook URL>
   snare doctor --test
   ```

   The webhook can be any public `https://` URL; serve refuses `http://` and
   private addresses. `snare doctor --test` confirms the receiver recorded a
   test callback, not that the alert arrived, so check your channel too.

## Moving existing canaries

Canaries keep the URL they were planted with. To give a machine a new random
path on the same receiver, for example one enrolled with `/c`:

```sh
snare rotate --path
snare doctor --test
```

It checks that the receiver answers on the new path, then rewrites each
canary's URL in place. Tokens do not change, so copies of the old files still
alert. If a proxy sits in front of `snare serve`, let it forward any callback
path first (step 2b), or pass the path it forwards with
`--callback-base https://edge.example.com/<path>`. Hosted canaries on
`snare.sh/c` cannot change path there; move them to the neutral host as below.

To move a machine to a new receiver, remove the canaries, enroll against the
new receiver and plant again:

```sh
snare disarm
SNARE_CALLBACK_BASE=https://edge.example.com \
SNARE_API_BASE=https://ops.example.com \
SNARE_ENROLLMENT_TOKEN=<token> \
  snare init --force --webhook <webhook URL>
snare arm
snare doctor --test
```

To move hosted canaries from `snare.sh/c` to the neutral host, run the same
commands without any of the environment variables. Re-enrolling gives the
machine a new device ID.

`snare scan` reports leftover canary URLs on any host and path, but it looks only in `~/.aws`, `~/.config`, `~/.kube`, `~/.ssh`,
`~/.npmrc`, `~/.pip`, `~/.env`, `~/.env.local` and `~/.env.production`. Check git by hand with
`grep -nE '/[0-9a-f]{32}' ~/.gitconfig`. If scan suggests `snare disarm --purge && snare arm`,
set the environment variables again before `arm`, or the machine enrolls with
the hosted receiver.

## What a custom domain does not hide

The path differs per install, but the token still has a shape: a label and 32
hex characters, often followed by a short suffix such as `/ssh`. A neutral or
private host and a random path defeat a search for a known host or path, not a
search for that token shape. Canaries planted before per-install paths keep
`/c/` until `snare rotate --path` moves them, and the receivers still accept
`/c/` for them; they answer it exactly like any other path, so it reveals
nothing to someone probing the host. The label is the machine's hostname unless
you pass `--label` to `snare arm`.

## Environment variables

| Variable | Effect at `snare init` and first `snare arm` |
|---|---|
| `SNARE_CALLBACK_BASE` | Callback base written into canaries: `http(s)://host[:port][/path]`, with no user, query or fragment. Without a path, each machine gets its own random one, and enrollment stops if the receiver does not answer it; with a path, that exact base is used, and its last segment must be letters and digits other than `api`. Unset, the hosted receiver assigns a host and the machine picks a random path. |
| `SNARE_API_BASE` | API base. If unset with a custom callback base, the callback base without its last path segment is used. Setting it without `SNARE_CALLBACK_BASE`, or pairing `https://snare.sh` with a custom callback base, is refused. |
| `SNARE_ENROLLMENT_TOKEN` | Sent as a bearer token on `POST /api/devices` whenever it is set, at enrollment and re-enrollment. Required by receivers in invite mode, which includes every `snare serve`. Never saved. |

Both bases are stored in `config.json` in the state folder (`snare config` prints it) and used until you run
`snare init --force` or `snare disarm --purge`.
