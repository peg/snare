# Snare docs

These docs are written for security engineers evaluating, piloting, or operating Snare beyond a single local test.

- [Callback domains](custom-domain.md) — keep planted URLs from naming Snare, and run on your own domain.
- [Self-hosting](self-hosting.md) — Docker Compose, `snare serve`, Cloudflare Worker deployment notes, reverse proxy guidance, backups, and upgrades.
- [Receiver activation](receiver-activation.md) — D1 quotas, staged activation, private KV migration, and rollback boundaries.
- [Cloudflare abuse controls](cloudflare-abuse-controls.md) — enrollment, native limits, and edge-rule candidates that preserve SDK callbacks.
- [Durable webhook delivery](webhook-delivery.md) — queue topology, privacy-preserving message contract, retry policy, and rollout gates.
- [Generic webhooks](integrations/generic-webhook.md) — event schema, signature verification, and relay guidance.
