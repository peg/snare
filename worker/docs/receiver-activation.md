# Receiver activation

The Worker receiver stores all state in D1 (`SNARE_DB`). Without that binding
the API and health routes return 503; callbacks still get the decoy reply and
are logged as `CALLBACK_DROPPED`. `worker/wrangler.jsonc` deploys
the managed receiver and `worker/wrangler.d1.example.jsonc` is a closed-enrollment
example for your own account. Both fit the Cloudflare free plan; see
[Free plan headroom](#free-plan-headroom).

## Default admission bounds

The D1 store uses these defaults, sized for the free managed service. They
are application admission limits, not a Cloudflare billing cap. Override any of
them per environment with a `STORE_LIMITS` JSON var, for example
`"STORE_LIMITS": "{\"maxDevices\": 50000}"`; unknown keys or out-of-range
values make the Worker fail closed instead of silently using defaults.

| Resource | Global bound | Per device |
|---|---:|---:|
| Enrolled devices | 25,000 | — |
| Active tokens | 25,000 | 100 |
| Token records including revoked ownership | 100,000 | 2,000 |
| Admitted events per UTC day, devices older than 7 days | 1,000 | 50 |
| Admitted events per UTC day, devices from the last 7 days | 600 | 25 |
| Suppressed events within that daily allowance | 250 | 10 |
| Retained events | 12,000 | 1,000 |
| Reserved outbound attempts per UTC day | 2,000 | 200 |
| Stored delivery records | 15,000 | — |

Each override may be at most ten times its default (retention at most 30 days),
and a per-device bound may not exceed its global bound. New devices have their
own pool so enrolling throwaway devices cannot use up the allowance of
established ones. Devices that register no token within 30 days are deleted.
A refused event logs `CALLBACK_DROPPED reason=event_admission_limited`; alert on
it in Workers Logs. At the defaults a week of admitted events (11,200) fits in
retention; overrides that raise daily events should raise `retainedEvents` too.

Global totals live in a trigger-maintained `counts` table, so an admission check
reads a few rows regardless of how many devices, tokens or events are stored.
Writes are the cost to watch: an admitted event, a delivery and each attempt
write roughly 10 to 15 rows including indexes and counters, and retention
deletes add about 10 more per event (see [Free plan headroom](#free-plan-headroom)). Keep `dailyEvents` and `dailyAttempts` low
enough that their worst case fits your D1 plan's daily write quota, and confirm
with staging metrics.

The HTTP receiver allows at most three destinations per event. Event and
attempt admission uses database transactions.
Revoking or repairing tokens cannot reset event or delivery budgets. Retention
is seven days, with bounded scheduled cleanup; cleanup lag can cause admission
to stop earlier. Revoked ownership records are intentionally permanent so old
credentials cannot be claimed by another device. Their physical cap prevents
unbounded growth; reaching it requires operator review.

Preview, scanner, probe and coalesced observations share a smaller subset of the
daily allowance, preserving some capacity for activity. These classifications
are forgeable hints; they cannot reserve capacity against every attacker.

Unknown callbacks and API paths create no state and read no rows. Other denied
requests still consume Worker invocations and database reads. Native source limiters and edge rules can reduce
this load but do not guarantee availability under a distributed flood. A known
token flood can consume its owner's daily allowance, and devices that flood
their own tokens can together consume the global daily allowance (with
defaults, 20 established or 24 new devices, each group exhausting its own pool),
blinding the other tenants in that pool until UTC midnight. Use
invite or closed enrollment on any deployment where that matters. These limits accept that
availability tradeoff to keep stored evidence and outbound work bounded.

## Prepare staging

1. Inspect the current account's Workers subscription, D1/Queue allocations,
   usage, zone plan, existing WAF rules, and deployment-token scopes. Public
   product documentation does not establish which features this account has.
2. Copy the example to an environment-specific config; choose distinct staging
   D1, Queue (if used), rate-limit namespaces, domain, and secret values. Start
   enrollment closed or invite-only. Keep existing devices authorized.
3. Create the database and apply `worker/migrations/0001_state.sql` with Wrangler
   D1 migrations and bind `SNARE_DB`. Missing required bindings produce 503.
4. Use a dedicated test notification sink. Verify ownership, quotas, failure
   recovery, event history and correlated real-client proofs. Keep the Cron
   trigger enabled. See [delivery checks](webhook-delivery.md).
5. Measure actual Worker CPU, D1 rows read/written, queue operations, and storage.
   Include index writes and other applications sharing the account. Local tests
   cannot establish production CPU usage or account entitlements.

## Hosted production storage

snare.sh moved from KV to D1 on 2026-11-28. Its KV namespaces are no longer
bound and are kept until 2026-12-28 for recovery only.

## Free plan headroom

Measured against local D1 with the checked-in schema, counting index and
counter rows:

| Operation | Rows written | Rows read |
|---|---:|---:|
| Enroll a device | 3 | 1 |
| Register a canary | 5 | 10 |
| Callback with one delivered alert | 28 | 35 |
| Retention cleanup of that alert | 11 | 6 |
| Cron run with nothing due (every 5 minutes) | 0 | about 40 |
| Unknown token callback or unknown API path | 0 | 0 |

The free plan allows 100,000 rows written and 5 million rows read per UTC day,
100,000 Worker requests per day (shared with any Pages Functions on the
account), and 5 GB of D1 storage. Idle cron costs about
12,000 rows read a day. A new user who arms five canaries costs about 30 rows
written, and each alert about 40. For example, a receiver with 150 new installs
and 150 alerts a day uses about a tenth of the write quota. The default
admission bounds above are the first ceiling a hosted receiver reaches: 25,000
active tokens is about 5,000 devices with five canaries each. Raise them with
`STORE_LIMITS`, within the write budget described above.

When a free daily quota runs out, D1 rejects queries until 00:00 UTC and
callbacks are not recorded. Rate limiting bindings and cron triggers are
included in the free plan. Each free invocation is also limited to 10 ms of CPU
and 50 subrequests, D1 queries included; the outbox batch sizes stay under
that, but confirm CPU with staging metrics. A single self-hosted machine uses well under 1% of
every quota.

## Hosted global webhook routing

New `use-global` registrations require the authenticated device ID in
`GLOBAL_WEBHOOK_DEVICE_IDS`. Existing global registrations can retain their
current route for compatibility. Audit those legacy registrations: their
existing value does not by itself prove operator approval.

See [Cloudflare abuse controls](cloudflare-abuse-controls.md) for source limits,
invite enrollment, and disabled edge-rule examples that preserve SDK callbacks.
