# Receiver activation and migration

`worker/wrangler.jsonc` deploys the D1 receiver. `worker/wrangler.d1.example.jsonc`
is a closed-enrollment example for your own account. Both fit the Cloudflare
free plan; see [Free plan headroom](#free-plan-headroom).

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
| Admitted events per UTC day | 1,000 | 50 |
| Suppressed events within that daily allowance | 250 | 10 |
| Retained events | 10,000 | 1,000 |
| Reserved outbound attempts per UTC day | 2,000 | 200 |
| Stored delivery records | 15,000 | — |

Each override may be at most ten times its default (retention at most 30 days),
and a per-device bound may not exceed its global bound.

Global totals live in a trigger-maintained `counts` table, so an admission check
reads a few rows regardless of how many devices, tokens or events are stored.
Writes are the cost to watch: an admitted event, a delivery and each attempt
write roughly 10 to 15 rows including indexes and counters, and retention
deletes add about 10 more per event (see [Free plan headroom](#free-plan-headroom)). Keep `dailyEvents` and `dailyAttempts` low
enough that their worst case fits your D1 plan's daily write quota, and confirm
with staging metrics.

The HTTP receiver allows at most three destinations per event. Event and
attempt admission uses database transactions; it does not rely on KV counters.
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
defaults, 20 devices), blinding every other tenant until UTC midnight. Use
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
   D1 migrations. Set `STORAGE_BACKEND=d1` and bind `SNARE_DB`. Missing required
   bindings must produce 503; never silently fall back to KV after cutover.
4. Use a dedicated test notification sink. Verify ownership, quotas, failure
   recovery, event history and correlated real-client proofs. Keep the Cron
   trigger enabled. See [delivery checks](webhook-delivery.md).
5. Measure actual Worker CPU, D1 rows read/written, queue operations, and storage.
   Include index writes and other applications sharing the account. Local tests
   cannot establish production CPU usage or account entitlements.

## Existing KV data

A fresh empty database must not replace existing device hashes or token owners.
A migration requires a consistent complete KV snapshot, not just active webhook
keys. Device secrets and webhook URLs are sensitive even though the repository
is public; save exports locally with owner-only permissions and never attach
them to issues, pull requests, or CI logs.

Use an explicit maintenance window: pause management writes and event ingestion
while taking and importing the final snapshot. Return temporary errors during
that window so clients do not mistake missing ingestion for success. A prior
staging rehearsal can use a suitably protected copy. Do not export live state
and then let KV continue changing before cutover without a reconciliation plan.

The [local migration helper and backup format](../worker/scripts/README.md) use a JSON array of `{ "name": "KV key",
"value": "JSON value" }` records (values may also be parsed objects). It requires
a complete set of referenced device records and rejects owner conflicts,
unknown key types, malformed state, or capacity violations. It reconstructs
revoked ownership from event history where the old registration was deleted.
It creates a new SQL file with mode 0600 and prints only counts and safe errors.
It does not contact Cloudflare or replay old notifications.

```sh
# 1. Read-only export (token scope: Workers KV Storage Read)
CLOUDFLARE_API_TOKEN=... CLOUDFLARE_ACCOUNT_ID=... \
  node worker/scripts/export-kv.mjs <kv-namespace-id> /private/path/snare-kv.json
# 2. Offline conversion (pass --limits with the target's STORE_LIMITS, if any)
node worker/scripts/migrate-kv-to-d1.mjs /private/path/snare-kv.json /private/path/snare-import.sql
# 3. Schema, then the import, into a NEW empty database
npx wrangler d1 migrations apply <db> --remote -c <private-config>
npx wrangler d1 execute <db> --remote --file /private/path/snare-import.sql -c <private-config>
```

`worker/migration.rehearsal.test.js` runs this whole path in CI against real
workerd D1, using a synthetic namespace with legacy `registered_at` device records,
`use-global` routes and `evr:` events, then authenticates original device secrets, rejects an owner
takeover, serves imported history, delivers a new callback, and confirms a
second import is refused.

KV registrations carried a one-year TTL; D1 registrations do not expire.
Review existing `use-global` registrations before listing their owners in
`GLOBAL_WEBHOOK_DEVICE_IDS`.

Apply generated SQL only to an initialized **empty** D1 schema. Rehearse the
exact export, conversion and import before production. Compare device/token and
event counts, verify original secrets still authenticate, and verify revoked
tokens cannot change owner. Review old events outside the new retention window;
do not silently drop ownership records or truncate a failed migration.

After validation, switch the Worker to the imported D1 binding and the desired
enrollment/rate policy in one controlled release. Retain the private KV snapshot
for recovery. A code rollback after D1 starts receiving writes must retain D1:
reverting to the old KV backend would abandon newer ownership and evidence.
Rollback across the storage boundary requires a reconciled backup, not only an
older Worker version.

## Managed production cutover

This is the record of the completed snare.sh cutover, and the procedure for
moving your own KV deployment. Deploy a version that includes `MAINTENANCE`
support first.

1. Create an empty D1 database. Merge a commit that adds the D1 binding,
   `STORAGE_BACKEND=d1` and `triggers.crons` (as staging) while keeping
   `kv_namespaces`. Let staging qualify it; do not deploy production yet, and
   deploy nothing to production until step 3 passes.
2. Set the Worker secret `MAINTENANCE=1`. `/health` reports `maintenance: true`
   and every API and callback request returns 503. Canary callbacks during the
   window are not recorded, so keep it short.
3. Run **Migrate Production Worker KV to D1** from `main`. It exports KV, copies
   the export into the KV namespace `snare-kv-backup` under a timestamped prefix, imports into the database and fails unless the
   imported counts match. Only counts reach the log. If it fails after the
   import started, delete and recreate the database before retrying. The
   backup copy is one KV write per key, and the free plan allows 1,000 KV
   writes per UTC day across the account. Check the key count first: past that,
   Cloudflare sends a limit email and may reject further writes that day.
4. Deploy the qualified commit to production with `allow_config_change`.
5. Delete the `MAINTENANCE` secret and verify `/health` reports `storage: "d1"`.

Keep both KV namespaces until D1 has run cleanly for 30 days.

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
100,000 Worker requests per day, and 5 GB of D1 storage. Idle cron costs about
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
current route for compatibility. Audit those legacy registrations before
migration: their existing value does not by itself prove operator approval.
Do not import an unreviewed global route into an operator paging destination.

See [Cloudflare abuse controls](cloudflare-abuse-controls.md) for source limits,
invite enrollment, and disabled edge-rule examples that preserve SDK callbacks.
