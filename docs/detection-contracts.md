# Detection contracts

Snare distinguishes signal quality from proof quality. A rendered template is
not evidence that the named client honors it.

Proof levels:

- **Real client:** an automated test plants the canary, invokes the actual
  client, and requires the callback to arrive.
- **Manual probe:** Snare can validate the callback protocol, but CI does not
  yet invoke a representative production client.
- **Template only:** structure and teardown are tested, but client behavior is
  conditional or has not yet earned a real-client claim.

| Type | Default | Proof | Trigger contract |
|---|---:|---|---|
| `awsproc` | Yes | Real client | AWS CLI resolves a named `credential_process` profile. |
| `ssh` | Yes | Real client | OpenSSH targets the planted fake host and runs its scoped `ProxyCommand`. |
| `k8s` | Yes | Real client | kubectl contacts the kubeconfig's callback API server using a static fake token. |
| `git` | Yes | Real client | Git targets the planted fake host and applies the scoped URL rewrite. |
| `npm` | Yes | Real client | npm looks up a package under the planted fake scope. |
| `aws` | No | Real client | AWS CLI uses a named profile whose supported shared-config `endpoint_url` is the callback. |
| `gcp` | No | Real client | google-auth explicitly loads the planted service-account JSON and refreshes through `token_uri`. |
| `pypi-upload` | No | Template only | A publisher explicitly selects the named internal repository from the planted `.pypirc`. |
| `git-credentials` | No | Manual probe | A URL secret scanner (TruffleHog's URI detector) or anything else requests the credentialed URL in `~/.git-credentials`. The receiver answers 200 with credentials and a Basic challenge without, so the scanner reports it as verified. |

The CI canary lab runs in strict mode: missing AWS CLI, OpenSSH, kubectl, Git,
npm, or google-auth dependencies fail the job instead of silently skipping the
corresponding real-client proof.

Retired types (`azure`, `docker`, `github`, `stripe`, `generic`, `openai`,
`anthropic`, `huggingface`, `pypi`, `terraform`, `mcp`) can no longer be
planted. Existing instances keep alerting and can be removed with `snare disarm`.

## Proving a canary

`snare prove` prints the client command that trips each planted canary.
`--run` runs it against the planted file and waits for a new event on that
token, so it sends a real alert. `snare doctor --test` and `snare repair`
instead call the device's test token with a random 128-bit proof identifier
in the callback path, and pass only when an event carrying that identifier is
stored. A proof identifier is correlation metadata only: it does not authorize
requests or suppress alerts. Callback bodies remain unread.

## Retired types

`azure`, `docker`, `github`, `stripe`, and `generic` are no longer plantable:

- The former Azure JSON file is not part of the Azure CLI or default SDK
  credential chain.
- Docker registry configuration cannot retain a token-specific callback path
  without a token-specific hostname and DNS design.
- GitHub CLI does not support the former `api_endpoint` field in `hosts.yml`.
- Stripe CLI has no supported per-profile API endpoint redirect for this use.
- No common client reads the former `generic` file's `API_BASE_URL`.

Existing manifest entries remain known to `status`, `scan`, and teardown, so
upgrades do not strand already planted files.

## Detection boundary

These are active-use tripwires. Reading, copying, or exfiltrating a planted file
without invoking its configured tool path does not produce a callback. `snare
scan` detects missing or modified bait, but passive file-open telemetry would
require a separate resident OS sensor.
