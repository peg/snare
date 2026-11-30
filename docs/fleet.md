# Fleet deployment

Arm many developer machines, bastions and long-lived CI runners at once. Each user account gets its own device identity and canaries, so an alert names the account that was touched.

## Pick a receiver

| Receiver | What each host needs | Fits |
|---|---|---|
| Hosted `snare.sh` | A webhook URL | Pilots and small teams |
| Your own ([self-hosting](self-hosting.md)) | Callback base and enrollment token, webhook optional | Larger fleets, ephemeral CI, traffic that must stay in your network |

Every `snare arm` on a fresh account enrolls one device. Ephemeral runners that arm on every job create a device per job, so point them at your own receiver.

The hosted receiver limits each source IP to a few enrollments a minute. Behind one NAT, roll out a handful of accounts at a time (for example `serial: 3` in Ansible) and re-run anything that failed, or use your own receiver.

## Unattended runs

`snare arm` is built to be run by automation:

- With no terminal on stdin it never prompts. A first run refuses to start without a webhook unless `SNARE_CALLBACK_BASE` points at your own receiver.
- It exits non-zero if any canary fails to plant or register, or the test alert fails. A canary that could not register is removed, so the next run plants it again.
- Re-runs plant missing types and restore deleted canary files with their original token, so they make no API calls when nothing changed. A changed webhook moves every existing canary to it.
- A test alert goes out only when something was planted or the webhook changed.
- Labels apply to new canaries only; existing ones keep theirs.
- Needs v0.7.0 or later.
- Settings can come from the environment instead of flags:

| Variable | Purpose |
|---|---|
| `SNARE_VERSION` | Release the installers fetch, e.g. `v0.7.0`. Always pin it for fleets. |
| `SNARE_WEBHOOK` | Alert destination. Keeps the URL out of process lists. |
| `SNARE_CALLBACK_BASE` | Your receiver's callback host, e.g. `https://cb.example.com`. Each machine adds its own random path. |
| `SNARE_API_BASE` | Your receiver's API, when it differs from the callback host. |
| `SNARE_ENROLLMENT_TOKEN` | Enrollment token for your receiver. Sent once, never stored. |

Run `snare arm` as the account that should be protected, never as root for someone else: canaries go into that account's home directory.

Unattended runs pick the state folder themselves, under the account's config directory (`$XDG_CONFIG_HOME` or `~/.config` on Linux), and later runs look in both `$XDG_CONFIG_HOME` and `~/.config`, so a cron or sudo run without the login shell's `XDG_CONFIG_HOME` still finds it. Run every snare command with the same `HOME` the arm used. Only set `SNARE_HOME` if you want the folder elsewhere, and then set it for every later command, including `disarm`.

## Ansible

The role in [`deploy/ansible/snare`](../deploy/ansible/snare) installs a pinned release, verifies its checksum, and arms each listed account.

```yaml
- hosts: developer_machines
  roles:
    - role: snare
      vars:
        snare_version: v0.7.0
        snare_users: [alice, bob]
        snare_webhook: "{{ vault_snare_webhook }}"
```

| Variable | Default | Notes |
|---|---|---|
| `snare_version` | none | Required to install. A release tag, v0.7.0 or later. |
| `snare_users` | none | Required. Accounts to arm. |
| `snare_state` | `present` | `absent` disarms each account, removes its snare state and the binary. |
| `snare_webhook` | empty | Required for the hosted receiver. |
| `snare_callback_base`, `snare_api_base`, `snare_enrollment_token` | empty | For your own receiver. |
| `snare_label` | host name | Name shown in alerts. |
| `snare_all` | `false` | Arm every canary type instead of the precision set. |
| `snare_install_dir` | `/usr/local/bin` | |
| `snare_release_url` | GitHub release | HTTPS only. Point at an internal mirror that serves the same archive names and `checksums.txt`. |

The role checks the archive against `checksums.txt` from the same location; verify the cosign signature yourself when you populate a mirror. Keep the webhook and enrollment token in Ansible Vault. The role passes them to `snare` on stdin, so they stay out of task logs, `-vvvv` output and remote process lists. Turn on [pipelining](https://docs.ansible.com/ansible/latest/reference_appendices/config.html#ansible-pipelining): it lets Ansible become an unprivileged user without writing the task, secrets included, to a temporary file on the host.

## Other tools

Anything that can run a shell command as each user works the same way, e.g. MDM scripts, AWS Systems Manager Run Command or a runner bootstrap:

```sh
v=v0.7.0
curl -fsSL "https://raw.githubusercontent.com/peg/snare/$v/install.sh" | SNARE_VERSION="$v" sh
printf '%s\n' "$SNARE_WEBHOOK" | sudo -u alice -H sh -c 'IFS= read -r SNARE_WEBHOOK && export SNARE_WEBHOOK && exec snare arm'
```

`printf` is a shell builtin, so the webhook never appears in a process list or sudo's log.

Fetch the webhook from your secret store at run time. Verify release signatures as in the [enterprise evaluation guide](enterprise-evaluation.md#release-and-install-verification) before mirroring a release.

## Keep it quiet

- Do not arm from cloud-init or instance user data. Anything on the instance can read user data from the metadata service, and it names Snare and your webhook.
- Do not bake armed home directories into images. Every instance would share one device identity and one set of tokens.
- Labels appear in alerts and in planted files. Prefer a plausible name per group, such as `prod-admin-legacy`, over the host name.

## Remove

Set `snare_state: absent`, or run `snare disarm --purge` as each account and delete the binary.
