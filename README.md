# Restate Scout (`@restatedev/scout`)

`restate-scout` is a harness-agnostic wrapper that launches any AI coding or operations agent
(`claude`, `codex`, `pi`, `agy`, or a plain shell) against a Restate Cloud environment with
**only a short-lived `environment:read` Scoped Access Token (SAT)**—and optionally scoped
temporary AWS credentials—inside an OS sandbox (or a verified harness sandbox) that blocks
access to the host's ambient credentials.

It has zero npm dependencies and runs directly on Node.js 20.11+ with no build step, so you can
run it straight from GitHub via `npx github:restatedev/scout`. It exposes two binaries:
`restate-scout` and the shorter alias `scout`. (npm and Homebrew distribution are planned once
naming and UX settle.)

## Requirements

- Node.js `>=20.11.0` (plain ESM, zero `npm install` or build step)
- `restate` CLI 1.8.2+ (`restate cloud auth create-token`)
- Optional: `aws` CLI v2 when using `--aws-role` or `--aws-profile`; `gcloud` CLI when using `--gcp-impersonate`
- Sandbox: macOS `sandbox-exec` (built in), Linux `bwrap`, or `--sandbox harness`
  (`pi-sandbox` / Claude Code sandbox)

## Quickstart

Start a read-only incident triage session with a prompt (Scout mints a short-lived
`environment:read` Restate token, optionally narrows your AWS session in-place via
`sts:GetScopedCredentials`, injects environment context, and blocks host credential stores):

```bash
# Interactive Claude Code session with Restate Cloud + read-only AWS access
npx github:restatedev/scout --env prod --aws-profile prod --aws-readonly-policy -- \
  claude "Diagnose why order checkout is failing and propose any commands I should run"

# Non-interactive one-shot triage report
npx github:restatedev/scout --env prod --aws-profile prod --aws-readonly-policy -- \
  claude -p "Diagnose why order checkout is failing"
```

### More examples

```bash
# Launch any harness against a Restate Cloud environment (Restate-only)
npx github:restatedev/scout --env prod -- claude
npx github:restatedev/scout --env prod -- codex
npx github:restatedev/scout --env prod -- pi
npx github:restatedev/scout --env prod -- agy
npx github:restatedev/scout --env prod -- zsh

# Grant broader Restate Cloud scopes in dev/staging (shorthands: read, invoke, operate, deploy, admin, rw, dev, all)
npx github:restatedev/scout --env dev --scope rw -- claude
npx github:restatedev/scout --env dev --scope read,operate -- claude

# Unattended / headless run using an environment API key (SATs up to 24h; key file is hidden from the sandbox)
npx github:restatedev/scout \
  --api-key-file ./restate.key \
  --env-id env_... \
  --admin-url https://....env.eu.restate.cloud:9070 \
  --ingress-url https://....env.eu.restate.cloud:8080 \
  --scope rw --duration 8h \
  -- claude -p "Check service health and report any failing invocations"

# Impersonate a read-only GCP service account (auto-refreshed short-lived access token)
npx github:restatedev/scout --env prod --gcp-impersonate ops-ro@my-proj.iam.gserviceaccount.com -- claude

# Give the agent an existing AWS profile's temporary session as-is (no narrowing)
npx github:restatedev/scout --env prod --aws-profile dev-ro -- pi --no-extensions

# Narrow an existing AWS profile in-place via sts:GetScopedCredentials (no extra IAM role needed)
npx github:restatedev/scout --env prod --aws-profile dev --aws-readonly-policy -- pi --no-extensions
npx github:restatedev/scout --env prod --aws-profile dev --aws-policy ./my-policy.json -- claude

# Assume a separate IAM role (cross-account, managed policy ARN, or source identity)
npx github:restatedev/scout --no-restate \
  --aws-role arn:aws:iam::123456789012:role/OpsReadOnly \
  --aws-policy session-policy.json \
  --aws-source-identity incident-42 \
  -- pi

# Use pi's own pi-sandbox + pi-permission-system instead of outer macOS Seatbelt
npx github:restatedev/scout -p prod --sandbox harness -- pi

# Write confinement defaults: allow cwd writes unless --readonly-cwd, or add explicit paths
npx github:restatedev/scout -p prod --readonly-cwd --allow-write ~/scratch -- pi
npx github:restatedev/scout -p prod --pass-env MY_NON_SECRET_SETTING -- pi

# Dry-run or inspect generated OS sandbox rules without calling STS
npx github:restatedev/scout -p prod --dry-run -- pi
npx github:restatedev/scout --print-sandbox
```

From a local checkout, use `./bin/restate-scout` in place of `npx github:restatedev/scout`. You
can also install globally with `npm i -g github:restatedev/scout` (giving you `restate-scout` and
`scout`).

## How it works

1. **Host resolves and mints credentials outside the sandbox:**
   - **Restate Cloud:** calls `restate [-p <profile>] profile describe --json` and
     `restate cloud auth create-token --scope environment:read --format json`, writing
     `$SESSION_DIR/restate/config.toml` atomically (`0600`) and refreshing it in the background
     before expiry. `--env <name|id>` / `--profile <name>` accept short environment or profile
     names and resolve them uniquely via `restate profile list --json`.
   - **AWS (optional):** `--aws-profile <name>` exports that profile's temporary session as-is
     (`aws configure export-credentials`, refusing static keys). Pair it with
     `--aws-readonly-policy`, `--aws-policy <file>`, or an explicit `--aws-duration` to downscope
     in-place via **`aws sts get-scoped-credentials`** (no extra IAM role needed), stamping
     `--scoped-session-description` into CloudTrail. Or pass `--aws-role` for `sts assume-role`
     (supporting `--aws-policy-arn`, `--aws-source-identity`, `--aws-mfa-serial`,
     `--aws-external-id`, and `--aws-session-name`). Credentials are served over an
     **in-process Unix socket (`$SESSION_DIR/credd.sock`)** via `bin/restate-scout-aws-creds` as
     an AWS `credential_process`—zero AWS secrets are written to disk, refresh is lazy on
     demand, and access stops immediately when the wrapper exits. The wrapper's `[default]` and
     ambient `AWS_PROFILE` aliases point at the same scoped `credential_process`, so login shells
     that re-export `AWS_PROFILE` still use the scoped session. Session metadata and agent
     context record the policy kind separately (`builtin-readonly`, `custom-inline`,
     `managed-arns`, or `none`) and only claim read-only when the built-in read-only policy was
     applied.
   - **GCP (optional):** `--gcp-impersonate <service-account>` mints a short-lived impersonated
     access token via `gcloud auth print-access-token --impersonate-service-account=...` on the
     host, writes it atomically (`0600`) to `$SESSION_DIR/gcp/access_token`, exposes it via
     `CLOUDSDK_AUTH_ACCESS_TOKEN_FILE` with an isolated credential-free `CLOUDSDK_CONFIG`, and
     refreshes it in the background before expiry.
2. **Automatic harness context and skill injection:**
   - Generates a concise non-secret `$SESSION_DIR/context.md` describing the active environment,
     read-only posture, host profile name for suggested mutations, and attached AWS role.
   - Automatically injects it into **`pi`** (`--append-system-prompt <context.md> --skill
     skill/diagnosing-restate-cloud`), **`claude`** (`--append-system-prompt`), **`codex`**
     (`-c developer_instructions=...`), and **`agy`** (`--add-dir <sessionDir>/agy-context`
     containing `AGENTS.md` + `.agents/skills/diagnosing-restate-cloud`, plus
     `--settings '{"enableTerminalSandbox":false}'` on macOS Seatbelt so nested `sandbox-exec`
     does not collide), so the agent immediately knows what environment it is investigating and
     how to propose operator commands. Disable with `--no-inject-context`.
3. **Explicit child environment allowlist and local audit ledger:**
   - Builds the child environment from an explicit allowlist (PATH, HOME, locale, terminal,
     proxy, CA bundle, XDG, and standard LLM provider keys) instead of trying to deny-list
     secrets. Values are additionally scanned for AWS access key IDs (`AKIA`/`ASIA` and related
     prefixes), Restate API keys (`key_...`), and three-part JWTs (`eyJ...`). Use repeatable
     `--pass-env <VAR>` to forward additional non-credential variables; explicit credential
     variables and unsafe values are still refused. `--keep-secrets` is an explicit escape hatch
     that widens to the legacy denylist while still blocking credential variables and values.
   - Appends one non-secret JSON line per session to
     `~/.local/share/restate-scout/ledger.jsonl` (environment ID, scope, `jti`, AWS role/ARN,
     inline policy SHA-256, expiry, command; disable with `--no-ledger`). Set
     `--no-ledger` or `--ledger <path>` for custom auditing.
4. **Two isolation modes (`--sandbox os | harness | none`):**
   - **`os` (default):** write-confined by default. macOS `sandbox-exec` (Seatbelt) and Linux
     `bwrap` deny reading `~/.config/restate`, `~/.aws`, `~/.config/gcloud`, `~/.azure`,
     `~/.kube`, `~/.ssh`, `~/.gnupg`, `~/.netrc`, and make `$SESSION_DIR` read-only while
     permitting connections to `$SESSION_DIR/credd.sock`. Writes are allowed only in the current
     directory (unless `--readonly-cwd`), temp directories, narrow harness state directories,
     and repeated `--allow-write <path>` paths. Host toolchain locations—the package root,
     resolved `restate`/`aws`/Node binary directories, `~/.volta`, `~/.local/bin`, `~/bin`,
     `~/.cargo/bin`, `/opt/homebrew`, and `/usr/local/bin`—are explicitly read-only even when
     nested inside a writable root, preventing the sandboxed agent from tampering with tools
     later executed by the privileged refresh parent. `--strict-writes` is retained as a
     no-op compatibility flag; `--print-sandbox` previews generated rules.
     On macOS Seatbelt, automatically adds `-s danger-full-access` to `codex` so Codex does not
     collide with non-nestable Seatbelt. Linux `bwrap` runs with a PID namespace, fresh `/proc`
     and `/dev`, a read-only root, masks existing denied credential paths, and re-mounts the
     package root and resolved binary directories read-only if they overlap writable cwd.
     **Linux note:** bwrap cannot mask credential paths that do not exist at launch; create the
     expected credential directories (even empty) before starting, or use an outer boundary, so
     paths created later by another process are not exposed through the shared host root.
   - **`harness`:** fails closed for unsupported harnesses and for disabled/missing sandbox
     settings in `claude` or `agy`/`antigravity` (use `--force` only to override intentionally).
     It skips outer `sandbox-exec` and runs pre-flight checks against `pi-sandbox`
     (`strictAllowlist`) + `pi-permission-system` (verifying `~/.config/restate` and/or `~/.aws`
     are denied) or Claude Code's `sandbox.enabled` setting. `--check` runs the same pre-flight
     checks and exits without launching a harness.
5. **Safety and diagnostics controls:** `--dry-run` prints what would be minted or assumed
   without calling STS, `--check` validates harness guards, and `--no-ledger` disables the local
   audit ledger. Signal handling is installed before session resources exist: targeted
   `SIGINT`/`SIGTERM`/`SIGHUP` stop refresh and the credential broker, forward the signal to the
   child, and escalate to `SIGKILL` after 5s if the child does not exit. Interactive TTY `SIGINT`
   is absorbed in the parent so Ctrl-C is delivered directly to the foreground harness once.

## Running tests

```bash
node --test 'test/*.test.mjs'
```

## License

MIT. See [LICENSE](LICENSE).

## Roadmap

- **Current:** lightweight wrapper with Seatbelt/`bwrap`/`harness` modes, automatic injected
  context and skill, refreshed Restate SAT, in-process Unix-socket AWS `credential_process`, and
  human-executed suggested mutations.
- **Planned:** extend the same local credential broker to Restate SATs so no credential file is
  written to disk for any provider, and add a planned MCP integration for richer operator
  workflows and approval flows.
