# Local worktree validation and baseline scanning (v0.5)

`suka-runner validate` executes a repository's approved validation gates against
an existing local Git worktree, including uncommitted changes, without using
GitHub Actions. It is the Qoder pre-PR execution path and does not require the
HTTP controller, Docker, or GitHub credentials.

Local execution is **developer evidence, not independent CI acceptance**. Every
receipt records `independent_ci: false` and `authority:
local-developer-evidence`; a passing local receipt must never be presented as
independent review, CI acceptance, or deployment approval.

## Usage

```sh
suka-runner validate \
  --workspace . \
  --profile review \
  --profile-file /path/outside/repo/yapa.json \
  --agent qoder
```

- `--workspace` may be the worktree root or any subdirectory; the runner
  resolves the worktree root with `git rev-parse --show-toplevel`.
- `--profile` selects a named profile from the profile file (default `review`).
- `--profile-file` is the declarative profile. It must be kept outside the
  public repository (see discovery below).
- `--receipt-dir` defaults to `$XDG_STATE_HOME/suka-runner/receipts` or
  `~/.local/state/suka-runner/receipts`. Receipts and gate logs are never
  written into the validated worktree.
- `--require-clean` refuses a worktree with tracked or untracked changes.
  Dirty worktrees are otherwise allowed and are bound into the receipt through
  the commit SHA, status digest, and tracked diff digest.

Exit status is `0` only when every gate passes. A failed, timed-out, or
cancelled gate returns non-zero and marks the receipt `result: failed`; a
failed validation cannot be represented as a successful build.

## Profile discovery

When `--profile-file` is omitted the runner checks, in order:

1. `$SUKA_RUNNER_PROFILE_FILE`
2. `<worktree>/.suka/runner.json`
3. `$SUKA_RUNNER_PROFILE_DIR/<repo>.json`
4. `$XDG_CONFIG_HOME/suka-runner/profiles/<repo>.json`
   (or `~/.config/suka-runner/profiles/<repo>.json`)

`<repo>` is the repository name derived from the worktree's GitHub `origin`
remote. If the profile declares `repository`, it must match the worktree origin
when the origin is a GitHub URL.

## Declarative profile format

```json
{
  "schema": 1,
  "repository": "OnyGroup/example",
  "profiles": {
    "review": {
      "description": "Pre-PR validation required by AGENTS.md",
      "timeout_seconds": 3600,
      "gates": [
        {
          "id": "lint",
          "title": "Lint",
          "command": ["corepack", "pnpm", "lint"],
          "timeout_seconds": 600
        }
      ]
    }
  }
}
```

Gate properties:

- `id` — lowercase identifier (`^[a-z][a-z0-9-]{0,63}$`), unique in the profile.
- `title` — display label.
- `command` — argv array only; no shell interpolation is added by the runner.
  Commands must be the repository's existing approved validation commands.
  The runner does not define, replace, or weaken those commands.
- `builtin` — the only supported value is `secret-scan`, which runs the
  runner's portable baseline secret scan against the whole worktree. A gate
  must declare exactly one of `command` or `builtin`. Built-in gates do not
  accept `workdir` or `allow_env`.
- `workdir` — optional relative directory inside the worktree.
- `timeout_seconds` — optional per-gate timeout (maximum 14400). Defaults to
  the profile timeout, then 3600.
- `allow_env` — optional allowlist of additional environment variable names.

The profile file is repository/operator configuration and must live outside
the public `suka-runner` repository. Example profiles in `examples/` contain
only generic placeholder commands.

## Environment handling

Gates run with the validating worktree as the working directory. The runner
inherits ordinary local toolchain variables (`PATH`, `HOME`, locale, caches),
but removes variables whose names indicate credentials or tokens
(`*TOKEN*`, `*SECRET*`, `*PASSWORD*`, `*CREDENTIAL*`, `*API_KEY*`, `AWS_*`,
`GITHUB_*`, `GH_*`, `GIT_*`) and never writes environment values into the
receipt. Only OS/architecture and tool versions are recorded. This filtering
is not isolation: local mode executes trusted developer code on the local
machine and must not be used for untrusted or shared-host execution.

## Receipt

Each run writes `<receipt-dir>/<timestamp>-<commit>-<profile>-<id>/`:

- `receipt.json` — structured summary with a SHA-256 content digest
- `logs/<gate-id>.log` — bounded per-gate output (4 MiB cap, `log_truncated` set)

The receipt includes:

- `execution_mode: local-worktree`, `authority`, `independent_ci: false`
- repository, agent, profile name and profile digest
- worktree path, branch, commit SHA, `dirty`, status/diff/worktree digests
- runner version, OS/architecture and tool versions
- per-gate status (`passed`, `failed`, `timed_out`, `cancelled`), exit code,
  duration, start/finish timestamps, log digest/size and truncation flag
- aggregate `result`, `passed`/`failed` counts and failure summary
- a SHA-256 `digest` over the receipt content

Verify a receipt and its adjacent logs:

```sh
suka-runner verify-receipt --receipt /path/to/receipt.json
```

Verification fails on any receipt or log tampering, missing logs, or a local
receipt claiming independent CI acceptance.

## Prepared GitHub App Checks API reporting (v0.7 groundwork)

`report-checks` converts a verified local receipt into a GitHub Checks API check
run. It is disabled by default:

```sh
# Prints the payload; no credentials and no network request.
suka-runner report-checks --receipt /path/to/receipt.json

# Executes only with explicit credentials outside the repository.
suka-runner report-checks --receipt /path/to/receipt.json --execute \
  --repository OnyGroup/example \
  --app-id APP_ID --installation-id INSTALLATION_ID \
  --private-key-file /run/secrets/suka-app.pem
```

Credentials are read from the operator-supplied PEM file and exchanged for a
short-lived installation token at request time; they are never stored, logged,
or passed to gate workloads. The created check run is named
`suka-runner/local-validation`, carries the receipt's commit SHA as `head_sha`,
and states in its title and summary that it is local developer evidence, not
independent CI acceptance.

## Security boundary

- No request-supplied commands: commands come only from the operator profile.
- No network controller or GitHub Actions dependency in local mode.
- No credentials written into receipts, logs, or the public repository.
- Not a sandbox or isolation boundary; do not run untrusted code or place it on
  the shared Contabo application server.
- No automatic PR merges, deployments, or production activation.

## Portable baseline secret scan (v0.5)

The runner includes a dependency-free baseline secret scanner that works
without GitHub Actions, external scanners, or network access. It is available
as a built-in validation gate:

```json
{
  "id": "baseline-secret-scan",
  "title": "Baseline secret scan",
  "builtin": "secret-scan",
  "timeout_seconds": 300
}
```

or directly:

```sh
suka-runner scan --workspace . [--format text|json]
```

The scan uses Git's tracked file list plus non-ignored untracked files, so it
covers uncommitted work while respecting `.gitignore`. It skips symlinks,
binaries, and files larger than 2 MiB. Findings are bounded to 200 entries and
cover high-confidence token formats (cloud, source-control, payment,
messaging, package, model-provider, and complete PEM private-key blocks).

Output never includes the matched secret: findings report only the rule,
repository-relative path, line, and column, followed by `(secret redacted)`.
The command exits `0` only when no findings remain; a built-in gate finding
fails the validation receipt and blocks acceptance through the same path as a
failing command gate.

The baseline scanner is **not** a security assessment, penetration test, or a
substitute for independent review and credential rotation. It is local
developer evidence only and does not replace the independent CI acceptance and
release authorities described elsewhere in this document.
