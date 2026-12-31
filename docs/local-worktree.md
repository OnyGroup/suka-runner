# Local worktree validation, governed mode, and baseline scanning (v0.6)

`suka-runner validate` executes a repository's existing approved validation gates
against a local Git worktree without using GitHub Actions. It is the Qoder
pre-PR execution path and does not require the HTTP controller, Docker, or
GitHub credentials.

Local execution is **not independent CI acceptance**. Every receipt records
`independent_ci: false`. Development receipts are unsigned developer evidence;
governed receipts are signed local evidence with stronger integrity controls.
Neither is independent CI acceptance, independent review, a security
assessment, or deployment approval.

## Execution modes

Three modes are defined. Only `development` and `governed` are enabled.

### `development` (default)

```sh
suka-runner validate \
  --mode development \
  --workspace . \
  --profile review \
  --profile-file /path/outside/repo/yapa.json \
  --agent qoder
```

- Dirty worktrees are permitted unless `--require-clean` is passed.
- Runs the declared local validation gates and writes a receipt with
  `authority: local-developer-evidence` and `mode: development`.
- Receipts are unsigned unless `--signing-key-file` is supplied; even if
  signed, development receipts cannot be reported as successful GitHub Checks
  and do not carry governed authority.
- A development receipt authorises nothing and must not be used to claim
  commit-level governed acceptance.

### `governed`

```sh
suka-runner validate \
  --mode governed \
  --workspace . \
  --profile review \
  --profile-file /path/outside/repo/yapa.json \
  --profile-digest sha256:<approved profile digest> \
  --signing-key-file /path/outside/repo/receipt-signing.pem \
  --receipt-dir /path/outside/repo/suka-receipts \
  --agent qoder
```

Governed validation fails closed unless all of the following hold:

- The worktree is clean at an exact commit (`HEAD` has no tracked or
  non-ignored untracked changes).
- The profile file resolves outside the validated worktree, is a regular file,
  and is not writable by group or others.
- `--profile-digest` is supplied and exactly matches the digest computed from
  the selected profile. Compute the current digest with
  `suka-runner profile-digest --profile-file <path> --profile review`; the
  digest itself does not establish independent approval of that profile.
- `--signing-key-file` is supplied and is a regular Ed25519 PKCS#8 PEM private
  key outside the worktree with no group or other access (`0600` style).
- The profile repository and detected GitHub `origin` repository are both
  present, equal, and bound into the receipt.
- The receipt directory resolves outside the worktree and is not writable by
  group or others.
- Every declared gate passes; a failed, timed-out, cancelled, or missing gate
  fails the receipt.
- The worktree source snapshot is identical before and after execution
  (`worktree_integrity: unchanged`); a changed or unverifiable state fails the
  receipt.
- The receipt is signed with an Ed25519 attestation and records
  `authority: governed-local-evidence`.

A governed receipt is still local evidence. It establishes that the configured
runner observed a clean commit, ran the declared profile, and produced a signed
result. It does not prove that the host, operator, signing key, profile pin, or
build commands were independent or uncompromised.

### `independent-ci` (not enabled)

`--mode independent-ci` and `suka-runner worker start` without explicit fixture-only mode fail closed. The [leased fixture worker candidate](leased-workers.md) is not independent CI. Independent
CI requires automatically provisioned isolated workers, independently
controlled credentials and policies, signed attestations verified by an
independent authority, and separate approval. No such worker pool is enabled
by this repository or documentation.

## Usage and profile discovery

- `--workspace` may be the worktree root or any subdirectory; the runner
  resolves the worktree root with `git rev-parse --show-toplevel`.
- `--profile` selects a named profile from the profile file (default `review`).
- `--profile-file` is the declarative profile. It must resolve to a regular
  file outside the validated worktree and must not be writable by group or
  others.
- `--receipt-dir` defaults to `$XDG_STATE_HOME/suka-runner/receipts` or
  `~/.local/state/suka-runner/receipts`. The runner programmatically rejects a
  receipt directory that resolves inside the validated worktree. Existing
  receipt directories must not be writable by group or others; new run and log
  directories are created `0700` and files `0600`.
- `--require-clean` refuses a worktree with tracked or non-ignored untracked
  changes in any mode.
- Exit status is `0` only when every gate passes and the receipt is successful.
  A failed, timed-out, cancelled, or incomplete run returns non-zero and records
  `result: failed`.

When `--profile-file` is omitted the runner checks, in order:

1. `$SUKA_RUNNER_PROFILE_FILE`
2. `$SUKA_RUNNER_PROFILE_DIR/<repo>.json`
3. `$XDG_CONFIG_HOME/suka-runner/profiles/<repo>.json`
   (or `~/.config/suka-runner/profiles/<repo>.json`)

In-worktree profile discovery (for example `.suka/runner.json`) is not
supported. Every resolved profile must be a regular file outside the validated
worktree and must not be writable by group or others; symlinks are resolved
before that containment check. `<repo>` is the repository name derived from
the worktree's GitHub `origin` remote. If the profile declares `repository`, it
must match the worktree origin when the origin is a GitHub URL.

Repository-controlled profile files and caller-supplied overrides are not
trusted for governed acceptance. A profile inside the worktree is rejected,
and the pinned digest must be supplied from outside the repository. The runner
verifies that the profile matches the supplied pin; establishing that the pin
itself was approved belongs to separate profile and credential custody. An
operator who can edit the profile, change the pin, and use the signing key can
produce governed receipts; separate custody and independent verification are
required for stronger assurance.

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
  The runner does not define, replace, or weaken those commands. Commands are
  trusted code and can read files, use the network, or emit sensitive output;
  local validation is not a sandbox.
- `builtin` — the only supported value is `secret-scan`, which runs the
  runner's portable baseline secret scan against the eligible worktree files.
  A gate must declare exactly one of `command` or `builtin`. Built-in gates do
  not accept `workdir` or `allow_env`.
- `workdir` — optional relative directory inside the worktree.
- `timeout_seconds` — optional per-gate timeout (maximum 14400). Defaults to
  the profile timeout, then 3600.
- `allow_env` — optional allowlist of additional non-credential environment
  variable names. Names matching credential patterns are rejected.

The profile file is repository/operator configuration and must live outside
the public `suka-runner` repository. Example profiles in `examples/` contain
only generic placeholder commands.

Every gate declared in a profile is mandatory. Any failed, timed-out,
cancelled, or unexecuted gate fails validation; zero-gate profiles are
rejected. There is no separate optional-gate outcome.

## Source integrity

Before and after gate execution the runner captures:

- worktree path, branch, exact commit SHA, and `HEAD^{tree}` tree SHA;
- dirty flag and porcelain status digest;
- tracked `git diff HEAD --binary` digest;
- digest of non-ignored untracked regular file contents and modes, symlink
  targets, and other untracked entry types;
- a combined worktree digest over the commit, tree, diff, status, and untracked
  digests.

Git invocations disable hooks and ext/file protocols and use isolated local Git
configuration without global/system config or interactive prompts.

Limits of this control:

- Ignored files are not included in the untracked digest or worktree digest.
- Integrity is verified by comparing snapshots before and after execution; it
  does not prove files remained unchanged throughout execution. A gate that
  modifies and exactly restores state between snapshots could evade detection.
- The runner is not a filesystem sandbox or workload isolation boundary.
  Concurrent writers and host-level attackers are outside its control.
- A `changed` or `unverified` integrity result forces `result: failed` and
  blocks acceptance, including in development mode.

## Environment handling

Gates run with the validating worktree as the working directory and a
default-deny environment. Only a small baseline (`PATH`, `HOME`, `USER`,
`LOGNAME`, `TMPDIR`/`TMP`/`TEMP`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TERM`,
`SHELL`, `TZ`) is passed automatically. Any other variable must be named in
the gate's `allow_env`, and credential-like names (`*TOKEN*`, `*SECRET*`,
`*PASSWORD*`, `*CREDENTIAL*`, `*API_KEY*`, private/access/session/signing/
encryption keys, `*DSN*`, `DATABASE_URL`, `CONNECTION_STRING`, `AWS_*`,
`GITHUB_*`, `GH_*`, `GIT_*`) are always excluded and rejected in profiles.
Environment values are never written into the receipt; only OS/architecture
and tool versions are recorded. This filtering is not isolation: local mode
executes trusted developer code on the local machine and must not be used for
untrusted or shared-host execution.

## Receipt and log storage

Each run writes `<receipt-dir>/<timestamp>-<commit>-<profile>-<id>/`:

- `receipt.json` — structured summary written atomically with mode `0600`
- `logs/<gate-id>.log` — bounded per-gate output (4 MiB cap, `0600`,
  `log_truncated` set when capped)

The receipt directory must resolve outside the worktree and cannot be group or
other writable; run and log directories are `0700`; receipt and log files are
`0600`. This is enforced by the runner rather than by operator discipline.
Storage is still local operator-managed state: there is no remote append-only
log store, retention enforcement, or independent evidence custody.

After a gate finishes, the runner applies common-pattern secret redaction to its
log before hashing and writing it, and records `log_redactions`. This is
best-effort containment for known token formats only. **Arbitrary build
commands can emit sensitive information that does not match these patterns**,
including encoded, split, or application-specific values. Treat gate logs as
sensitive and do not run commands that print credentials.

The receipt includes:

- `mode`, `execution_mode: local-worktree`, `authority`, `independent_ci: false`
- repository, agent, profile name, profile digest, and `profile_pinned`
- worktree path, branch, commit SHA, tree SHA, `dirty`, status/diff/untracked/
  worktree digests
- `worktree_integrity`: `unchanged`, `changed`, or `unverified`
- runner version, OS/architecture and tool versions
- per-gate status (`passed`, `failed`, `timed_out`, `cancelled`), exit code,
  duration, start/finish timestamps, log digest/size, truncation flag, and
  log redaction count
- aggregate `result`, `passed`/`failed` counts and failure summary
- a SHA-256 `digest` over the receipt content
- `attestation` for signed receipts: algorithm (`ed25519`), key ID, public key,
  and signature over the digest string

## Receipt verification and signing limits

```sh
suka-runner verify-receipt --receipt /path/to/receipt.json
suka-runner verify-receipt --receipt /path/to/receipt.json \
  --public-key-file /path/to/receipt-signing.pub.pem
```

Verification checks the receipt schema, digest, adjacent log sizes and
digests, gate counts and result consistency, integrity state, and (for governed
receipts) authority, clean/unchanged worktree, repository and commit binding,
pinned profile digest, and Ed25519 attestation.

**Unsigned SHA-256 digests are not tamper-proof.** The digest detects
accidental corruption or mismatched content, but anyone able to modify the
receipt and logs can recalculate the digest. A development receipt is unsigned
unless signed, and self-contained signature verification proves only that the
embedded public key signed the digest; it does not establish that the key was
trusted. Supply `--public-key-file` to bind verification to a separately
trusted Ed25519 public key. Protect the signing key outside the worktree with
`0600` permissions; possession of the key allows signing receipts.

Legacy v0.4/v0.5 receipts omit `mode`. They remain verifiable as unsigned
development evidence; verification reports them as legacy unsigned receipts
and never presents them as signed, governed, or independently verified.
Signing keys and governed attestations must not be retroactively attributed to
legacy receipts.

## Prepared GitHub App Checks API reporting (v0.6)

`report-checks` converts a verified **governed** receipt into a GitHub Checks
API check run. Live reporting is disabled by default and must remain disabled
until independently accepted:

```sh
# Prints the payload; no credentials and no network request.
suka-runner report-checks --receipt /path/to/receipt.json

# Executes only with explicit credentials outside the repository.
suka-runner report-checks --receipt /path/to/receipt.json --execute \
  --repository OnyGroup/example \
  --app-id APP_ID --installation-id INSTALLATION_ID \
  --private-key-file /run/secrets/suka-app.pem
```

Reporting refuses development or legacy receipts, receipts whose worktree was
dirty or whose post-execution integrity is not `unchanged`, receipts not bound
to a GitHub `origin`, and any `--repository` value that differs from the
receipt repository. Success payloads are never produced for non-governed,
dirty, or changed-state receipts. The only trusted API destination is
`https://api.github.com`; HTTP redirects are refused so bearer credentials
cannot be forwarded to another destination. The GitHub App private key file
must resolve outside the validated worktree and must not be accessible by group
or others.

Credentials are read from the operator-supplied PEM file and exchanged for a
short-lived installation token at request time; they are never stored, logged,
or passed to gate workloads. The created check run is named
`suka-runner/local-validation`, carries the receipt's commit SHA as `head_sha`,
and states in its title and summary that it is governed local evidence, not
independent CI acceptance.

## Portable baseline secret scan

The runner includes a dependency-free baseline secret scanner that works
without GitHub Actions, external scanners, or network access. It is available
as a built-in validation gate or directly:

```sh
suka-runner scan --workspace . [--format text|json]
```

Coverage and exclusions:

- Scans Git-tracked files plus non-ignored untracked files, so uncommitted work
  is covered while `.gitignore` is respected.
- **Ignored files are not scanned.** Git history is **not scanned** (no commit,
  branch, tag, or deleted-file history coverage). Hidden/dot files are included
  only if Git lists them and they are not ignored.
- Skips symlinks, binaries, and files larger than 2 MiB.
- Findings are bounded to 200 entries and cover high-confidence token formats
  (cloud, source-control, payment, messaging, package, model-provider, and
  complete PEM private-key blocks). It can miss other secret formats and can
  produce false positives.
- Output never includes the matched secret: findings report only the rule,
  repository-relative path, line, and column, followed by `(secret redacted)`.
  The command exits `0` only when no findings remain; a built-in gate finding
  fails the validation receipt and blocks acceptance through the same path as a
  failing command gate.

The baseline scanner is **not** a security assessment, penetration test, or a
substitute for independent review, history scanning with a qualified scanner,
or credential rotation. It is local developer evidence only and does not
replace independent CI acceptance and release authorities.

## Vendor-neutral external findings interface

The runner includes a normalized interface for external security findings so
evidence from Cyber Guard Africa products can feed the internal security control
plane without embedding a commercial security product in this repository. No
live provider API, network request, or provider credential is configured or
activated.

```sh
suka-runner findings normalize --adapter softguard --input findings.json
```

Supported adapters are `generic`, `softguard`, `intruderxlabs`, `hunters`, and
`badger`. Product adapters require `provider: cyber-guard-africa` and the
matching `product` value. They accept a normalized JSON export using schema 1:

```json
{
  "schema": 1,
  "provider": "cyber-guard-africa",
  "product": "softguard",
  "assessment_id": "CG-2026-001",
  "generated_at": "2026-12-31T10:00:00Z",
  "findings": [
    {
      "id": "F-001",
      "rule_id": "SG-IAM-001",
      "title": "Privileged account without phishing-resistant MFA",
      "category": "identity",
      "severity": "high",
      "status": "suspected",
      "asset": {
        "repository": "OnyGroup/yapa",
        "service": "passport"
      },
      "evidence_ref": "cg-evidence://CG-2026-001/F-001",
      "summary": "Evidence reference only."
    }
  ]
}
```

The normalizer strict-decodes the payload, requires provider/product/assessment
identifiers, RFC3339 generation time, unique finding IDs, title/category,
asset fields, severity (`critical`, `high`, `medium`, `low`, `info`), and
status (`open`, `confirmed`, `revoked`, `suspected`, `false_positive`). It
rejects unredacted secret-pattern material in any field rather than copying it
through. Output is normalized JSON; the command writes an authority caveat to
stderr noting that external findings are not validated as current or active
until independently confirmed. Direct SoftGuard API ingestion, credentials,
webhooks, and live Cyber Guard Africa integrations remain intentionally
disabled pending an approved integration contract. This interface does not
create a competing SIEM, scanner, endpoint, threat-intelligence, or managed
security product.

## Security boundary and fail-closed behavior

- No request-supplied commands: commands come only from the operator profile.
- Profiles live outside the validated worktree and are not writable by group
  or others; in-worktree profile discovery is disabled.
- Governed mode fails closed on dirty or changed worktrees, missing/mismatched
  profile pins, missing or poorly protected signing keys, missing repository
  binding, unsigned receipts, and incomplete gates.
- Receipt and log paths are programmatically confined outside the worktree with
  private permissions; logs are bounded, hashed, and best-effort redacted, but
  arbitrary command output cannot be guaranteed secret-free.
- No network controller or GitHub Actions dependency in local mode.
- No credentials written into receipts, logs, or the public repository.
- Not a sandbox or isolation boundary; do not run untrusted code or place it on
  the shared Contabo application server.
- No automatic PR merges, deployments, or production activation.

### Reporting activation and failure evidence (v0.7 candidate)

The binary rejects live `report-checks --execute` before reading credentials.
The in-process mock reporting test additionally requires an externally
provided trusted public key and approved profile digest. Dry-run is a preview
only and does not establish independent acceptance.

A signed governed failure receipt can be authenticated even if post-execution
integrity changed or could not be verified. It remains failed and cannot be
reported as a successful validation. Trusted-key verification establishes
signer authenticity, not acceptance authority.
