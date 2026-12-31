# Suka Runner (working name) — 0.8 engineering candidate

A functional open-source Go CI execution controller, not a production-certified
service or a GitHub Actions replacement. This preview executes operator-defined
build profiles at an authorized Git branch's exact current commit and exposes a
loopback-only authenticated HTTP API. The native integration pins the official GitHub Scale Set Go client to v0.5.0.

## Build and test (Linux)

```sh
go test -v ./...
go vet ./...
CGO_ENABLED=0 go build -trimpath -o bin/suka-runner-linux-amd64 ./cmd/suka-runner
python3 examples/smoke.py bin/suka-runner-linux-amd64
```

The included Linux amd64 binary, if present, was built using Go 1.27.5.
The smoke test creates a disposable local Git repository, submits via HTTP,
checks out the exact commit, executes a real command, and retrieves its log
and terminal record. Trusted-local mode is intentionally unsafe for untrusted
code and must not be used on shared, sensitive or production hosts.

## Start an OCI-mode controller

First edit examples/policy.json into a locally controlled policy.json.
The repository URL, ref and image in the example are placeholders; replace
them with an authorized HTTPS Git repository and a verified **preloaded**
digest-pinned image. The policy's command is an argv array, not a request field.
Docker and the preloaded image must already exist. The controller runs as a
non-root user; protect its Docker endpoint and use a separate worker host.

```sh
export SUKA_RUNNER_TOKEN="$(openssl rand -hex 32)"
./bin/suka-runner-linux-amd64 --policy policy.json --data ./runner-data
```

The listener is restricted to 127.0.0.1. Treat access to the bearer token as
administrator-level access; never commit it or pass it to workloads.
No remote TLS endpoint, SSO or per-repository role separation is included.
No secrets are intentionally passed into the OCI workload. Preload images and
dependencies outside the job on dedicated compute. Network-disabled jobs will
not be able to download packages, publish images, or deploy.

## API

| Method and path | Meaning |
|---|---|
| GET /healthz | Controller/worker availability |
| POST /v1/jobs | Submit an authorized job (Idempotency-Key required) |
| GET /v1/jobs | List persisted jobs (bounded lifetime count) |
| GET /v1/jobs/{id} | Read job state and terminal receipt |
| GET /v1/jobs/{id}/log | Retrieve bounded job log |
| POST /v1/jobs/{id}/cancel | Cancel queued or running job |

Except healthz, require Authorization: Bearer <token>. Example submission
(after replacing placeholder values in examples/request.json):

```sh
curl -sS -X POST http://127.0.0.1:8090/v1/jobs \
  -H "Authorization: Bearer $SUKA_RUNNER_TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: my-job-001' \
  --data-binary @examples/request.json
```

Use the returned id to poll status. Duplicate keys with identical requests
return the original job; conflicting requests are refused. Jobs execute
sequentially. Persistent state uses fsynced atomic JSON records and an exclusive
directory lock. Queued jobs with changed policy are cancelled on restart;
interrupted running jobs are not silently replayed. Logs are limited to 1 MiB.
Terminal receipts contain unsigned SHA-256 policy/request/log digests.

## Scope and restrictions

- Manual and push-labelled requests through the bearer-protected job API. The optional signed-event intake is a provider-neutral loopback candidate; it does not verify GitHub-native webhooks or enable distributed workers. No PR execution or GitHub workflow YAML compatibility.
- Only allowed branch heads at fetch time can execute; stale or mismatched
  commits fail. No submodules or private repository auth.
- No request-supplied commands, credentials, images or execution flags.
- The OCI backend generates restrictive Docker CLI arguments: no network,
  read-only root, non-root job user, capability drop, no-new-privileges,
  fixed CPU/memory/PID limits. The job's checkout is writable. Docker was
  **not available in the development environment**, so the OCI invocation
  was tested as arguments, not demonstrated end to end.
- Trusted-local mode executes authorized commands on the host, so use it
  only for controlled fixtures and explicitly trusted developer repositories.
  Environment filtering is not isolation; code can access host files.
- No privilege-separated broker, remotely deployed distributed workers, signed controller receipts, artifact
  registry, SBOM, audit immutability, release approvals, production deployment,
  external vulnerability scan, or tenant protection.
- Single controller, local state; 10,000 lifetime job records max. No HA, retention
  policy or backup/restore qualification. Operator must protect the state
  directory. A crashed local worker can leave descendants; use disposable compute.
- Admission, receipts and restrictive CLI options are not proof of isolation.
  Before admitting untrusted code, qualify a disposable VM executor with
  independent network and credential controls, replay protection and cleanup.

## Licence

Apache-2.0 (approved for this standalone public project). No private organization source is included.


## Local worktree validation, governed mode, and baseline scanning (v0.6)

`suka-runner validate` runs a repository's existing approved validation gates
against a local Git worktree without GitHub Actions. It supports explicit
`development` and `governed` modes, produces commit-bound JSON receipts with
per-gate logs and digests, and exits non-zero whenever validation fails.

```sh
# Developer evidence (dirty worktrees allowed; unsigned by default).
suka-runner validate --mode development --workspace . --profile review \
  --profile-file /path/outside/repo/profile.json --agent qoder

# Governed local evidence (clean commit, pinned profile, signed receipt).
suka-runner validate --mode governed --workspace . --profile review \
  --profile-file /path/outside/repo/profile.json \
  --profile-digest sha256:<approved digest> \
  --signing-key-file /path/outside/repo/receipt-signing.pem \
  --receipt-dir /path/outside/repo/suka-receipts --agent qoder

suka-runner verify-receipt --receipt /path/to/receipt.json \
  [--public-key-file /path/to/receipt-signing.pub.pem]
suka-runner report-checks --receipt /path/to/receipt.json   # dry-run payload
```

`independent-ci` and `suka-runner worker start` (without explicit fixture-only mode) fail closed until qualified
isolated workers, independent credentials/policies, and separate approval
exist. Unsigned SHA-256 receipt digests detect mismatch but are not
tamper-proof; governed receipts use Ed25519 attestations whose trust depends on
protecting the signing key and verifying with a trusted public key.
Profiles and receipt directories must resolve outside the validated worktree;
receipt directories cannot be group/other writable. Gates run with a
default-deny environment, and source integrity is checked before and after
execution using commit/tree/status/diff/untracked-content digests. Any changed
or unverified worktree fails the receipt, but this is snapshot comparison, not
a filesystem sandbox and does not cover ignored files.

Profiles can declare the additive built-in `secret-scan` gate, or the scanner
can be run directly:

```sh
suka-runner scan --workspace .
suka-runner findings normalize --adapter softguard --input findings.json
```

The baseline scanner covers tracked and non-ignored untracked files, skips
ignored files, symlinks, binaries and files over 2 MiB, has no Git-history
coverage, and reports only redacted locations. Gate logs are bounded, stored
`0600`, and receive best-effort common-pattern redaction, but arbitrary build
commands can still emit sensitive information. The `findings normalize`
interface provides vendor-neutral normalization for external findings including
Cyber Guard Africa's SoftGuard; it performs no network requests, has no live
provider credentials, and does not activate the integration.

Local validation and scanning are developer/governed local evidence, **not
independent CI or security acceptance**, and receipts record
`independent_ci: false`. GitHub Checks reporting accepts only governed receipts
from clean, unchanged, repository-bound worktrees, trusts only
`https://api.github.com`, refuses redirects, and requires the GitHub App
private key outside the worktree with private permissions. Live reporting
remains disabled until independently accepted. See
[docs/local-worktree.md](docs/local-worktree.md) for the profile schema,
discovery order, modes, source integrity scope and limits, receipt fields,
signing and legacy receipt treatment, environment filtering, baseline scan
exclusions, and external findings interface.

## Native GitHub runner integration (v0.3 candidate)

The separate `suka-scale-controller` binary integrates the official GitHub
Actions Scale Set Go client. It verifies a pre-created repository-scoped scale
set and, only with explicit execution enablement and an independently
qualified provisioner, listens for demand and generates JIT runner credentials.

See [native GitHub integration](docs/github-integration.md) for the strict
deployment boundary, supported provider contract and live acceptance gates.
The controller has been tested with simulated registration/acquisition and
worker lifecycles; no live GitHub App credential or isolated VM has been
provisioned for this candidate. The hosted CI workflow is an independent
self-test, not proof of native worker provisioning.

## Signed event intake (v0.7 candidate)

The existing persistent single-controller queue optionally accepts signed
provider-neutral deliveries at `POST /v1/events`. It is disabled by default
and requires both the controller bearer token and a separate operator key
(`--event-key-file`, exactly 32 random bytes, owner-only file). Keep the key
outside repositories and state directories. Do not expose the listener or
admit untrusted code. This is not a GitHub webhook endpoint.

The raw JSON body contains schema 1, a globally unique lowercase 32-hex
delivery ID, an RFC3339 issued_at timestamp, and the existing schema-1 job
request with event push. X-Suka-Signature is the hexadecimal HMAC-SHA256
of the UTF-8 domain prefix "suka-event-v1" followed by a NUL byte and the
exact raw body. Deliveries older than five minutes or over 30 seconds in
the future are refused. The existing policy validates the repository, ref
and profile; the persistent queue deduplicates the delivery ID and rejects
conflicting deliveries. The manual API reserves the event: key namespace.

This is a local engineering candidate verified with synthetic Git fixtures.
No external provider, independent worker, remote scheduler, or production
activation is included. Real worker registration, job leases, provider
authentication and independently qualified isolation remain gated.

Live GitHub Checks reporting is technically disabled. Mock-only tests
require a trusted external fixture public key and approved profile digest.
Authentication of a signed failure receipt does not make it acceptable.

## Leased worker protocol (v0.8 candidate)

An explicitly enabled loopback-only fixture controller supports worker registration,
eligible FIFO claims, heartbeat leases, and completion fencing. See
[leased fixture workers](docs/leased-workers.md) for the reproducible two-process
smoke and limits. This is worker-reported local evidence, not independent CI.
