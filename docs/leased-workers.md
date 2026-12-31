# Leased fixture workers (v0.8 candidate)

The experimental persistent queue supports multiple registered worker
processes, eligible FIFO claims, bounded heartbeat leases, and terminal
worker-reported results. This is a **loopback-only synthetic fixture**
implementation, not a qualified distributed or independent CI service.
It is disabled unless explicitly selected. Do not run product or untrusted
code with this backend, or expose the listener through a proxy.

## Reproduce

On Linux, build and run the isolated, temporary test:

```sh
go test -race -count=1 ./...
go vet ./...
CGO_ENABLED=0 go build -trimpath -o /tmp/suka-runner-fixture ./cmd/suka-runner
python3 examples/leased_smoke.py /tmp/suka-runner-fixture
```

The smoke creates its own disposable Git repository, controller and two
worker processes, using unique temporary tokens and separate data directories.
It makes no external network requests.

## Operation and protocol

Start the controller with `--backend leased-fixture --allow-fixture-workers
--worker-config /private/workers.json`, in addition to the usual policy, data,
loopback listener and administrator token. The config must be a private
regular JSON file with schema 1, lease_seconds 5–60 and one to 64 worker grants.
Each grant (keyed by a worker identity) has a unique `token_digest` (SHA-256 of
a random 64-lowercase-hex bearer token, prefixed by `sha256:`),
`repositories` and `profiles` containing names from the controller policy.
Controller and worker credentials must be distinct. A grant admits the
intersection of its repository and profile lists; it cannot submit jobs.
Use only operator-created disposable fixture repositories at absolute local
paths, never production worktrees.

A worker process requires `worker start --fixture-only --server
http://127.0.0.1:8090 --worker-id worker-a --token-file /private/worker-a.token
--policy /private/policy.json --data /private/worker-a`. Use a private token
file (0600), distinct private state directory, and policy outside source.
Workers authenticate separately from the controller administrator.

| POST route | Contract |
|---|---|
| /v1/workers/{id}/register | Authenticate, match policy digest, issue session |
| /v1/workers/{id}/claim | Claim oldest eligible queued job, at most one per identity |
| /v1/workers/{id}/heartbeat | Extend matching active lease up to job deadline |
| /v1/workers/{id}/complete | Match active worker/session/lease and persist terminal report |

Claims and renewals are persisted under the queue lock. Expired leases and
controller-restart interruptions are terminal, not automatically retried.
Cancellation or expiry without confirmed worker completion fences the
identity, including across restart. There is deliberately no automatic
unfencing or reconciliation API. An operator must investigate and separately
qualify any future recovery mechanism. The worker attempts cancellation
when heartbeat renewal fails; lease expiry is not proof that every
descendant process was killed.

The controller records the worker's reported log digest, not the log bytes.
The bounded log remains on that worker and must be treated as sensitive.
Worker reports are unsigned, and the controller does not independently
verify execution or the claimed digest. Worker identities, credentials,
policy, source and processes share one trusted host; this is not isolation.
Independent CI, remote worker registration, external admission, production
deployment, remote TLS/mTLS, sandbox/VM isolation, and log transport remain
disabled or outside scope. GitHub and Cyber Guard Africa are not activated.
