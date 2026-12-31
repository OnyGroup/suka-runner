# Native GitHub runner integration

The native runner uses [GitHub's official Go Scale Set client](https://github.com/actions/scaleset),
pinned to v0.5.0. Its API is public preview. Source dependencies are recorded
by Go module versions and checksums. Use a Go 1.27.5 toolchain.

## Two distinct execution paths

1. `suka-runner`: standalone authenticated, policy-first execution API with
   trusted local development and unqualified OCI backend.
2. `suka-scale-controller`: official GitHub Actions orchestration will supply
   jobs to the native runner; it only manages scale-set demand and JIT
   registration. It does not execute repository code or parse Actions workflows.

The repository's hosted CI is a synthetic self-test of both code paths.

## Live prerequisites (not activated in this candidate)

- Dedicated, non-root controller, independently isolated from protected systems.
- Repository-scoped GitHub App installed only on the pilot repository, with
  minimum required runner administration. Never use an organization-wide token.
- Operator-approved scale set identity (repository URL, name and integer ID);
  do not automatically create, update or delete a group.
- GitHub App private key stored out of Git in a protected secret store and
  delivered as an owner-only PEM file. Never pass it to a worker.
- Separate qualified worker provisioner with immutable VM image containing
  the official runner, network policy, enforced resource bounds, revocation,
  expiry/cleanup and host-loss recovery. No shared application host.
- Operator-reviewed network and package access policies; no production secrets.

## Controller

```sh
go build -o bin/suka-scale-controller ./cmd/suka-scale-controller
# Example only: the values are operator-provided and must be verified.
bin/suka-scale-controller --repository https://github.com/OWNER/REPO \
  --scale-set-id 123 --scale-set-name suka-linux \
  --app-client-id APP_CLIENT_ID --installation-id 12345 \
  --app-key-file /run/secrets/suka-app.pem
```

Without `--execute`, this verifies the configured scale set but never opens a
listener session or provisions a worker. This probe is not an actual build.

To execute, a qualified operator must additionally supply `--execute`,
`--provisioner /absolute/path/to/reviewed-driver`, and a bounded `--capacity`
(1-4; default 1). The Go controller invokes that operator-supplied executable,
with an intentionally minimal environment and a JSON object via stdin:
`{"name":"suka-...","encoded_jit_config":"<secret>","lifetime_seconds":1800}`.
JIT material is never written to a source file or logged by the controller.
The driver must not print or persist JIT credentials. It must block until
the isolated official runner has executed its single job and been destroyed,
and confirm destruction by exit 0. Nonzero exits fence further provisioning.
Termination signals and a timeout are passed; independently enforced provider
expiry is mandatory because killing the driver cannot prove VM destruction.
No real provisioner or live credentials are included in this public candidate.

The controller acquires bounded job requests through the SDK listener, uses
fresh assigned-job statistics to derive demand, passes JIT credentials privately
to the driver, and removes the corresponding runner registration on completion.
A failed cleanup stops further provisioning. Actual runner deregistration,
session recovery, duplicate delivery, partial acquisition and scale-down
semantics must be validated using the real GitHub API before use.

## Deployment gate

1. Publish source and green hosted CI (no production credentials).
2. Independently approve runner group/scale set, GitHub App permissions and
   dedicated compute with explicit expenditure and cost controls.
3. Verify scale-set connection probe and confirm exact scope.
4. Start one disposable worker for one synthetic workflow targeted at its name;
   verify native check output, unique worker identity, resource limits, cleanup,
   no credentials or routes to protected systems, and zero orphan registration.
5. Exercise cancellation, timeout, replay, denied job, driver crash, host loss,
   revoked credential and restart; retain independent reviewed evidence.
6. Only after acceptance, consider adding non-sensitive pilot repositories.

No shared-host deployment, production release, branch-gate replacement or
arbitrary untrusted workflow execution is authorized by this document.
