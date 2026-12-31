# Safety model (engineering preview)

Only authenticated, operator-approved trusted source branches may be submitted.
An API bearer token confers broad controller access. The policy is a trusted
operator input, not checked out from the repository. Keep it and all state on
dedicated compute protected from build users and any shared business workload.

Trusted-local is a demonstration backend and not a security boundary. The OCI
backend is a candidate, not a validated arbitrary-code sandbox; a Docker daemon
can have host-equivalent authority. Run the controller on dedicated disposable
compute and do not allow access to production networks or secrets. Docker
argument unit tests are not host isolation tests.

Before production: implement short-lived identities, authenticated webhook
provenance, replay-resistant durable inbox, independent sandbox worker, egress
control, signed receipts/attestation, audit retention, resource admission,
SBOM and signed image verification, multi-operator authorization and review.
Complete live OCI tests, threat modeling, independent review and restore drills.
