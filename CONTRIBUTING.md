# Contributing

Use a dedicated branch or worktree. Do not commit secrets, internal system
configuration, customer data, binary build outputs or unredacted execution logs.
Keep worker/provider implementations separately reviewable. Test locally:
`go test -race ./...`, `go vet ./...`, and the synthetic HTTP smoke test.
Open a pull request for independent review and describe trust boundaries,
negative tests and limitations. A passing build is not production authorization.
Contributions are submitted under Apache-2.0; preserve third-party notices.
