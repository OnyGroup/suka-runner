package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func localRepoFixture(t *testing.T) (string, string) {
	t.Helper()
	repo := t.TempDir()
	gitTest(t, repo, "init", "-b", "main")
	if e := os.WriteFile(filepath.Join(repo, "marker.txt"), []byte("fixture\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(repo, "sub"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(repo, "sub", "nested.txt"), []byte("nested\n"), 0600); e != nil {
		t.Fatal(e)
	}
	gitTest(t, repo, "add", ".")
	gitTest(t, repo, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "fixture")
	gitTest(t, repo, "remote", "add", "origin", "https://github.com/OnyGroup/yapa.git")
	return repo, gitTest(t, repo, "rev-parse", "HEAD")
}

func writeLocalProfile(t *testing.T, pf LocalProfileFile) string {
	t.Helper()
	b, e := json.Marshal(pf)
	if e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(t.TempDir(), "profiles.json")
	if e = os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
	return p
}

func passingProfile(gates ...LocalGate) LocalProfileFile {
	if len(gates) == 0 {
		gates = []LocalGate{{ID: "unit", Title: "Unit test", Command: []string{"sh", "-c", "test \"$(cat marker.txt)\" = fixture && echo unit-ok"}}}
	}
	return LocalProfileFile{Schema: 1, Repository: "OnyGroup/yapa", Profiles: map[string]LocalProfile{
		"review": {Description: "fixture profile", TimeoutSeconds: 60, Gates: gates},
	}}
}

func writeTestSigningKey(t *testing.T) (string, string, ed25519.PublicKey) {
	t.Helper()
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	privDER, e := x509.MarshalPKCS8PrivateKey(priv)
	if e != nil {
		t.Fatal(e)
	}
	pubDER, e := x509.MarshalPKIXPublicKey(pub)
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "receipt-signing.pem")
	pubPath := filepath.Join(dir, "receipt-signing.pub.pem")
	if e = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0600); e != nil {
		t.Fatal(e)
	}
	return keyPath, pubPath, pub
}

func validateGovernedFixture(t *testing.T, repo, profilePath, receiptDir, keyPath string) LocalReceipt {
	t.Helper()
	_, _, pd, e := loadLocalProfile(profilePath, "review", "")
	if e != nil {
		t.Fatal(e)
	}
	r, e := validateLocal(context.Background(), ValidateOptions{
		Mode: modeGoverned, Workspace: repo, ProfileName: "review", ProfileFile: profilePath,
		ProfileDigest: pd, SigningKeyFile: keyPath, Agent: "qoder", ReceiptDir: receiptDir, Out: io.Discard,
	})
	if e != nil {
		t.Fatalf("governed validation failed: %v", e)
	}
	return r
}

func receiptPathIn(t *testing.T, dir string) string {
	t.Helper()
	m, e := filepath.Glob(filepath.Join(dir, "*", "receipt.json"))
	if e != nil || len(m) == 0 {
		t.Fatalf("no receipt found in %s: %v", dir, e)
	}
	return m[len(m)-1]
}

func TestLocalValidatePassesAndReceiptVerifies(t *testing.T) {
	repo, head := localRepoFixture(t)
	profilePath := writeLocalProfile(t, passingProfile())
	receiptDir := t.TempDir()
	var out bytes.Buffer
	r, e := validateLocal(context.Background(), ValidateOptions{Workspace: repo, ProfileName: "review", ProfileFile: profilePath, Agent: "qoder", ReceiptDir: receiptDir, Out: &out})
	if e != nil {
		t.Fatal(e)
	}
	if r.Result != "passed" || r.Passed != 1 || r.Failed != 0 {
		t.Fatalf("unexpected result: %+v", r)
	}
	if r.Worktree.Commit != head || !strings.EqualFold(r.Repository, "OnyGroup/yapa") || !r.RepositoryMatched {
		t.Fatalf("commit or repository binding missing: %+v", r)
	}
	if r.IndependentCI || r.ExecutionMode != "local-worktree" || r.Authority != "local-developer-evidence" {
		t.Fatalf("local receipt claims wrong authority: %+v", r)
	}
	if r.Digest == "" || !strings.HasPrefix(r.Digest, "sha256:") {
		t.Fatal("receipt digest missing")
	}
	if r.WorktreeIntegrity != "unchanged" {
		t.Fatalf("worktree integrity not confirmed: %+v", r)
	}
	if !strings.Contains(out.String(), "NOT independent CI acceptance") {
		t.Fatalf("authority notice missing from output: %s", out.String())
	}
	p := receiptPathIn(t, receiptDir)
	verified, e := verifyLocalReceiptFile(p)
	if e != nil || verified.ReceiptID != r.ReceiptID {
		t.Fatalf("receipt verification failed: %v", e)
	}
	if e := os.WriteFile(filepath.Join(repo, "marker.txt"), []byte("changed\n"), 0600); e != nil {
		t.Fatal(e)
	}
	r2, e := validateLocal(context.Background(), ValidateOptions{Workspace: repo, ProfileName: "review", ProfileFile: profilePath, Agent: "qoder", ReceiptDir: receiptDir, Out: io.Discard})
	if e != nil {
		t.Fatal(e)
	}
	if !r2.Worktree.Dirty || r2.Worktree.Commit != head || r2.Worktree.DiffDigest == r.Worktree.DiffDigest {
		t.Fatalf("dirty worktree not bound in receipt: %+v", r2.Worktree)
	}
	if r2.Worktree.WorktreeDigest == r.Worktree.WorktreeDigest {
		t.Fatal("worktree digest unchanged after modification")
	}
}

func TestLocalValidateSubdirectoryResolvesWorktree(t *testing.T) {
	repo, head := localRepoFixture(t)
	profilePath := writeLocalProfile(t, passingProfile())
	resolved, e := filepath.EvalSymlinks(repo)
	if e != nil {
		t.Fatal(e)
	}
	r, e := validateLocal(context.Background(), ValidateOptions{Workspace: filepath.Join(repo, "sub"), ProfileName: "review", ProfileFile: profilePath, ReceiptDir: t.TempDir(), Out: io.Discard})
	if e != nil {
		t.Fatal(e)
	}
	if r.Worktree.Path != resolved || r.Worktree.Commit != head || r.Worktree.Branch != "main" || r.Result != "passed" {
		t.Fatalf("subdirectory did not resolve worktree: %+v", r)
	}
}

func TestLocalValidateScrubsCredentialEnvironment(t *testing.T) {
	repo, _ := localRepoFixture(t)
	t.Setenv("SUKA_RUNNER_TOKEN", "runner-secret-value")
	t.Setenv("GITHUB_TOKEN", "github-secret-value")
	t.Setenv("NODE_AUTH_TOKEN", "npm-secret-value")
	t.Setenv("SUKA_RUNNER_AMBIENT_TEST", "ambient-value")
	profilePath := writeLocalProfile(t, passingProfile(LocalGate{
		ID: "env", Title: "Environment", Command: []string{"sh", "-c", "test -z \"$SUKA_RUNNER_TOKEN\" && test -z \"$GITHUB_TOKEN\" && test -z \"$NODE_AUTH_TOKEN\" && test -z \"$SUKA_RUNNER_AMBIENT_TEST\" && test -n \"$PATH\" && echo scrubbed"},
	}))
	r, e := validateLocal(context.Background(), ValidateOptions{Workspace: repo, ProfileName: "review", ProfileFile: profilePath, ReceiptDir: t.TempDir(), Out: io.Discard})
	if e != nil || r.Result != "passed" {
		t.Fatalf("credential environment leaked into gate or gate failed: %+v %v", r, e)
	}
	for _, v := range r.Environment {
		if strings.Contains(v, "secret-value") {
			t.Fatal("environment values captured in receipt")
		}
	}
}

func TestLocalValidateFailingCheckBlocksAcceptance(t *testing.T) {
	repo, _ := localRepoFixture(t)
	profilePath := writeLocalProfile(t, passingProfile(
		LocalGate{ID: "pass", Title: "Pass", Command: []string{"sh", "-c", "echo passing"}},
		LocalGate{ID: "deliberate-fail", Title: "Deliberate fail", Command: []string{"sh", "-c", "echo boom; exit 9"}},
	))
	receiptDir := t.TempDir()
	var out, errOut bytes.Buffer
	code := runValidateCLI([]string{"--workspace", repo, "--profile", "review", "--profile-file", profilePath, "--agent", "qoder", "--receipt-dir", receiptDir}, &out, &errOut)
	if code == 0 {
		t.Fatalf("failing gate returned success: %s %s", out.String(), errOut.String())
	}
	p := receiptPathIn(t, receiptDir)
	r, e := verifyLocalReceiptFile(p)
	if e != nil {
		t.Fatal(e)
	}
	if r.Result != "failed" || r.Passed != 1 || r.Failed != 1 || !strings.Contains(r.Failure, "deliberate-fail") {
		t.Fatalf("failed receipt inconsistent: %+v", r)
	}
	if r.Gates[1].ExitCode != 9 || r.Gates[1].Status != "failed" || r.Gates[1].LogDigest == "" {
		t.Fatalf("failed gate not recorded: %+v", r.Gates[1])
	}
	if !strings.Contains(out.String(), "Acceptance blocked") {
		t.Fatalf("output did not block acceptance: %s", out.String())
	}
}

func TestLocalValidateTimeout(t *testing.T) {
	repo, _ := localRepoFixture(t)
	profilePath := writeLocalProfile(t, passingProfile(LocalGate{ID: "slow", Title: "Slow", Command: []string{"sh", "-c", "sleep 10"}, TimeoutSeconds: 1}))
	r, e := validateLocal(context.Background(), ValidateOptions{Workspace: repo, ProfileName: "review", ProfileFile: profilePath, ReceiptDir: t.TempDir(), Out: io.Discard})
	if e != nil {
		t.Fatal(e)
	}
	if r.Result != "failed" || r.Gates[0].Status != "timed_out" {
		t.Fatalf("timeout not enforced: %+v", r)
	}
}

func TestLocalProfileAndWorktreeValidation(t *testing.T) {
	repo, _ := localRepoFixture(t)
	if _, e := validateLocal(context.Background(), ValidateOptions{Workspace: t.TempDir(), ProfileName: "review", ReceiptDir: t.TempDir(), Out: io.Discard}); e == nil {
		t.Fatal("non-git workspace accepted")
	}
	bad := []LocalProfileFile{
		{Schema: 1, Profiles: map[string]LocalProfile{"review": {}}},
		{Schema: 1, Profiles: map[string]LocalProfile{"review": {Gates: []LocalGate{{ID: "bad id", Title: "x", Command: []string{"true"}}}}}},
		{Schema: 1, Profiles: map[string]LocalProfile{"review": {Gates: []LocalGate{{ID: "x", Title: "x", Command: []string{"true"}, Workdir: "/etc"}}}}},
		{Schema: 1, Profiles: map[string]LocalProfile{"review": {Gates: []LocalGate{{ID: "x", Title: "x", Command: []string{"true"}, AllowEnv: []string{"BAD-VAR"}}}}}},
		{Schema: 1, Profiles: map[string]LocalProfile{"review": {Gates: []LocalGate{{ID: "x", Title: "x", Command: []string{"true"}, AllowEnv: []string{"OPENAI_API_KEY"}}}}}},
		{Schema: 1, Profiles: map[string]LocalProfile{"review": {Gates: []LocalGate{{ID: "x", Title: "x", Command: []string{"true"}, AllowEnv: []string{"DATABASE_URL"}}}}}},
		{Schema: 1, Profiles: map[string]LocalProfile{"review": {Gates: []LocalGate{{ID: "x", Title: "x", Command: []string{"true"}, Workdir: "../escape"}}}}},
	}
	for i, pf := range bad {
		p := writeLocalProfile(t, pf)
		if _, e := validateLocal(context.Background(), ValidateOptions{Workspace: repo, ProfileName: "review", ProfileFile: p, ReceiptDir: t.TempDir(), Out: io.Discard}); e == nil {
			t.Fatalf("bad profile %d accepted", i)
		}
	}
	unknown := filepath.Join(t.TempDir(), "unknown.json")
	if e := os.WriteFile(unknown, []byte(`{"schema":1,"profiles":{"review":{"gates":[{"id":"x","title":"x","command":["true"],"extra":1}]}}}`), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := validateLocal(context.Background(), ValidateOptions{Workspace: repo, ProfileName: "review", ProfileFile: unknown, ReceiptDir: t.TempDir(), Out: io.Discard}); e == nil {
		t.Fatal("unknown profile field accepted")
	}
	mismatch := writeLocalProfile(t, LocalProfileFile{Schema: 1, Repository: "OnyGroup/kaya", Profiles: map[string]LocalProfile{
		"review": {Gates: []LocalGate{{ID: "x", Title: "x", Command: []string{"true"}}}},
	}})
	if _, e := validateLocal(context.Background(), ValidateOptions{Workspace: repo, ProfileName: "review", ProfileFile: mismatch, ReceiptDir: t.TempDir(), Out: io.Discard}); e == nil {
		t.Fatal("repository mismatch accepted")
	}
}

func TestLocalValidateAllowsExplicitEnvOnly(t *testing.T) {
	repo, _ := localRepoFixture(t)
	t.Setenv("SUKA_RUNNER_EXPLICIT_TEST", "explicit-value")
	profilePath := writeLocalProfile(t, passingProfile(LocalGate{
		ID: "env", Title: "Environment", AllowEnv: []string{"SUKA_RUNNER_EXPLICIT_TEST"},
		Command: []string{"sh", "-c", "test \"$SUKA_RUNNER_EXPLICIT_TEST\" = explicit-value"},
	}))
	r, e := validateLocal(context.Background(), ValidateOptions{Workspace: repo, ProfileName: "review", ProfileFile: profilePath, ReceiptDir: t.TempDir(), Out: io.Discard})
	if e != nil || r.Result != "passed" {
		t.Fatalf("explicit allow_env not passed: %+v %v", r, e)
	}
}

func TestLocalValidateDetectsWorktreeChangeDuringGate(t *testing.T) {
	repo, _ := localRepoFixture(t)
	profilePath := writeLocalProfile(t, passingProfile(LocalGate{
		ID: "mutate", Title: "Mutate worktree", Command: []string{"sh", "-c", "echo mutated >> marker.txt"},
	}))
	receiptDir := t.TempDir()
	var out bytes.Buffer
	r, e := validateLocal(context.Background(), ValidateOptions{Workspace: repo, ProfileName: "review", ProfileFile: profilePath, ReceiptDir: receiptDir, Out: &out})
	if e != nil {
		t.Fatal(e)
	}
	if r.Result != "failed" || r.WorktreeIntegrity != "changed" || !strings.Contains(r.Failure, "worktree state changed during validation") {
		t.Fatalf("worktree change not blocked: %+v", r)
	}
	if !strings.Contains(out.String(), "Acceptance blocked") {
		t.Fatalf("worktree change did not block acceptance: %s", out.String())
	}
	p := receiptPathIn(t, receiptDir)
	if _, e := verifyLocalReceiptFile(p); e != nil {
		t.Fatalf("changed-state receipt did not verify: %v", e)
	}
}

func TestLocalProfileMustLiveOutsideWorktree(t *testing.T) {
	repo, _ := localRepoFixture(t)
	inside := filepath.Join(repo, "profile.json")
	b, _ := json.Marshal(passingProfile())
	if e := os.WriteFile(inside, b, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := validateLocal(context.Background(), ValidateOptions{Workspace: repo, ProfileName: "review", ProfileFile: inside, ReceiptDir: t.TempDir(), Out: io.Discard}); e == nil {
		t.Fatal("profile inside worktree accepted")
	}
	linkDir := t.TempDir()
	symlink := filepath.Join(linkDir, "profile.json")
	if e := os.Symlink(filepath.Join(repo, "sub", "..", "profile.json"), symlink); e != nil {
		t.Fatal(e)
	}
	if _, e := validateLocal(context.Background(), ValidateOptions{Workspace: repo, ProfileName: "review", ProfileFile: symlink, ReceiptDir: t.TempDir(), Out: io.Discard}); e == nil {
		t.Fatal("symlinked profile resolving inside worktree accepted")
	}
	writableDir := t.TempDir()
	writable := filepath.Join(writableDir, "profile.json")
	if e := os.WriteFile(writable, b, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(writable, 0660); e != nil {
		t.Fatal(e)
	}
	if _, e := validateLocal(context.Background(), ValidateOptions{Workspace: repo, ProfileName: "review", ProfileFile: writable, ReceiptDir: t.TempDir(), Out: io.Discard}); e == nil {
		t.Fatal("group-writable profile accepted")
	}
	// In-worktree discovery must not be used.
	if e := os.MkdirAll(filepath.Join(repo, ".suka"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(repo, ".suka", "runner.json"), b, 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("SUKA_RUNNER_PROFILE_FILE", "")
	t.Setenv("SUKA_RUNNER_PROFILE_DIR", "")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if _, e := validateLocal(context.Background(), ValidateOptions{Workspace: repo, ProfileName: "review", ReceiptDir: t.TempDir(), Out: io.Discard}); e == nil {
		t.Fatal("in-worktree profile discovery accepted")
	}
}

func TestLocalReceiptTamperDetection(t *testing.T) {
	repo, _ := localRepoFixture(t)
	profilePath := writeLocalProfile(t, passingProfile())
	dir := t.TempDir()
	if _, e := validateLocal(context.Background(), ValidateOptions{Workspace: repo, ProfileName: "review", ProfileFile: profilePath, ReceiptDir: dir, Out: io.Discard}); e != nil {
		t.Fatal(e)
	}
	p := receiptPathIn(t, dir)
	b, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	var raw map[string]any
	if e = json.Unmarshal(b, &raw); e != nil {
		t.Fatal(e)
	}
	raw["result"] = "passed"
	raw["agent"] = "tampered"
	tb, _ := json.Marshal(raw)
	if e = os.WriteFile(p, tb, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = verifyLocalReceiptFile(p); e == nil {
		t.Fatal("tampered receipt verified")
	}
}

func TestChecksPayloadAndExecute(t *testing.T) {
	allowLoopbackReportAPIForTests = true
	t.Cleanup(func() { allowLoopbackReportAPIForTests = false })
	repo, _ := localRepoFixture(t)
	profilePath := writeLocalProfile(t, passingProfile())
	dir := t.TempDir()
	keyPath, pubPath, _ := writeTestSigningKey(t)
	r := validateGovernedFixture(t, repo, profilePath, dir, keyPath)
	if r.Mode != modeGoverned || r.Attestation == nil || r.Authority != "governed-local-evidence" || !r.ProfilePinned {
		t.Fatalf("governed receipt missing attestation or authority: %+v", r)
	}
	payload := buildCheckRunPayload(r)
	if payload.Conclusion != "success" || payload.HeadSHA != r.Worktree.Commit || !strings.Contains(payload.Output.Title, "Governed") {
		t.Fatalf("bad check payload: %+v", payload)
	}
	devPayload := buildCheckRunPayload(LocalReceipt{Result: "passed", Mode: modeDevelopment, Worktree: r.Worktree, WorktreeIntegrity: "unchanged"})
	if devPayload.Conclusion != "failure" {
		t.Fatalf("development receipt payload reported success: %+v", devPayload)
	}
	r.Result = "failed"
	if payload := buildCheckRunPayload(r); payload.Conclusion != "failure" {
		t.Fatal("failed receipt did not map to failure conclusion")
	}
	receiptPath := receiptPathIn(t, dir)
	var stdout, stderr bytes.Buffer
	if code := runReportChecksCLI([]string{"--receipt", receiptPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("dry-run failed: %s %s", stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "dry-run") || !strings.Contains(stdout.String(), `"head_sha"`) {
		t.Fatalf("dry-run output missing payload: %s", stdout.String())
	}

	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	appKeyPath := filepath.Join(t.TempDir(), "app.pem")
	if e = os.WriteFile(appKeyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); e != nil {
		t.Fatal(e)
	}
	var sawTokenRequest, sawCheckRequest bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch {
		case q.Method == "POST" && q.URL.Path == "/app/installations/123/access_tokens":
			auth := q.Header.Get("Authorization")
			if !strings.HasPrefix(auth, "Bearer ") || len(strings.Split(strings.TrimPrefix(auth, "Bearer "), ".")) != 3 {
				http.Error(w, "bad jwt", http.StatusUnauthorized)
				return
			}
			sawTokenRequest = true
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"token":"installation-token"}`))
		case q.Method == "POST" && q.URL.Path == "/repos/OnyGroup/yapa/check-runs":
			if q.Header.Get("Authorization") != "Bearer installation-token" {
				http.Error(w, "bad token", http.StatusUnauthorized)
				return
			}
			var p CheckRunPayload
			if e := json.NewDecoder(q.Body).Decode(&p); e != nil || p.HeadSHA != r.Worktree.Commit {
				http.Error(w, "bad payload", http.StatusBadRequest)
				return
			}
			sawCheckRequest = true
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":1}`))
		default:
			http.NotFound(w, q)
		}
	}))
	defer srv.Close()
	stdout.Reset()
	stderr.Reset()
	code := runReportChecksCLI([]string{"--receipt", receiptPath, "--execute", "--repository", "OnyGroup/yapa", "--api-url", srv.URL, "--app-id", "42", "--installation-id", "123", "--private-key-file", appKeyPath, "--trusted-public-key-file", pubPath, "--approved-profile-digest", r.ProfileDigest}, &stdout, &stderr)
	if code != 0 || !sawTokenRequest || !sawCheckRequest {
		t.Fatalf("execute failed code=%d token=%t check=%t out=%s err=%s", code, sawTokenRequest, sawCheckRequest, stdout.String(), stderr.String())
	}
	if strings.Contains(stdout.String(), "installation-token") {
		t.Fatal("installation token printed")
	}
	_ = time.Now()
}

func TestReportChecksRefusesDirtyUnboundAndMismatchedReceipts(t *testing.T) {
	repo, _ := localRepoFixture(t)
	profilePath := writeLocalProfile(t, passingProfile())
	dir := t.TempDir()
	keyPath, _, _ := writeTestSigningKey(t)
	validateGovernedFixture(t, repo, profilePath, dir, keyPath)
	p := receiptPathIn(t, dir)
	var stdout, stderr bytes.Buffer
	if code := runReportChecksCLI([]string{"--receipt", p, "--repository", "OnyGroup/kaya"}, &stdout, &stderr); code == 0 || !strings.Contains(stderr.String(), "must match the receipt repository") {
		t.Fatalf("repository override accepted: code=%d out=%s err=%s", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := runReportChecksCLI([]string{"--receipt", p, "--api-url", "https://evil.example"}, &stdout, &stderr); code == 0 || !strings.Contains(stderr.String(), "api.github.com") {
		t.Fatalf("untrusted API destination accepted: code=%d out=%s err=%s", code, stdout.String(), stderr.String())
	}

	devRepo, _ := localRepoFixture(t)
	devProfile := writeLocalProfile(t, passingProfile())
	devDir := t.TempDir()
	if _, e := validateLocal(context.Background(), ValidateOptions{Workspace: devRepo, ProfileName: "review", ProfileFile: devProfile, ReceiptDir: devDir, Out: io.Discard}); e != nil {
		t.Fatal(e)
	}
	stdout.Reset()
	stderr.Reset()
	if code := runReportChecksCLI([]string{"--receipt", receiptPathIn(t, devDir)}, &stdout, &stderr); code == 0 || !strings.Contains(stderr.String(), "only governed-mode receipts") {
		t.Fatalf("development receipt report accepted: code=%d out=%s err=%s", code, stdout.String(), stderr.String())
	}

	dirtyRepo, _ := localRepoFixture(t)
	dirtyDir := t.TempDir()
	dirtyProfile := writeLocalProfile(t, passingProfile())
	if e := os.WriteFile(filepath.Join(dirtyRepo, "marker.txt"), []byte("dirty\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := validateLocal(context.Background(), ValidateOptions{Workspace: dirtyRepo, ProfileName: "review", ProfileFile: dirtyProfile, ReceiptDir: dirtyDir, Out: io.Discard}); e != nil {
		t.Fatal(e)
	}
	stdout.Reset()
	stderr.Reset()
	if code := runReportChecksCLI([]string{"--receipt", receiptPathIn(t, dirtyDir)}, &stdout, &stderr); code == 0 || !strings.Contains(stderr.String(), "dirty worktree") {
		t.Fatalf("dirty receipt report accepted: code=%d out=%s err=%s", code, stdout.String(), stderr.String())
	}

	unboundRepo, _ := localRepoFixture(t)
	gitTest(t, unboundRepo, "remote", "remove", "origin")
	unboundProfile := passingProfile()
	unboundProfile.Repository = ""
	unboundProfilePath := writeLocalProfile(t, unboundProfile)
	unboundDir := t.TempDir()
	if _, e := validateLocal(context.Background(), ValidateOptions{Workspace: unboundRepo, ProfileName: "review", ProfileFile: unboundProfilePath, ReceiptDir: unboundDir, Out: io.Discard}); e != nil {
		t.Fatal(e)
	}
	stdout.Reset()
	stderr.Reset()
	if code := runReportChecksCLI([]string{"--receipt", receiptPathIn(t, unboundDir)}, &stdout, &stderr); code == 0 || !strings.Contains(stderr.String(), "not bound") {
		t.Fatalf("unbound receipt report accepted: code=%d out=%s err=%s", code, stdout.String(), stderr.String())
	}
}

func TestReportChecksTrustedAPIAndRedirects(t *testing.T) {
	allowLoopbackReportAPIForTests = false
	good := []string{"https://api.github.com", "https://api.github.com/", "https://api.github.com:443"}
	for _, raw := range good {
		if got, e := validateAPIURL(raw); e != nil || got != "https://api.github.com" {
			t.Fatalf("trusted URL rejected %q: %q %v", raw, got, e)
		}
	}
	bad := []string{
		"https://evil.example", "https://api.github.com.evil.example", "http://api.github.com",
		"https://user@api.github.com", "https://api.github.com/repos", "https://api.github.com/?x=1",
	}
	for _, raw := range bad {
		if _, e := validateAPIURL(raw); e == nil {
			t.Fatalf("untrusted URL accepted: %q", raw)
		}
	}
	var secondHits int
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondHits++
		w.WriteHeader(http.StatusCreated)
	}))
	defer second.Close()
	sawFirst := false
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawFirst = true
		http.Redirect(w, r, second.URL+"/stolen", http.StatusTemporaryRedirect)
	}))
	defer first.Close()
	_, e := githubRequest(context.Background(), newReportingHTTPClient(), http.MethodPost, first.URL, "secret-token", []byte("{}"))
	if e == nil || !sawFirst || secondHits != 0 {
		t.Fatalf("redirect handling failed: err=%v first=%t secondHits=%d", e, sawFirst, secondHits)
	}
}
