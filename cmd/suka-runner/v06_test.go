package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGovernedReceiptSigningAndVerification(t *testing.T) {
	repo, _ := localRepoFixture(t)
	profilePath := writeLocalProfile(t, passingProfile())
	receiptDir := t.TempDir()
	keyPath, pubPath, pub := writeTestSigningKey(t)
	r := validateGovernedFixture(t, repo, profilePath, receiptDir, keyPath)
	if r.Result != "passed" || r.Mode != modeGoverned || r.Authority != "governed-local-evidence" || !r.ProfilePinned || r.Attestation == nil {
		t.Fatalf("governed receipt incomplete: %+v", r)
	}
	if r.Attestation.Alg != "ed25519" || r.Attestation.KeyID != sha256Hex(pub) {
		t.Fatalf("unexpected attestation: %+v", r.Attestation)
	}
	p := receiptPathIn(t, receiptDir)
	verified, e := verifyLocalReceiptFileWithPublicKey(p, pub)
	if e != nil || verified.Digest != r.Digest {
		t.Fatalf("signed receipt verification failed: %v", e)
	}
	if _, e := verifyLocalReceiptFile(p); e != nil {
		t.Fatalf("self-contained receipt verification failed: %v", e)
	}
	// Tamper with the signature while preserving the digest.
	b, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	var raw map[string]any
	if e = json.Unmarshal(b, &raw); e != nil {
		t.Fatal(e)
	}
	att := raw["attestation"].(map[string]any)
	sig, _ := base64.StdEncoding.DecodeString(att["signature"].(string))
	sig[0] ^= 0xff
	att["signature"] = base64.StdEncoding.EncodeToString(sig)
	tb, _ := json.Marshal(raw)
	if e = os.WriteFile(p, tb, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = verifyLocalReceiptFile(p); e == nil || !strings.Contains(e.Error(), "attestation signature invalid") {
		t.Fatalf("tampered signature accepted: %v", e)
	}
	// Restore and verify against a different trusted public key fails.
	if e = os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
	_, _, wrongPub := writeTestSigningKey(t)
	if _, e = verifyLocalReceiptFileWithPublicKey(p, wrongPub); e == nil {
		t.Fatal("verification with wrong public key accepted")
	}
	if loaded, le := loadPublicKeyFile(pubPath); le != nil || !bytes.Equal(loaded, pub) {
		t.Fatalf("public key file mismatch: %v", le)
	}
	if _, e = verifyLocalReceiptFileWithPublicKey(p, wrongPub); e == nil && bytes.Equal(wrongPub, pub) {
		t.Fatal("unexpected key collision")
	}
}

func TestGovernedModePreconditions(t *testing.T) {
	repo, _ := localRepoFixture(t)
	profilePath := writeLocalProfile(t, passingProfile())
	_, _, pd, e := loadLocalProfile(profilePath, "review", "")
	if e != nil {
		t.Fatal(e)
	}
	keyPath, _, _ := writeTestSigningKey(t)
	base := ValidateOptions{Mode: modeGoverned, Workspace: repo, ProfileName: "review", ProfileFile: profilePath, ProfileDigest: pd, SigningKeyFile: keyPath, ReceiptDir: t.TempDir(), Out: io.Discard}

	dirtyRepo, _ := localRepoFixture(t)
	if e := os.WriteFile(filepath.Join(dirtyRepo, "marker.txt"), []byte("dirty\n"), 0600); e != nil {
		t.Fatal(e)
	}
	dirtyOpts := base
	dirtyOpts.Workspace = dirtyRepo
	dirtyOpts.ReceiptDir = t.TempDir()
	if _, e := validateLocal(context.Background(), dirtyOpts); e == nil || !strings.Contains(e.Error(), "clean worktree") {
		t.Fatalf("governed dirty worktree accepted: %v", e)
	}
	missingPin := base
	missingPin.ProfileDigest = ""
	missingPin.ReceiptDir = t.TempDir()
	if _, e := validateLocal(context.Background(), missingPin); e == nil || !strings.Contains(e.Error(), "--profile-digest") {
		t.Fatalf("governed missing pin accepted: %v", e)
	}
	mismatchedPin := base
	mismatchedPin.ProfileDigest = "sha256:" + strings.Repeat("0", 64)
	mismatchedPin.ReceiptDir = t.TempDir()
	if _, e := validateLocal(context.Background(), mismatchedPin); e == nil || !strings.Contains(e.Error(), "pinned approved digest") {
		t.Fatalf("governed mismatched pin accepted: %v", e)
	}
	missingKey := base
	missingKey.SigningKeyFile = ""
	missingKey.ReceiptDir = t.TempDir()
	if _, e := validateLocal(context.Background(), missingKey); e == nil || !strings.Contains(e.Error(), "--signing-key-file") {
		t.Fatalf("governed missing signing key accepted: %v", e)
	}
	insideKey := filepath.Join(repo, ".git", "signing.pem")
	kb, _ := os.ReadFile(keyPath)
	if e := os.WriteFile(insideKey, kb, 0600); e != nil {
		t.Fatal(e)
	}
	insideOpts := base
	insideOpts.SigningKeyFile = insideKey
	insideOpts.ReceiptDir = t.TempDir()
	if _, e := validateLocal(context.Background(), insideOpts); e == nil || !strings.Contains(e.Error(), "outside") {
		t.Fatalf("signing key inside worktree accepted: %v", e)
	}
	writableKey := filepath.Join(t.TempDir(), "signing.pem")
	if e := os.WriteFile(writableKey, kb, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(writableKey, 0644); e != nil {
		t.Fatal(e)
	}
	writableOpts := base
	writableOpts.SigningKeyFile = writableKey
	writableOpts.ReceiptDir = t.TempDir()
	if _, e := validateLocal(context.Background(), writableOpts); e == nil || !strings.Contains(e.Error(), "group or others") {
		t.Fatalf("public-readable signing key accepted: %v", e)
	}
	if _, e := validateLocal(context.Background(), ValidateOptions{Mode: modeIndependentCI, Workspace: repo, ProfileName: "review", ReceiptDir: t.TempDir(), Out: io.Discard}); e == nil || !strings.Contains(e.Error(), "independent CI mode is not enabled") {
		t.Fatalf("independent CI mode accepted: %v", e)
	}
}

func TestReceiptDirectoryMustBeOutsideWorktree(t *testing.T) {
	repo, _ := localRepoFixture(t)
	profilePath := writeLocalProfile(t, passingProfile())
	if _, e := validateLocal(context.Background(), ValidateOptions{Workspace: repo, ProfileName: "review", ProfileFile: profilePath, ReceiptDir: filepath.Join(repo, "receipts"), Out: io.Discard}); e == nil || !strings.Contains(e.Error(), "outside") {
		t.Fatalf("receipt directory inside worktree accepted: %v", e)
	}
}

func TestLegacyUnsignedReceiptStillVerifiesAsDevelopment(t *testing.T) {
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
	var r LocalReceipt
	if e = json.Unmarshal(b, &r); e != nil {
		t.Fatal(e)
	}
	// Simulate a v0.4/v0.5 receipt with no mode, pin, attestation or new integrity fields.
	r.Mode = ""
	r.ProfilePinned = false
	r.Attestation = nil
	r.WorktreeIntegrity = ""
	r.Worktree.Tree = ""
	r.Worktree.UntrackedDigest = ""
	r.Digest = receiptDigest(r)
	legacy, e := json.Marshal(r)
	if e != nil {
		t.Fatal(e)
	}
	legacyPath := filepath.Join(filepath.Dir(p), "legacy-receipt.json")
	if e = os.WriteFile(legacyPath, legacy, 0600); e != nil {
		t.Fatal(e)
	}
	got, e := verifyLocalReceiptFile(legacyPath)
	if e != nil {
		t.Fatalf("legacy receipt failed verification: %v", e)
	}
	if got.Attestation != nil || got.Mode != "" || got.ProfilePinned {
		t.Fatalf("legacy receipt unexpectedly presented stronger evidence: %+v", got)
	}
}

func TestGateLogRedactsCommonSecretPatterns(t *testing.T) {
	repo, _ := localRepoFixture(t)
	secret := "ghp_" + strings.Repeat("D", 36)
	profilePath := writeLocalProfile(t, passingProfile(LocalGate{
		ID: "noisy", Title: "Noisy gate", Command: []string{"sh", "-c", "printf '%s\\n' '" + secret + "'; printf '%s\\n' '" + secret + "'"},
	}))
	dir := t.TempDir()
	r, e := validateLocal(context.Background(), ValidateOptions{Workspace: repo, ProfileName: "review", ProfileFile: profilePath, ReceiptDir: dir, Out: io.Discard})
	if e != nil || r.Result != "passed" {
		t.Fatalf("gate with redacted secret failed: %+v %v", r, e)
	}
	if r.Gates[0].LogRedactions != 2 {
		t.Fatalf("expected redactions recorded, got %+v", r.Gates[0])
	}
	p := receiptPathIn(t, dir)
	logs, _ := filepath.Glob(filepath.Join(filepath.Dir(p), "logs", "*.log"))
	if len(logs) != 1 {
		t.Fatalf("expected one log, got %v", logs)
	}
	data, e := os.ReadFile(logs[0])
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(data), secret) || !strings.Contains(string(data), "[REDACTED]") {
		t.Fatalf("log not redacted: %s", data)
	}
	if _, e := verifyLocalReceiptFile(p); e != nil {
		t.Fatalf("redacted receipt did not verify: %v", e)
	}
}

func TestUntrackedFileContentChangeInvalidatesIntegrity(t *testing.T) {
	repo, _ := localRepoFixture(t)
	if e := os.WriteFile(filepath.Join(repo, "untracked.txt"), []byte("before\n"), 0600); e != nil {
		t.Fatal(e)
	}
	profilePath := writeLocalProfile(t, passingProfile())
	dir := t.TempDir()
	r, e := validateLocal(context.Background(), ValidateOptions{Workspace: repo, ProfileName: "review", ProfileFile: profilePath, ReceiptDir: dir, Out: io.Discard})
	if e != nil || r.Result != "passed" || r.Worktree.UntrackedDigest == "" || !r.Worktree.Dirty {
		t.Fatalf("untracked fixture setup failed: %+v %v", r, e)
	}
	profileMutate := writeLocalProfile(t, passingProfile(LocalGate{
		ID: "mutate-untracked", Title: "Mutate untracked", Command: []string{"sh", "-c", "echo mutated >> untracked.txt"},
	}))
	dir2 := t.TempDir()
	r2, e := validateLocal(context.Background(), ValidateOptions{Workspace: repo, ProfileName: "review", ProfileFile: profileMutate, ReceiptDir: dir2, Out: io.Discard})
	if e != nil {
		t.Fatal(e)
	}
	if r2.Result != "failed" || r2.WorktreeIntegrity != "changed" {
		t.Fatalf("untracked content mutation not detected: %+v", r2)
	}
}

func TestWorkerStartFailsClosed(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := runWorkerCLI([]string{"start"}, &out, &errBuf); code == 0 || !strings.Contains(errBuf.String(), "not enabled") {
		t.Fatalf("worker start not fail-closed: code=%d err=%s", code, errBuf.String())
	}
	errBuf.Reset()
	if code := runWorkerCLI([]string{"status"}, &out, &errBuf); code != 2 {
		t.Fatalf("unexpected worker usage code=%d", code)
	}
}

func TestProfileDigestCLI(t *testing.T) {
	profilePath := writeLocalProfile(t, passingProfile())
	_, _, want, e := loadLocalProfile(profilePath, "review", "")
	if e != nil {
		t.Fatal(e)
	}
	var stdout, stderr bytes.Buffer
	if code := runProfileDigestCLI([]string{"--profile-file", profilePath, "--profile", "review"}, &stdout, &stderr); code != 0 {
		t.Fatalf("profile-digest failed: code=%d err=%s", code, stderr.String())
	}
	if strings.TrimSpace(stdout.String()) != want {
		t.Fatalf("profile-digest mismatch: got %q want %q", stdout.String(), want)
	}
}

func TestLiveChecksExecutionDisabled(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := runReportChecksCLI([]string{"--receipt", "unused.json", "--execute"}, &out, &errOut); code == 0 || !strings.Contains(errOut.String(), "live reporting disabled") {
		t.Fatalf("live execution not fenced: %d %s", code, errOut.String())
	}
}

func TestGovernedFailureReceiptAuthenticButNotAccepted(t *testing.T) {
	repo, _ := localRepoFixture(t)
	p := passingProfile()
	profile := p.Profiles["review"]
	profile.Gates[0].Command = []string{"sh", "-c", "printf changed > marker.txt"}
	p.Profiles["review"] = profile
	path := writeLocalProfile(t, p)
	dir := t.TempDir()
	key, _, pub := writeTestSigningKey(t)
	r := validateGovernedFixture(t, repo, path, dir, key)
	if r.Result != "failed" || r.WorktreeIntegrity != "changed" {
		t.Fatalf("expected recorded integrity failure: %+v", r)
	}
	verified, e := verifyLocalReceiptFileWithPublicKey(receiptPathIn(t, dir), pub)
	if e != nil || verified.Result != "failed" {
		t.Fatalf("failure evidence unverifiable: %v", e)
	}
	var out, errOut bytes.Buffer
	if code := runReportChecksCLI([]string{"--receipt", receiptPathIn(t, dir)}, &out, &errOut); code == 0 {
		t.Fatal("changed receipt accepted for reporting")
	}
}
