package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func syntheticSecretFixture(t *testing.T) (string, string, string, string) {
	t.Helper()
	repo, _ := localRepoFixture(t)
	githubToken := "ghp_" + strings.Repeat("A", 36)
	awsKey := "AKIA" + "ABCDEFGHIJKLMNOP"
	pemBlock := "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=", 4) + "\n-----END PRIVATE KEY-----\n"
	content := "safe line\nconst token = \"" + githubToken + "\"\nconst aws = \"" + awsKey + "\"\n" + pemBlock
	if e := os.WriteFile(filepath.Join(repo, "secrets.txt"), []byte(content), 0600); e != nil {
		t.Fatal(e)
	}
	return repo, githubToken, awsKey, pemBlock
}

func TestScanDetectsAndRedactsSecrets(t *testing.T) {
	repo, githubToken, awsKey, _ := syntheticSecretFixture(t)
	if e := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("ignored.txt\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(repo, "ignored.txt"), []byte(githubToken), 0600); e != nil {
		t.Fatal(e)
	}
	report, e := scanWorktree(context.Background(), repo)
	if e != nil {
		t.Fatal(e)
	}
	if report.Result != "failed" || len(report.Findings) != 3 {
		t.Fatalf("unexpected scan report: %+v", report)
	}
	rules := map[string]bool{}
	for _, f := range report.Findings {
		if f.Path != "secrets.txt" || f.Line < 1 || f.Column < 1 {
			t.Fatalf("unexpected finding location: %+v", f)
		}
		rules[f.Rule] = true
	}
	for _, rule := range []string{"github-token", "aws-access-key-id", "private-key-pem"} {
		if !rules[rule] {
			t.Fatalf("rule %s not detected: %+v", rule, report.Findings)
		}
	}
	var text bytes.Buffer
	writeScanText(&text, report)
	var js bytes.Buffer
	if e := writeScanJSON(&js, report); e != nil {
		t.Fatal(e)
	}
	var decoded ScanReport
	if e := json.Unmarshal(js.Bytes(), &decoded); e != nil {
		t.Fatalf("scan JSON invalid: %v", e)
	}
	redactedSamples := []string{githubToken, awsKey, "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=", "BEGIN PRIVATE KEY"}
	for _, out := range []string{text.String(), js.String()} {
		for _, sample := range redactedSamples {
			if strings.Contains(out, sample) {
				t.Fatalf("scan output leaked secret material %q: %s", sample, out)
			}
		}
	}
	if !strings.Contains(text.String(), "NOT independent security assessment") {
		t.Fatalf("authority notice missing: %s", text.String())
	}
}

func TestScanDetectsResendAndDatabaseURLSecrets(t *testing.T) {
	repo, _ := localRepoFixture(t)
	resendKey := "re_" + strings.Repeat("R", 32)
	dbURL := "postgres://appuser:" + "SuperSecretPassw0rd" + "@db.prod.internal:5432/app"
	content := "RESEND_API_KEY=" + resendKey + "\nDATABASE_URL=" + dbURL + "\n"
	if e := os.WriteFile(filepath.Join(repo, "provider.env"), []byte(content), 0600); e != nil {
		t.Fatal(e)
	}
	report, e := scanWorktree(context.Background(), repo)
	if e != nil {
		t.Fatal(e)
	}
	if report.Result != "failed" || len(report.Findings) != 2 {
		t.Fatalf("unexpected scan report: %+v", report)
	}
	rules := map[string]bool{}
	for _, f := range report.Findings {
		if f.Path != "provider.env" {
			t.Fatalf("unexpected finding path: %+v", f)
		}
		rules[f.Rule] = true
	}
	for _, rule := range []string{"resend-api-key", "database-url-credentials"} {
		if !rules[rule] {
			t.Fatalf("rule %s not detected: %+v", rule, report.Findings)
		}
	}
	var text bytes.Buffer
	writeScanText(&text, report)
	var js bytes.Buffer
	if e := writeScanJSON(&js, report); e != nil {
		t.Fatal(e)
	}
	for _, out := range []string{text.String(), js.String()} {
		for _, sample := range []string{resendKey, "SuperSecretPassw0rd"} {
			if strings.Contains(out, sample) {
				t.Fatalf("scan output leaked secret material %q: %s", sample, out)
			}
		}
	}
}

func TestScanPassesBarePemHeadersAndBinary(t *testing.T) {
	repo, _ := localRepoFixture(t)
	if e := os.WriteFile(filepath.Join(repo, "fixture.ts"), []byte(`expect(key).toContain("-----BEGIN PRIVATE KEY-----");`), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(repo, "binary.bin"), []byte{0, 1, 2, 3, 0xff}, 0600); e != nil {
		t.Fatal(e)
	}
	report, e := scanWorktree(context.Background(), repo)
	if e != nil {
		t.Fatal(e)
	}
	if report.Result != "passed" || len(report.Findings) != 0 || report.SkippedBinary != 1 {
		t.Fatalf("clean fixture failed: %+v", report)
	}
}

func TestScanCLI(t *testing.T) {
	repo, _ := localRepoFixture(t)
	var stdout, stderr bytes.Buffer
	if code := runScanCLI([]string{"--workspace", repo}, &stdout, &stderr); code != 0 {
		t.Fatalf("clean scan failed: code=%d out=%s err=%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "Result: passed") {
		t.Fatalf("clean scan output unexpected: %s", stdout.String())
	}
	secret := "ghp_" + strings.Repeat("B", 36)
	if e := os.WriteFile(filepath.Join(repo, "leak.txt"), []byte(secret+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	stdout.Reset()
	stderr.Reset()
	if code := runScanCLI([]string{"--workspace", repo, "--format", "json"}, &stdout, &stderr); code != 1 {
		t.Fatalf("finding scan exit=%d out=%s err=%s", code, stdout.String(), stderr.String())
	}
	if strings.Contains(stdout.String(), secret) {
		t.Fatal("JSON scan output leaked secret")
	}
	var report ScanReport
	if e := json.Unmarshal(stdout.Bytes(), &report); e != nil || report.Result != "failed" || len(report.Findings) != 1 {
		t.Fatalf("JSON scan report invalid: %v %+v", e, report)
	}
	stdout.Reset()
	stderr.Reset()
	if code := runScanCLI([]string{"--workspace", repo, "--format", "xml"}, &stdout, &stderr); code != 2 {
		t.Fatalf("invalid format exit=%d", code)
	}
}

func TestLocalBuiltinSecretScanBlocksAcceptance(t *testing.T) {
	repo, _ := localRepoFixture(t)
	profilePath := writeLocalProfile(t, passingProfile(LocalGate{ID: "baseline-secrets", Title: "Baseline secret scan", Builtin: "secret-scan"}))
	receiptDir := t.TempDir()
	var out bytes.Buffer
	r, e := validateLocal(context.Background(), ValidateOptions{Workspace: repo, ProfileName: "review", ProfileFile: profilePath, Agent: "qoder", ReceiptDir: receiptDir, Out: &out})
	if e != nil || r.Result != "passed" || r.Gates[0].Builtin != "secret-scan" {
		t.Fatalf("clean builtin gate failed: %v %+v", e, r)
	}
	secret := "ghp_" + strings.Repeat("C", 36)
	if e := os.WriteFile(filepath.Join(repo, "leak.txt"), []byte(secret+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	out.Reset()
	receiptDir = t.TempDir()
	r, e = validateLocal(context.Background(), ValidateOptions{Workspace: repo, ProfileName: "review", ProfileFile: profilePath, Agent: "qoder", ReceiptDir: receiptDir, Out: &out})
	if e != nil {
		t.Fatal(e)
	}
	if r.Result != "failed" || r.Gates[0].Status != "failed" || r.Gates[0].ExitCode != 1 {
		t.Fatalf("secret finding did not fail gate: %+v", r)
	}
	if !strings.Contains(out.String(), "Acceptance blocked") {
		t.Fatalf("acceptance not blocked: %s", out.String())
	}
	p := receiptPathIn(t, receiptDir)
	if _, e := verifyLocalReceiptFile(p); e != nil {
		t.Fatalf("failed receipt did not verify: %v", e)
	}
	for _, f := range append([]string{p}, func() []string {
		m, _ := filepath.Glob(filepath.Join(filepath.Dir(p), "logs", "*.log"))
		return m
	}()...) {
		b, e := os.ReadFile(f)
		if e != nil {
			t.Fatal(e)
		}
		if strings.Contains(string(b), secret) {
			t.Fatalf("secret leaked into %s", f)
		}
	}
}

func TestProfileBuiltinValidation(t *testing.T) {
	repo, _ := localRepoFixture(t)
	bad := []LocalProfileFile{
		{Schema: 1, Repository: "OnyGroup/yapa", Profiles: map[string]LocalProfile{"review": {Gates: []LocalGate{{ID: "x", Title: "x", Command: []string{"true"}, Builtin: "secret-scan"}}}}},
		{Schema: 1, Repository: "OnyGroup/yapa", Profiles: map[string]LocalProfile{"review": {Gates: []LocalGate{{ID: "x", Title: "x"}}}}},
		{Schema: 1, Repository: "OnyGroup/yapa", Profiles: map[string]LocalProfile{"review": {Gates: []LocalGate{{ID: "x", Title: "x", Builtin: "shell"}}}}},
		{Schema: 1, Repository: "OnyGroup/yapa", Profiles: map[string]LocalProfile{"review": {Gates: []LocalGate{{ID: "x", Title: "x", Builtin: "secret-scan", Workdir: "sub"}}}}},
		{Schema: 1, Repository: "OnyGroup/yapa", Profiles: map[string]LocalProfile{"review": {Gates: []LocalGate{{ID: "x", Title: "x", Builtin: "secret-scan", AllowEnv: []string{"PATH"}}}}}},
	}
	for i, pf := range bad {
		p := writeLocalProfile(t, pf)
		if _, e := validateLocal(context.Background(), ValidateOptions{Workspace: repo, ProfileName: "review", ProfileFile: p, ReceiptDir: t.TempDir(), Out: nil}); e == nil {
			t.Fatalf("bad builtin profile %d accepted", i)
		}
	}
}
