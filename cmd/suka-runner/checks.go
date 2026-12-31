package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type CheckRunOutput struct {
	Title   string `json:"title"`
	Summary string `json:"summary"`
	Text    string `json:"text"`
}

type CheckRunPayload struct {
	Name       string         `json:"name"`
	HeadSHA    string         `json:"head_sha"`
	Status     string         `json:"status"`
	Conclusion string         `json:"conclusion"`
	ExternalID string         `json:"external_id"`
	Output     CheckRunOutput `json:"output"`
}

func buildCheckRunPayload(r LocalReceipt) CheckRunPayload {
	title := "Governed local validation passed (not independent CI acceptance)"
	conclusion := "success"
	if r.Result != "passed" {
		title = "Local validation failed (acceptance blocked)"
		conclusion = "failure"
	} else if r.Mode != modeGoverned || r.Worktree.Dirty || r.WorktreeIntegrity != "unchanged" {
		title = "Local validation not reportable as success (governed clean, verified commit required)"
		conclusion = "failure"
	}
	var text strings.Builder
	for _, g := range r.Gates {
		fmt.Fprintf(&text, "%s  %s (%s) exit=%d duration=%dms log=%s\n", strings.ToUpper(g.Status), g.Title, g.ID, g.ExitCode, g.DurationMs, g.LogDigest)
	}
	summary := fmt.Sprintf(
		"Suka Runner executed the repository's approved validation gates locally in %s mode. "+
			"This check is governed local evidence and is not independent CI acceptance.\nRepository: %s\nProfile: %s\nCommit: %s (dirty=%t)\nResult: %d/%d passed (%s)\nReceipt: %s\nReceipt digest: %s",
		r.Mode, r.Repository, r.Profile, r.Worktree.Commit, r.Worktree.Dirty, r.Passed, len(r.Gates), r.Result, r.ReceiptID, r.Digest,
	)
	return CheckRunPayload{
		Name:       "suka-runner/local-validation",
		HeadSHA:    r.Worktree.Commit,
		Status:     "completed",
		Conclusion: conclusion,
		ExternalID: r.ReceiptID,
		Output: CheckRunOutput{
			Title:   title,
			Summary: summary,
			Text:    text.String(),
		},
	}
}

func base64URL(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func appJWT(appID string, key *rsa.PrivateKey, now time.Time) (string, error) {
	header, e := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	if e != nil {
		return "", e
	}
	claims, e := json.Marshal(map[string]any{
		"iat": now.Add(-60 * time.Second).Unix(),
		"exp": now.Add(9 * time.Minute).Unix(),
		"iss": appID,
	})
	if e != nil {
		return "", e
	}
	signing := base64URL(header) + "." + base64URL(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, e := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if e != nil {
		return "", e
	}
	return signing + "." + base64URL(sig), nil
}

func parseRSAPrivateKey(data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("private key is not valid PEM")
	}
	if k, e := x509.ParsePKCS1PrivateKey(block.Bytes); e == nil {
		return k, nil
	}
	k, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		return nil, errors.New("unsupported private key encoding")
	}
	rsaKey, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("private key is not RSA")
	}
	return rsaKey, nil
}

var allowLoopbackReportAPIForTests bool

func validateAPIURL(raw string) (string, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("invalid GitHub API URL")
	}
	if u.Path != "" && u.Path != "/" {
		return "", errors.New("GitHub API URL must not include a path")
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if scheme == "https" {
		if host != "api.github.com" || (u.Port() != "" && u.Port() != "443") {
			return "", errors.New("GitHub API URL must target https://api.github.com")
		}
		return "https://api.github.com", nil
	}
	if scheme == "http" && allowLoopbackReportAPIForTests {
		if host != "127.0.0.1" && host != "localhost" && host != "::1" {
			return "", errors.New("GitHub API URL must target a trusted destination")
		}
		return strings.TrimRight(raw, "/"), nil
	}
	return "", errors.New("GitHub API URL must use trusted HTTPS destination https://api.github.com")
}

func newReportingHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errors.New("GitHub API redirects are not permitted")
		},
	}
}

func githubRequest(ctx context.Context, client *http.Client, method, target, bearer string, body []byte) (*http.Response, error) {
	req, e := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if e != nil {
		return nil, e
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "suka-runner/"+runnerVersion)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return client.Do(req)
}

func mintInstallationToken(ctx context.Context, client *http.Client, apiURL, appID, installationID string, key *rsa.PrivateKey, now time.Time) (string, error) {
	jwt, e := appJWT(appID, key, now)
	if e != nil {
		return "", e
	}
	target := strings.TrimRight(apiURL, "/") + "/app/installations/" + url.PathEscape(installationID) + "/access_tokens"
	resp, e := githubRequest(ctx, client, http.MethodPost, target, jwt, []byte("{}"))
	if e != nil {
		return "", errors.New("installation token request failed")
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("installation token request failed: HTTP %d", resp.StatusCode)
	}
	var out struct {
		Token string `json:"token"`
	}
	if e = json.Unmarshal(body, &out); e != nil || out.Token == "" {
		return "", errors.New("installation token response missing token")
	}
	return out.Token, nil
}

func postCheckRun(ctx context.Context, client *http.Client, apiURL, repository, token string, payload CheckRunPayload) error {
	body, e := json.Marshal(payload)
	if e != nil {
		return e
	}
	target := strings.TrimRight(apiURL, "/") + "/repos/" + repository + "/check-runs"
	resp, e := githubRequest(ctx, client, http.MethodPost, target, token, body)
	if e != nil {
		return errors.New("check run request failed")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("check run creation failed: HTTP %d", resp.StatusCode)
	}
	return nil
}

func runReportChecksCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("report-checks", flag.ContinueOnError)
	fs.SetOutput(stderr)
	receiptPath := fs.String("receipt", "", "path to a verified local validation receipt")
	repository := fs.String("repository", "", "GitHub repository owner/name; must match the receipt repository when provided")
	apiURL := fs.String("api-url", "https://api.github.com", "GitHub API base URL")
	appID := fs.String("app-id", "", "GitHub App ID (execute mode only)")
	installationID := fs.String("installation-id", "", "GitHub App installation ID (execute mode only)")
	keyFile := fs.String("private-key-file", "", "path to GitHub App RSA private key PEM outside the repository (execute mode only)")
	execute := fs.Bool("execute", false, "live reporting disabled in engineering preview")
	trustedKey := fs.String("trusted-public-key-file", "", "externally trusted receipt signer (required for execution)")
	approvedPin := fs.String("approved-profile-digest", "", "externally approved profile digest (required for execution)")
	if e := fs.Parse(args); e != nil {
		return 2
	}
	if *receiptPath == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "suka-runner report-checks: --receipt is required")
		return 2
	}
	if *execute && !allowLoopbackReportAPIForTests {
		fmt.Fprintln(stderr, "suka-runner report-checks: live reporting disabled; independent qualification required")
		return 1
	}
	r, e := verifyLocalReceiptFile(*receiptPath)
	if e != nil {
		fmt.Fprintf(stderr, "suka-runner report-checks: %v\n", e)
		return 1
	}
	if !r.RepositoryMatched || r.Repository == "" {
		fmt.Fprintln(stderr, "suka-runner report-checks: receipt is not bound to a GitHub repository origin")
		return 1
	}
	if r.Worktree.Dirty {
		fmt.Fprintln(stderr, "suka-runner report-checks: dirty worktree receipts cannot be reported; commit and re-run validation")
		return 1
	}
	if r.WorktreeIntegrity != "unchanged" {
		fmt.Fprintln(stderr, "suka-runner report-checks: receipt must confirm unchanged worktree state after execution")
		return 1
	}
	if *repository != "" && !strings.EqualFold(*repository, r.Repository) {
		fmt.Fprintln(stderr, "suka-runner report-checks: --repository must match the receipt repository")
		return 1
	}
	if r.Mode != modeGoverned {
		fmt.Fprintln(stderr, "suka-runner report-checks: only governed-mode receipts may be reported")
		return 1
	}
	repo := r.Repository
	if !repoPattern.MatchString(repo) {
		fmt.Fprintln(stderr, "suka-runner report-checks: invalid repository")
		return 1
	}
	base, e := validateAPIURL(*apiURL)
	if e != nil {
		fmt.Fprintf(stderr, "suka-runner report-checks: %v\n", e)
		return 1
	}
	payload := buildCheckRunPayload(r)
	if !*execute {
		b, e := json.MarshalIndent(payload, "", "  ")
		if e != nil {
			fmt.Fprintf(stderr, "suka-runner report-checks: %v\n", e)
			return 1
		}
		fmt.Fprintf(stdout, "dry-run — no GitHub API request made\n")
		fmt.Fprintf(stdout, "%s\n", b)
		return 0
	}
	// Only the in-process test harness can enable execution, and then only against a loopback HTTP fixture.
	if !strings.HasPrefix(base, "http://") || *trustedKey == "" || *approvedPin == "" || *approvedPin != r.ProfileDigest {
		fmt.Fprintln(stderr, "suka-runner report-checks: execution requires test-only loopback, trusted signer and approved profile digest")
		return 1
	}
	pub, e := loadPublicKeyFile(*trustedKey)
	if e != nil || verifyAttestationAgainstPublicKey(r, pub) != nil {
		fmt.Fprintln(stderr, "suka-runner report-checks: receipt signer is not trusted")
		return 1
	}
	if *appID == "" || *installationID == "" || *keyFile == "" {
		fmt.Fprintln(stderr, "suka-runner report-checks: --app-id, --installation-id and --private-key-file are required with --execute")
		return 1
	}
	keyPath, e := trustedSecretFile(*keyFile, r.Worktree.Path, "GitHub App private key file", true)
	if e != nil {
		fmt.Fprintf(stderr, "suka-runner report-checks: %v\n", e)
		return 1
	}
	keyData, e := os.ReadFile(keyPath)
	if e != nil {
		fmt.Fprintln(stderr, "suka-runner report-checks: cannot read private key file")
		return 1
	}
	key, e := parseRSAPrivateKey(keyData)
	if e != nil {
		fmt.Fprintf(stderr, "suka-runner report-checks: %v\n", e)
		return 1
	}
	client := newReportingHTTPClient()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	token, e := mintInstallationToken(ctx, client, base, *appID, *installationID, key, time.Now())
	if e != nil {
		fmt.Fprintf(stderr, "suka-runner report-checks: %v\n", e)
		return 1
	}
	if e = postCheckRun(ctx, client, base, repo, token, payload); e != nil {
		fmt.Fprintf(stderr, "suka-runner report-checks: %v\n", e)
		return 1
	}
	fmt.Fprintf(stdout, "check run reported for %s at %s (conclusion=%s, external_id=%s)\n", repo, payload.HeadSHA, payload.Conclusion, payload.ExternalID)
	fmt.Fprintf(stdout, "note: local execution evidence only — not independent CI acceptance\n")
	return 0
}
