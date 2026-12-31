package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func gitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	c := exec.Command("git", args...)
	c.Dir = dir
	c.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	out, e := c.CombinedOutput()
	if e != nil {
		t.Fatalf("git %v: %v: %s", args, e, out)
	}
	return strings.TrimSpace(string(out))
}
func fixture(t *testing.T) (Policy, Request) {
	t.Helper()
	repo := t.TempDir()
	gitTest(t, repo, "init", "-b", "main")
	if e := os.WriteFile(filepath.Join(repo, "marker.txt"), []byte("fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	gitTest(t, repo, "add", ".")
	gitTest(t, repo, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "fixture")
	return Policy{1, map[string]Repo{"test/repo": {repo, []string{"refs/heads/main"}}}, map[string]Profile{
		"unit": {"registry.example.invalid/worker@sha256:" + strings.Repeat("a", 64), []string{"sh", "-c", "test \"$(cat marker.txt)\" = fixture && test -z \"$SUKA_RUNNER_TOKEN\" && echo actual-test-passed"}, 30},
		"slow": {"registry.example.invalid/worker@sha256:" + strings.Repeat("a", 64), []string{"sh", "-c", "echo waiting; sleep 20"}, 1},
	}}, Request{1, "test/repo", "refs/heads/main", gitTest(t, repo, "rev-parse", "HEAD"), "manual", "unit"}
}
func waitJob(t *testing.T, r *Runner, id string) Job {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		j, ok := r.get(id)
		if ok && j.Status != "queued" && j.Status != "running" {
			return j
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("job did not finish")
	return Job{}
}
func testRunner(t *testing.T, p Policy) *Runner {
	t.Helper()
	r, e := openRunner(t.TempDir(), p, "trusted-local")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(r.close)
	return r
}
func TestActualCheckoutAndExecution(t *testing.T) {
	p, req := fixture(t)
	t.Setenv("SUKA_RUNNER_TOKEN", "not-visible-to-build")
	r := testRunner(t, p)
	j, e := r.submit(req, "first")
	if e != nil {
		t.Fatal(e)
	}
	duplicate, e := r.submit(req, "first")
	if e != nil || duplicate.ID != j.ID {
		t.Fatal("idempotency failed")
	}
	j = waitJob(t, r, j.ID)
	if j.Status != "succeeded" || j.LogDigest == "" {
		t.Fatalf("bad terminal receipt: %+v", j)
	}
	b, e := os.ReadFile(filepath.Join(r.root, j.ID+".log"))
	if e != nil || !strings.Contains(string(b), "actual-test-passed") {
		t.Fatalf("no actual test result: %s %v", b, e)
	}
	if _, e := r.submit(Request{1, req.Repository, req.Ref, req.Commit, req.Event, "slow"}, "first"); e == nil {
		t.Fatal("idempotency conflict accepted")
	}
}
func TestStaleCommitFails(t *testing.T) {
	p, req := fixture(t)
	req.Commit = strings.Repeat("0", 40)
	r := testRunner(t, p)
	j, e := r.submit(req, "stale")
	if e != nil {
		t.Fatal(e)
	}
	j = waitJob(t, r, j.ID)
	if j.Status != "failed" {
		t.Fatalf("stale SHA accepted: %+v", j)
	}
}
func TestTimeout(t *testing.T) {
	p, req := fixture(t)
	req.Profile = "slow"
	r := testRunner(t, p)
	j, e := r.submit(req, "timeout")
	if e != nil {
		t.Fatal(e)
	}
	j = waitJob(t, r, j.ID)
	if j.Status != "timed_out" {
		t.Fatalf("expected timeout: %+v", j)
	}
}
func TestCancel(t *testing.T) {
	p, req := fixture(t)
	profile := p.Profiles["slow"]
	profile.TimeoutSeconds = 30
	p.Profiles["slow"] = profile
	req.Profile = "slow"
	r := testRunner(t, p)
	j, e := r.submit(req, "cancel")
	if e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		b, _ := os.ReadFile(filepath.Join(r.root, j.ID+".log"))
		if strings.Contains(string(b), "waiting") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, e = r.cancelJob(j.ID); e != nil {
		t.Fatal(e)
	}
	j = waitJob(t, r, j.ID)
	if j.Status != "cancelled" {
		t.Fatalf("expected cancellation: %+v", j)
	}
}
func TestFailure(t *testing.T) {
	p, req := fixture(t)
	profile := p.Profiles["unit"]
	profile.Command = []string{"sh", "-c", "echo failing; exit 7"}
	p.Profiles["unit"] = profile
	r := testRunner(t, p)
	j, e := r.submit(req, "fail")
	if e != nil {
		t.Fatal(e)
	}
	j = waitJob(t, r, j.ID)
	if j.Status != "failed" {
		t.Fatalf("expected failure: %+v", j)
	}
}
func TestPersistenceAndControllerLock(t *testing.T) {
	p, req := fixture(t)
	root := t.TempDir()
	r, e := openRunner(root, p, "trusted-local")
	if e != nil {
		t.Fatal(e)
	}
	if _, e := openRunner(root, p, "trusted-local"); e == nil {
		r.close()
		t.Fatal("second controller allowed")
	}
	j, e := r.submit(req, "persist")
	if e != nil {
		r.close()
		t.Fatal(e)
	}
	j = waitJob(t, r, j.ID)
	r.close()
	r2, e := openRunner(root, p, "trusted-local")
	if e != nil {
		t.Fatal(e)
	}
	defer r2.close()
	got, ok := r2.get(j.ID)
	if !ok || got.Status != "succeeded" || got.LogDigest != j.LogDigest {
		t.Fatal("terminal receipt not recovered")
	}
	dup, e := r2.submit(req, "persist")
	if e != nil || dup.ID != j.ID {
		t.Fatal("idempotency not durable")
	}
}
func TestRecoveryMarksRunningInterrupted(t *testing.T) {
	p, req := fixture(t)
	root := t.TempDir()
	j := Job{ID: strings.Repeat("a", 32), Key: "recover", Request: req, PolicyDigest: digest(p), RequestDigest: digest(req), Status: "running", Created: time.Now(), Backend: "trusted-local"}
	if e := writeAtomic(filepath.Join(root, j.ID+".json"), j); e != nil {
		t.Fatal(e)
	}
	r, e := openRunner(root, p, "trusted-local")
	if e != nil {
		t.Fatal(e)
	}
	defer r.close()
	got, _ := r.get(j.ID)
	if got.Status != "interrupted" || got.Finished == nil {
		t.Fatalf("invalid recovered state: %+v", got)
	}
}
func TestHTTPAdmissionAndAuth(t *testing.T) {
	p, req := fixture(t)
	r := testRunner(t, p)
	token := strings.Repeat("x", 32)
	h := r.handler(token)
	body, _ := json.Marshal(req)
	call := func(b []byte, bearer bool, key string) *httptest.ResponseRecorder {
		q := httptest.NewRequest("POST", "/v1/jobs", bytes.NewReader(b))
		if bearer {
			q.Header.Set("Authorization", "Bearer "+token)
		}
		q.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, q)
		return w
	}
	if w := call(body, false, "a"); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated: %d", w.Code)
	}
	for _, bad := range [][]byte{[]byte(`{"schema":1,"schema":1}`), []byte(`{"schema":1,"command":["ls"]}`), []byte(`{} {}`)} {
		if w := call(bad, true, "b"); w.Code != 400 {
			t.Fatalf("bad request accepted: %d", w.Code)
		}
	}
	req.Event = "pull_request"
	bad, _ := json.Marshal(req)
	if w := call(bad, true, "pull"); w.Code != 400 {
		t.Fatal("PR accepted")
	}
	if w := call(body, true, "ok"); w.Code != 202 {
		t.Fatalf("valid request rejected: %d %s", w.Code, w.Body.String())
	}
}
func TestOCIBoundaries(t *testing.T) {
	p, req := fixture(t)
	pr := p.Profiles[req.Profile]
	cmd := strings.Join(dockerArgs(strings.Repeat("b", 32), "/tmp/work", pr), " ")
	for _, want := range []string{"--network none", "--read-only", "--cap-drop ALL", "no-new-privileges", "--pull=never", "--pids-limit 256", "--entrypoint sh", "@sha256:"} {
		if !strings.Contains(cmd, want) {
			t.Fatalf("missing %s", want)
		}
	}
	for _, deny := range []string{"--privileged", "docker.sock", "--network host"} {
		if strings.Contains(cmd, deny) {
			t.Fatalf("unexpected %s", deny)
		}
	}
	pr.Image = "ubuntu:latest"
	p.Profiles["unit"] = pr
	if validatePolicy(p, true) == nil {
		t.Fatal("mutable image accepted")
	}
}
func TestLogLimit(t *testing.T) {
	f, e := os.CreateTemp(t.TempDir(), "log")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	w := &capped{f: f}
	b := bytes.Repeat([]byte("x"), maxLog+100)
	n, e := w.Write(b)
	if e != nil || n != len(b) || !w.truncated || w.written != maxLog {
		t.Fatal("log cap failed")
	}
}
