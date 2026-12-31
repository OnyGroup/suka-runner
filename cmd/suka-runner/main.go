package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	repoPattern  = regexp.MustCompile(`^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$`)
	shaPattern   = regexp.MustCompile(`^[a-f0-9]{40}$`)
	refPattern   = regexp.MustCompile(`^refs/heads/[a-zA-Z0-9][a-zA-Z0-9._/-]{0,126}$`)
	imagePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._:/+-]*@sha256:[a-f0-9]{64}$`)
	namePattern  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	idPattern    = regexp.MustCompile(`^[a-f0-9]{32}$`)
	keyPattern   = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,128}$`)
)

const maxLog = 1 << 20

type Repo struct {
	URL  string   `json:"url"`
	Refs []string `json:"refs"`
}
type Profile struct {
	Image          string   `json:"image"`
	Command        []string `json:"command"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}
type Policy struct {
	Schema       int                `json:"schema"`
	Repositories map[string]Repo    `json:"repositories"`
	Profiles     map[string]Profile `json:"profiles"`
}
type Request struct {
	Schema     int    `json:"schema"`
	Repository string `json:"repository"`
	Ref        string `json:"ref"`
	Commit     string `json:"commit"`
	Event      string `json:"event"`
	Profile    string `json:"profile"`
}
type Job struct {
	ID             string       `json:"id"`
	Key            string       `json:"idempotency_key"`
	Request        Request      `json:"request"`
	PolicyDigest   string       `json:"policy_digest"`
	RequestDigest  string       `json:"request_digest"`
	Status         string       `json:"status"`
	Created        time.Time    `json:"created"`
	Started        *time.Time   `json:"started,omitempty"`
	Finished       *time.Time   `json:"finished,omitempty"`
	Error          string       `json:"error,omitempty"`
	LogDigest      string       `json:"log_digest,omitempty"`
	LogTruncated   bool         `json:"log_truncated"`
	Backend        string       `json:"backend"`
	Lease          *WorkerLease `json:"lease,omitempty"`
	WorkerReported bool         `json:"worker_reported,omitempty"`
}

func now() *time.Time { t := time.Now().UTC(); return &t }
func digest(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}
func validRef(s string) bool {
	if !refPattern.MatchString(s) || strings.Contains(s, "..") || strings.Contains(s, "//") {
		return false
	}
	for _, p := range strings.Split(s, "/") {
		if p == "" || strings.HasPrefix(p, ".") || strings.HasSuffix(p, ".") || strings.HasSuffix(p, ".lock") {
			return false
		}
	}
	return true
}
func validatePolicy(p Policy, local bool) error {
	if p.Schema != 1 || len(p.Repositories) == 0 || len(p.Profiles) == 0 {
		return errors.New("invalid policy")
	}
	for k, r := range p.Repositories {
		if !repoPattern.MatchString(k) || len(r.Refs) == 0 {
			return errors.New("invalid repository policy")
		}
		if strings.HasPrefix(r.URL, "https://") {
			if strings.ContainsAny(r.URL, "\r\n\t") || strings.Contains(strings.TrimPrefix(r.URL, "https://"), "@") {
				return errors.New("invalid repository URL")
			}
		} else if !local || !filepath.IsAbs(r.URL) {
			return errors.New("repository URL must use HTTPS (local paths only in trusted-local mode)")
		}
		for _, ref := range r.Refs {
			if !validRef(ref) {
				return errors.New("invalid authorized ref")
			}
		}
	}
	for k, p := range p.Profiles {
		if !namePattern.MatchString(k) || len(p.Command) == 0 || len(p.Command) > 64 || p.TimeoutSeconds < 1 || p.TimeoutSeconds > 3600 || !imagePattern.MatchString(p.Image) {
			return errors.New("invalid profile")
		}
		for _, arg := range p.Command {
			if strings.ContainsRune(arg, 0) || len(arg) > 16384 {
				return errors.New("invalid command argument")
			}
		}
		if p.Command[0] == "" {
			return errors.New("empty command")
		}
	}
	return nil
}
func admit(r Request, p Policy) error {
	if r.Schema != 1 || !repoPattern.MatchString(r.Repository) || !validRef(r.Ref) || !shaPattern.MatchString(r.Commit) || !namePattern.MatchString(r.Profile) {
		return errors.New("invalid request")
	}
	if r.Event != "manual" && r.Event != "push" {
		return errors.New("event denied")
	}
	repo, ok := p.Repositories[r.Repository]
	if !ok {
		return errors.New("repository denied")
	}
	ok = false
	for _, ref := range repo.Refs {
		if r.Ref == ref {
			ok = true
		}
	}
	if !ok {
		return errors.New("ref denied")
	}
	if _, ok := p.Profiles[r.Profile]; !ok {
		return errors.New("profile denied")
	}
	return nil
}

// Decode with duplicate-key, depth, unknown-field and trailing-content rejection.
func strictDecode(b []byte, out any) error {
	if len(b) > 1<<20 {
		return errors.New("oversized JSON")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 64 {
			return errors.New("JSON nesting too deep")
		}
		t, e := d.Token()
		if e != nil {
			return e
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		if delim == '{' {
			seen := map[string]bool{}
			for d.More() {
				k, e := d.Token()
				if e != nil {
					return e
				}
				s, ok := k.(string)
				if !ok || seen[s] {
					return errors.New("duplicate or invalid JSON key")
				}
				seen[s] = true
				if e = walk(depth + 1); e != nil {
					return e
				}
			}
		} else if delim == '[' {
			for d.More() {
				if e := walk(depth + 1); e != nil {
					return e
				}
			}
		} else {
			return errors.New("invalid JSON delimiter")
		}
		_, e = d.Token()
		return e
	}
	if e := walk(0); e != nil {
		return e
	}
	if _, e := d.Token(); e != io.EOF {
		return errors.New("trailing JSON")
	}
	d = json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	return d.Decode(out)
}
func writeAtomic(path string, value any) error {
	b, e := json.MarshalIndent(value, "", "  ")
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".pending-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(b); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	d, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}

type capped struct {
	mu        sync.Mutex
	f         *os.File
	written   int
	truncated bool
}

func (c *capped) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(p)
	allow := maxLog - c.written
	if allow < n {
		c.truncated = true
	}
	if allow > n {
		allow = n
	}
	if allow > 0 {
		w, e := c.f.Write(p[:allow])
		c.written += w
		if e != nil {
			return w, e
		}
	}
	return n, nil
}

type Runner struct {
	mu           sync.Mutex
	root         string
	policy       Policy
	backend      string
	jobs         map[string]Job
	cancel       map[string]context.CancelFunc
	wake         chan struct{}
	workerCtx    context.Context
	stop         context.CancelFunc
	done         chan struct{}
	lock         *os.File
	workers      map[string]WorkerSession
	workerConfig *WorkerConfig
}

func openRunner(root string, p Policy, backend string) (*Runner, error) {
	return openRunnerConfigured(root, p, backend, nil)
}
func openRunnerConfigured(root string, p Policy, backend string, wc *WorkerConfig) (*Runner, error) {
	if backend != "oci" && backend != "trusted-local" && backend != "leased-fixture" {
		return nil, errors.New("unknown backend")
	}
	if e := validatePolicy(p, backend == "trusted-local" || backend == "leased-fixture"); e != nil {
		return nil, e
	}
	if backend == "leased-fixture" {
		if wc == nil || validateWorkerConfig(*wc, p) != nil || validateFixturePolicy(p) != nil {
			return nil, errors.New("leased-fixture requires valid worker allowlist and local fixture repositories")
		}
	} else if wc != nil {
		return nil, errors.New("worker config requires leased-fixture backend")
	}
	if backend == "oci" {
		if os.Getuid() == 0 {
			return nil, errors.New("OCI controller must not run as root")
		}
		if _, e := exec.LookPath("docker"); e != nil {
			return nil, errors.New("Docker CLI not found")
		}
	}
	root, e := filepath.Abs(root)
	if e != nil {
		return nil, e
	}
	if strings.Contains(root, ",") {
		return nil, errors.New("data path may not contain comma")
	}
	if e = os.MkdirAll(root, 0700); e != nil {
		return nil, e
	}
	f, e := os.OpenFile(filepath.Join(root, "runner.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New("another controller owns this data directory")
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &Runner{root: root, policy: p, backend: backend, jobs: map[string]Job{}, cancel: map[string]context.CancelFunc{}, wake: make(chan struct{}, 1), workerCtx: ctx, stop: cancel, done: make(chan struct{}), lock: f, workers: map[string]WorkerSession{}, workerConfig: wc}
	if e = r.recover(); e != nil {
		cancel()
		f.Close()
		return nil, e
	}
	if backend == "leased-fixture" {
		go r.reapLeases()
	} else {
		go r.work()
	}
	r.notify()
	return r, nil
}
func (r *Runner) persist(j Job) error {
	if e := writeAtomic(filepath.Join(r.root, j.ID+".json"), j); e != nil {
		return e
	}
	r.jobs[j.ID] = j
	return nil
}
func (r *Runner) recover() error {
	paths, e := filepath.Glob(filepath.Join(r.root, "*.json"))
	if e != nil {
		return e
	}
	for _, path := range paths {
		var j Job
		b, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		if e = strictDecode(b, &j); e != nil {
			return e
		}
		if !idPattern.MatchString(j.ID) || filepath.Base(path) != j.ID+".json" {
			return errors.New("invalid persisted job identity")
		}
		switch j.Status {
		case "queued", "running", "succeeded", "failed", "cancelled", "timed_out", "interrupted":
		default:
			return errors.New("invalid persisted job status")
		}
		r.jobs[j.ID] = j
		if j.Status == "running" {
			if j.Backend == "oci" {
				ctx, c := context.WithTimeout(context.Background(), 15*time.Second)
				err := cleanupOCI(ctx, j.ID)
				c()
				if err != nil {
					return fmt.Errorf("recover worker %s: %w", j.ID, err)
				}
			}
			j.Status = "interrupted"
			j.Error = "controller stopped before terminal receipt"
			j.Finished = now()
			if e = r.persist(j); e != nil {
				return e
			}
		} else if j.Status == "queued" && (j.PolicyDigest != digest(r.policy) || j.Backend != r.backend) {
			j.Status = "cancelled"
			j.Error = "policy or backend changed"
			j.Finished = now()
			if e = r.persist(j); e != nil {
				return e
			}
		}
	}
	return nil
}
func (r *Runner) notify() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}
func (r *Runner) submit(req Request, key string) (Job, error) {
	if !keyPattern.MatchString(key) {
		return Job{}, errors.New("valid Idempotency-Key required")
	}
	if e := admit(req, r.policy); e != nil {
		return Job{}, e
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, j := range r.jobs {
		if j.Key == key {
			if j.RequestDigest == digest(req) {
				return j, nil
			}
			return Job{}, errors.New("idempotency key already used for another request")
		}
	}
	if len(r.jobs) >= 10000 {
		return Job{}, errors.New("job retention limit reached")
	}
	var id [16]byte
	if _, e := rand.Read(id[:]); e != nil {
		return Job{}, e
	}
	j := Job{ID: hex.EncodeToString(id[:]), Key: key, Request: req, PolicyDigest: digest(r.policy), RequestDigest: digest(req), Status: "queued", Created: time.Now().UTC(), Backend: r.backend}
	if e := r.persist(j); e != nil {
		return Job{}, e
	}
	r.notify()
	return j, nil
}
func (r *Runner) get(id string) (Job, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	j, ok := r.jobs[id]
	return j, ok
}
func (r *Runner) cancelJob(id string) (Job, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	j, ok := r.jobs[id]
	if !ok {
		return Job{}, os.ErrNotExist
	}
	if j.Status == "queued" {
		j.Status = "cancelled"
		j.Finished = now()
		if e := r.persist(j); e != nil {
			return Job{}, e
		}
	} else if j.Status == "running" && j.Lease != nil {
		j.Status = "cancelled"
		j.Error = "lease cancelled; worker cleanup must be confirmed"
		j.Finished = now()
		if e := r.persist(j); e != nil {
			return Job{}, e
		}
	} else if c := r.cancel[id]; c != nil {
		c()
	}
	return j, nil
}
func (r *Runner) close() { r.stop(); r.notify(); <-r.done; r.lock.Close() }
func (r *Runner) work() {
	defer close(r.done)
	for {
		if r.workerCtx.Err() != nil {
			return
		}
		r.mu.Lock()
		var next *Job
		for _, j := range r.jobs {
			if j.Status == "queued" && (next == nil || j.Created.Before(next.Created)) {
				copy := j
				next = &copy
			}
		}
		if next == nil {
			r.mu.Unlock()
			select {
			case <-r.workerCtx.Done():
				return
			case <-r.wake:
				continue
			}
		}
		j := *next
		ctx, c := context.WithTimeout(r.workerCtx, time.Duration(r.policy.Profiles[j.Request.Profile].TimeoutSeconds)*time.Second)
		j.Started = now()
		j.Status = "running"
		if e := r.persist(j); e != nil {
			r.mu.Unlock()
			c()
			log.Print("cannot persist running job; stopping worker")
			r.stop()
			return
		}
		r.cancel[j.ID] = c
		r.mu.Unlock()
		j = r.execute(ctx, j)
		c()
		r.mu.Lock()
		delete(r.cancel, j.ID)
		if e := r.persist(j); e != nil {
			r.mu.Unlock()
			log.Print("cannot persist terminal receipt; stopping worker")
			r.stop()
			return
		}
		r.mu.Unlock()
	}
}

// Commands originate only in operator policy, never in a submitted request.
// Kill the process group on deadline; this is NOT a sandbox for hostile code.
func command(ctx context.Context, dir string, env []string, w io.Writer, argv ...string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdout = w
	cmd.Stderr = w
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if e := cmd.Start(); e != nil {
		return e
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case e := <-done:
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return e
	case <-ctx.Done():
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-done
		return ctx.Err()
	}
}
func gitEnv(home string) []string {
	return []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1", "GIT_PROTOCOL_FROM_USER=0", "LANG=C", "TMPDIR=" + home}
}
func checkout(ctx context.Context, repo Repo, req Request, work, home string, w io.Writer, local bool) error {
	env := gitEnv(home)
	git := func(args ...string) error {
		base := []string{"git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.ext.allow=never", "-c", "protocol.file.allow=never"}
		if local {
			base[len(base)-1] = "protocol.file.allow=always"
		}
		return command(ctx, work, env, w, append(base, args...)...)
	}
	if e := git("init", "--quiet"); e != nil {
		return e
	}
	if e := git("remote", "add", "origin", repo.URL); e != nil {
		return e
	}
	if e := git("fetch", "--no-tags", "--depth=1", "origin", req.Ref); e != nil {
		return e
	}
	var result bytes.Buffer
	if e := command(ctx, work, env, &result, "git", "rev-parse", "FETCH_HEAD"); e != nil {
		return errors.New("could not resolve fetched commit")
	}
	if strings.TrimSpace(result.String()) != req.Commit {
		return errors.New("requested commit is no longer authorized branch head")
	}
	return git("checkout", "--quiet", "--detach", req.Commit)
}
func dockerArgs(id, work string, p Profile) []string {
	args := []string{"docker", "run", "--rm", "--pull=never", "--init", "--name", "suka-" + id, "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "256", "--memory", "1g", "--cpus", "1", "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), "--tmpfs", "/tmp:rw,nosuid,nodev,size=128m", "--env", "HOME=/tmp", "--mount", "type=bind,source=" + work + ",target=/workspace", "--workdir", "/workspace", "--entrypoint", p.Command[0], p.Image}
	return append(args, p.Command[1:]...)
}
func dockerEnv() []string {
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")}
	for _, k := range []string{"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY", "XDG_RUNTIME_DIR"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}
func cleanupOCI(ctx context.Context, id string) error {
	var b bytes.Buffer
	e := command(ctx, "", dockerEnv(), &b, "docker", "rm", "-f", "suka-"+id)
	if e != nil && !strings.Contains(b.String(), "No such container") {
		return errors.New("could not confirm container removal")
	}
	return nil
}
func (r *Runner) execute(ctx context.Context, j Job) Job {
	finish := func(status, msg string) Job { j.Status = status; j.Error = msg; j.Finished = now(); return j }
	if j.PolicyDigest != digest(r.policy) || admit(j.Request, r.policy) != nil {
		return finish("failed", "policy mismatch")
	}
	work, e := os.MkdirTemp(r.root, "work-"+j.ID+"-")
	if e != nil {
		return finish("failed", "workspace creation failed")
	}
	defer os.RemoveAll(work)
	home := filepath.Join(work, "home")
	src := filepath.Join(work, "src")
	if os.Mkdir(home, 0700) != nil || os.Mkdir(src, 0700) != nil {
		return finish("failed", "workspace setup failed")
	}
	f, e := os.OpenFile(filepath.Join(r.root, j.ID+".log"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if e != nil {
		return finish("failed", "log creation failed")
	}
	w := &capped{f: f}
	err := checkout(ctx, r.policy.Repositories[j.Request.Repository], j.Request, src, home, w, r.backend == "trusted-local")
	if err == nil {
		p := r.policy.Profiles[j.Request.Profile]
		if r.backend == "trusted-local" {
			err = command(ctx, src, gitEnv(home), w, p.Command...)
		} else {
			err = command(ctx, src, dockerEnv(), w, dockerArgs(j.ID, src, p)...)
			clean, c := context.WithTimeout(context.Background(), 15*time.Second)
			ce := cleanupOCI(clean, j.ID)
			c()
			if ce != nil {
				err = ce
				r.stop()
			}
		}
	}
	if e := f.Sync(); e != nil {
		err = e
	}
	if e := f.Close(); e != nil {
		err = e
	}
	content, e := os.ReadFile(filepath.Join(r.root, j.ID+".log"))
	if e != nil {
		return finish("failed", "log receipt failed")
	}
	hash := sha256.Sum256(content)
	j.LogDigest = "sha256:" + hex.EncodeToString(hash[:])
	j.LogTruncated = w.truncated
	if ctx.Err() == context.DeadlineExceeded {
		return finish("timed_out", "job deadline exceeded")
	}
	if ctx.Err() != nil {
		return finish("cancelled", "job cancelled")
	}
	if err != nil {
		return finish("failed", "checkout or command failed; inspect bounded log")
	}
	return finish("succeeded", "")
}
func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
func (r *Runner) handler(token string) http.Handler { return r.handlerWithEvents(token, nil) }
func (r *Runner) handlerWithEvents(token string, eventKey []byte) http.Handler {
	m := http.NewServeMux()
	r.registerWorkerRoutes(m)
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		if r.workerCtx.Err() != nil {
			writeJSON(w, 503, map[string]bool{"ok": false})
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, q *http.Request) {
			if subtle.ConstantTimeCompare([]byte(q.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
				writeJSON(w, 401, map[string]string{"error": "unauthorized"})
				return
			}
			h(w, q)
		}
	}
	m.HandleFunc("POST /v1/events", auth(func(w http.ResponseWriter, q *http.Request) { r.signedEvent(w, q, eventKey) }))
	m.HandleFunc("POST /v1/jobs", auth(func(w http.ResponseWriter, q *http.Request) {
		if r.workerCtx.Err() != nil {
			writeJSON(w, 503, map[string]string{"error": "worker stopped"})
			return
		}
		b, e := io.ReadAll(http.MaxBytesReader(w, q.Body, 65536))
		var req Request
		if e != nil || strictDecode(b, &req) != nil {
			writeJSON(w, 400, map[string]string{"error": "invalid request"})
			return
		}
		key := q.Header.Get("Idempotency-Key")
		if strings.HasPrefix(key, "event:") {
			writeJSON(w, 400, map[string]string{"error": "reserved idempotency namespace"})
			return
		}
		j, e := r.submit(req, key)
		if e != nil {
			writeJSON(w, 400, map[string]string{"error": "job refused"})
			return
		}
		writeJSON(w, 202, j)
	}))
	m.HandleFunc("GET /v1/jobs", auth(func(w http.ResponseWriter, _ *http.Request) {
		r.mu.Lock()
		jobs := make([]Job, 0, len(r.jobs))
		for _, j := range r.jobs {
			jobs = append(jobs, j)
		}
		r.mu.Unlock()
		sort.Slice(jobs, func(i, j int) bool { return jobs[i].Created.After(jobs[j].Created) })
		writeJSON(w, 200, jobs)
	}))
	m.HandleFunc("GET /v1/jobs/{id}", auth(func(w http.ResponseWriter, q *http.Request) {
		j, ok := r.get(q.PathValue("id"))
		if !ok {
			writeJSON(w, 404, map[string]string{"error": "not found"})
			return
		}
		writeJSON(w, 200, j)
	}))
	m.HandleFunc("POST /v1/jobs/{id}/cancel", auth(func(w http.ResponseWriter, q *http.Request) {
		j, e := r.cancelJob(q.PathValue("id"))
		if e != nil {
			writeJSON(w, 404, map[string]string{"error": "job unavailable"})
			return
		}
		writeJSON(w, 202, j)
	}))
	m.HandleFunc("GET /v1/jobs/{id}/log", auth(func(w http.ResponseWriter, q *http.Request) {
		id := q.PathValue("id")
		if _, ok := r.get(id); !ok || !idPattern.MatchString(id) {
			writeJSON(w, 404, map[string]string{"error": "not found"})
			return
		}
		f, e := os.Open(filepath.Join(r.root, id+".log"))
		if e != nil {
			writeJSON(w, 404, map[string]string{"error": "log unavailable"})
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.Copy(w, io.LimitReader(f, maxLog))
	}))
	return m
}
func run() error {
	policyPath := flag.String("policy", "policy.json", "operator-controlled policy")
	data := flag.String("data", "runner-data", "private state directory")
	addr := flag.String("listen", "127.0.0.1:8090", "loopback HTTP address")
	backend := flag.String("backend", "oci", "oci, trusted-local or leased-fixture (local synthetic testing only)")
	workerConfigPath := flag.String("worker-config", "", "operator worker allowlist, leased-fixture only")
	fixtureWorkers := flag.Bool("allow-fixture-workers", false, "explicitly enable local synthetic leased workers; not a security boundary")
	unsafe := flag.Bool("allow-trusted-local", false, "acknowledge local execution is NOT isolated")
	eventKeyFile := flag.String("event-key-file", "", "optional owner-only key for local signed-event candidate; default disabled")
	flag.Parse()
	if !strings.HasPrefix(*addr, "127.0.0.1:") {
		return errors.New("loopback listeners only; use an independently secured reverse proxy")
	}
	token := os.Getenv("SUKA_RUNNER_TOKEN")
	if len(token) < 32 {
		return errors.New("SUKA_RUNNER_TOKEN must have at least 32 characters")
	}
	if *backend == "trusted-local" && !*unsafe {
		return errors.New("trusted-local requires explicit --allow-trusted-local")
	}
	b, e := os.ReadFile(*policyPath)
	if e != nil {
		return e
	}
	var p Policy
	if e = strictDecode(b, &p); e != nil {
		return e
	}
	var eventKey []byte
	if *eventKeyFile != "" {
		eventKey, e = readEventKey(*eventKeyFile)
		if e != nil {
			return e
		}
	}
	var wc *WorkerConfig
	if *backend == "leased-fixture" {
		if !*fixtureWorkers || *workerConfigPath == "" {
			return errors.New("leased-fixture requires explicit --allow-fixture-workers and --worker-config")
		}
		config, err := loadWorkerConfig(*workerConfigPath, p)
		if err != nil {
			return err
		}
		for _, grant := range config.Workers {
			if grant.TokenDigest == tokenDigest(token) {
				return errors.New("controller and worker credentials must be distinct")
			}
		}
		wc = &config
	} else if *fixtureWorkers || *workerConfigPath != "" {
		return errors.New("worker config requires leased-fixture backend")
	}
	r, e := openRunnerConfigured(*data, p, *backend, wc)
	if e != nil {
		return e
	}
	defer r.close()
	s := &http.Server{Addr: *addr, Handler: r.handlerWithEvents(token, eventKey), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	ctx, c := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer c()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = s.Shutdown(shutdown)
	}()
	log.Printf("Suka Runner listening on %s (%s backend)", *addr, *backend)
	e = s.ListenAndServe()
	if e == http.ErrServerClosed {
		return nil
	}
	return e
}
func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "validate":
			os.Exit(runValidateCLI(os.Args[2:], os.Stdout, os.Stderr))
		case "verify-receipt":
			os.Exit(runVerifyReceiptCLI(os.Args[2:], os.Stdout, os.Stderr))
		case "report-checks":
			os.Exit(runReportChecksCLI(os.Args[2:], os.Stdout, os.Stderr))
		case "scan":
			os.Exit(runScanCLI(os.Args[2:], os.Stdout, os.Stderr))
		case "findings":
			os.Exit(runFindingsCLI(os.Args[2:], os.Stdout, os.Stderr))
		case "profile-digest":
			os.Exit(runProfileDigestCLI(os.Args[2:], os.Stdout, os.Stderr))
		case "worker":
			os.Exit(runWorkerCLI(os.Args[2:], os.Stdout, os.Stderr))
		}
	}
	if e := run(); e != nil {
		log.Fatal(e)
	}
}
