package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var workerTokenPattern = regexp.MustCompile("^[a-f0-9]{64}$")
var errWorkerDenied = errors.New("worker request denied")

type WorkerGrant struct {
	TokenDigest  string   `json:"token_digest"`
	Repositories []string `json:"repositories"`
	Profiles     []string `json:"profiles"`
}
type WorkerConfig struct {
	Schema       int                    `json:"schema"`
	LeaseSeconds int                    `json:"lease_seconds"`
	Workers      map[string]WorkerGrant `json:"workers"`
}
type WorkerSession struct {
	ID     string `json:"session"`
	Active string `json:"-"`
}
type WorkerLease struct {
	ID        string    `json:"id"`
	Worker    string    `json:"worker"`
	Session   string    `json:"session"`
	ExpiresAt time.Time `json:"expires_at"`
	Deadline  time.Time `json:"deadline"`
}
type workerRegistration struct {
	PolicyDigest string `json:"policy_digest"`
}
type workerClaim struct {
	Session string `json:"session"`
}
type workerPulse struct {
	Session string `json:"session"`
	JobID   string `json:"job_id"`
	LeaseID string `json:"lease_id"`
}
type workerCompletion struct {
	Session      string `json:"session"`
	JobID        string `json:"job_id"`
	LeaseID      string `json:"lease_id"`
	Status       string `json:"status"`
	LogDigest    string `json:"log_digest"`
	LogTruncated bool   `json:"log_truncated"`
}

func tokenDigest(token string) string {
	h := sha256.Sum256([]byte(token))
	return "sha256:" + hex.EncodeToString(h[:])
}
func validateFixturePolicy(p Policy) error {
	if e := validatePolicy(p, true); e != nil {
		return e
	}
	for _, repo := range p.Repositories {
		if !filepath.IsAbs(repo.URL) {
			return errors.New("leased fixture policy permits only operator-supplied local repository paths")
		}
	}
	return nil
}
func validateWorkerConfig(c WorkerConfig, p Policy) error {
	if c.Schema != 1 || c.LeaseSeconds < 5 || c.LeaseSeconds > 60 || len(c.Workers) < 1 || len(c.Workers) > 64 {
		return errors.New("invalid worker config")
	}
	seen := map[string]bool{}
	for id, g := range c.Workers {
		if !namePattern.MatchString(id) || !profileDigestPattern.MatchString(g.TokenDigest) || seen[g.TokenDigest] || len(g.Repositories) == 0 || len(g.Profiles) == 0 {
			return errors.New("invalid worker grant")
		}
		seen[g.TokenDigest] = true
		for _, name := range g.Repositories {
			if _, ok := p.Repositories[name]; !ok {
				return errors.New("worker grants unknown repository")
			}
		}
		for _, name := range g.Profiles {
			if _, ok := p.Profiles[name]; !ok {
				return errors.New("worker grants unknown profile")
			}
		}
	}
	return nil
}
func loadWorkerConfig(path string, p Policy) (WorkerConfig, error) {
	var c WorkerConfig
	s, e := os.Lstat(path)
	if e != nil || !s.Mode().IsRegular() || s.Mode().Perm()&0077 != 0 || s.Size() > 65536 {
		return c, errors.New("worker config must be a private regular file")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return c, e
	}
	if strictDecode(b, &c) != nil {
		return c, errors.New("invalid worker config JSON")
	}
	return c, validateWorkerConfig(c, p)
}
func containsName(xs []string, x string) bool {
	for _, s := range xs {
		if s == x {
			return true
		}
	}
	return false
}
func (r *Runner) workerGrant(id, auth string) (WorkerGrant, bool) {
	if r.workerConfig == nil {
		return WorkerGrant{}, false
	}
	g, ok := r.workerConfig.Workers[id]
	token, ok2 := strings.CutPrefix(auth, "Bearer ")
	if !ok || !ok2 || !workerTokenPattern.MatchString(token) {
		return WorkerGrant{}, false
	}
	return g, subtle.ConstantTimeCompare([]byte(g.TokenDigest), []byte(tokenDigest(token))) == 1
}
func (r *Runner) expireLeasesLocked(t time.Time) error {
	for _, j := range r.jobs {
		if j.Status == "running" && j.Lease != nil && (!t.Before(j.Lease.ExpiresAt) || !t.Before(j.Lease.Deadline)) {
			j.Status = "interrupted"
			j.Error = "worker lease expired; reconciliation required; not retried"
			j.Finished = &t
			if e := r.persist(j); e != nil {
				return e
			}
		}
	}
	return nil
}
func (r *Runner) reapLeases() {
	defer close(r.done)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-r.workerCtx.Done():
			return
		case t := <-tick.C:
			r.mu.Lock()
			e := r.expireLeasesLocked(t.UTC())
			r.mu.Unlock()
			if e != nil {
				r.stop()
				return
			}
		}
	}
}

// Registration replaces only idle sessions. A cancelled/interrupted lease with
// unconfirmed cleanup permanently fences that identity in this candidate.
func (r *Runner) registerWorker(id, pin string, t time.Time) (WorkerSession, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.workerCtx.Err() != nil || pin != digest(r.policy) {
		return WorkerSession{}, errWorkerDenied
	}
	if e := r.expireLeasesLocked(t); e != nil {
		return WorkerSession{}, e
	}
	for _, j := range r.jobs {
		if j.Lease != nil && j.Lease.Worker == id && (j.Status == "running" || ((j.Status == "interrupted" || j.Status == "cancelled") && !j.WorkerReported)) {
			return WorkerSession{}, errWorkerDenied
		}
	}
	session, e := randomHex(16)
	if e != nil {
		return WorkerSession{}, e
	}
	s := WorkerSession{ID: session}
	r.workers[id] = s
	return s, nil
}
func (r *Runner) claimWorker(id, session string, g WorkerGrant, t time.Time) (*Job, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.workerCtx.Err() != nil {
		return nil, errWorkerDenied
	}
	if e := r.expireLeasesLocked(t); e != nil {
		return nil, e
	}
	s, ok := r.workers[id]
	if !ok || s.ID != session || s.Active != "" {
		return nil, errWorkerDenied
	}
	var next *Job
	for _, j := range r.jobs {
		if j.Status != "queued" || !containsName(g.Repositories, j.Request.Repository) || !containsName(g.Profiles, j.Request.Profile) {
			continue
		}
		if next == nil || j.Created.Before(next.Created) || (j.Created.Equal(next.Created) && j.ID < next.ID) {
			v := j
			next = &v
		}
	}
	if next == nil {
		return nil, nil
	}
	if next.PolicyDigest != digest(r.policy) || admit(next.Request, r.policy) != nil {
		return nil, errWorkerDenied
	}
	lease, e := randomHex(16)
	if e != nil {
		return nil, e
	}
	deadline := t.Add(time.Duration(r.policy.Profiles[next.Request.Profile].TimeoutSeconds) * time.Second)
	expires := t.Add(time.Duration(r.workerConfig.LeaseSeconds) * time.Second)
	if deadline.Before(expires) {
		expires = deadline
	}
	next.Status = "running"
	next.Started = &t
	next.Lease = &WorkerLease{ID: lease, Worker: id, Session: session, ExpiresAt: expires, Deadline: deadline}
	if e = r.persist(*next); e != nil {
		return nil, e
	}
	s.Active = next.ID
	r.workers[id] = s
	return next, nil
}
func (r *Runner) activeLeaseLocked(id string, p workerPulse, t time.Time) (Job, error) {
	if r.workerCtx.Err() != nil {
		return Job{}, errWorkerDenied
	}
	if e := r.expireLeasesLocked(t); e != nil {
		return Job{}, e
	}
	s, ok := r.workers[id]
	j, exists := r.jobs[p.JobID]
	if !ok || !exists || s.ID != p.Session || s.Active != p.JobID || j.Status != "running" || j.Lease == nil || j.Lease.ID != p.LeaseID || j.Lease.Worker != id || j.Lease.Session != p.Session {
		return Job{}, errWorkerDenied
	}
	return j, nil
}
func (r *Runner) heartbeatWorker(id string, p workerPulse, t time.Time) (WorkerLease, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	j, e := r.activeLeaseLocked(id, p, t)
	if e != nil {
		return WorkerLease{}, e
	}
	// Copy the lease so failed persistence cannot update the old map entry.
	lease := *j.Lease
	lease.ExpiresAt = t.Add(time.Duration(r.workerConfig.LeaseSeconds) * time.Second)
	if lease.Deadline.Before(lease.ExpiresAt) {
		lease.ExpiresAt = lease.Deadline
	}
	j.Lease = &lease
	if e = r.persist(j); e != nil {
		return WorkerLease{}, e
	}
	return lease, nil
}
func (r *Runner) completeWorker(id string, c workerCompletion, t time.Time) (Job, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	j, e := r.activeLeaseLocked(id, workerPulse{c.Session, c.JobID, c.LeaseID}, t)
	if e != nil {
		return Job{}, e
	}
	switch c.Status {
	case "succeeded", "failed", "timed_out", "cancelled":
	default:
		return Job{}, errWorkerDenied
	}
	if (c.Status == "succeeded" || c.LogDigest != "") && !profileDigestPattern.MatchString(c.LogDigest) {
		return Job{}, errWorkerDenied
	}
	j.Status = c.Status
	j.Finished = &t
	j.WorkerReported = true
	j.LogDigest = c.LogDigest
	j.LogTruncated = c.LogTruncated
	if c.Status != "succeeded" {
		j.Error = "fixture worker reported " + c.Status
	}
	if e = r.persist(j); e != nil {
		return Job{}, e
	}
	s := r.workers[id]
	s.Active = ""
	r.workers[id] = s
	return j, nil
}
func workerBody(w http.ResponseWriter, q *http.Request, out any) bool {
	b, e := io.ReadAll(http.MaxBytesReader(w, q.Body, 4096))
	return e == nil && strictDecode(b, out) == nil
}
func (r *Runner) registerWorkerRoutes(m *http.ServeMux) {
	if r.workerConfig == nil {
		return
	}
	protect := func(h func(http.ResponseWriter, *http.Request, WorkerGrant, string)) http.HandlerFunc {
		return func(w http.ResponseWriter, q *http.Request) {
			id := q.PathValue("id")
			g, ok := r.workerGrant(id, q.Header.Get("Authorization"))
			if !ok {
				writeJSON(w, 401, map[string]string{"error": "worker unauthorized"})
				return
			}
			h(w, q, g, id)
		}
	}
	reject := func(w http.ResponseWriter) { writeJSON(w, 409, map[string]string{"error": "worker request refused"}) }
	m.HandleFunc("POST /v1/workers/{id}/register", protect(func(w http.ResponseWriter, q *http.Request, _ WorkerGrant, id string) {
		var b workerRegistration
		if !workerBody(w, q, &b) {
			reject(w)
			return
		}
		s, e := r.registerWorker(id, b.PolicyDigest, time.Now().UTC())
		if e != nil {
			reject(w)
			return
		}
		writeJSON(w, 200, s)
	}))
	m.HandleFunc("POST /v1/workers/{id}/claim", protect(func(w http.ResponseWriter, q *http.Request, g WorkerGrant, id string) {
		var b workerClaim
		if !workerBody(w, q, &b) {
			reject(w)
			return
		}
		j, e := r.claimWorker(id, b.Session, g, time.Now().UTC())
		if e != nil {
			reject(w)
			return
		}
		if j == nil {
			w.WriteHeader(204)
			return
		}
		writeJSON(w, 200, j)
	}))
	m.HandleFunc("POST /v1/workers/{id}/heartbeat", protect(func(w http.ResponseWriter, q *http.Request, _ WorkerGrant, id string) {
		var b workerPulse
		if !workerBody(w, q, &b) {
			reject(w)
			return
		}
		l, e := r.heartbeatWorker(id, b, time.Now().UTC())
		if e != nil {
			reject(w)
			return
		}
		writeJSON(w, 200, l)
	}))
	m.HandleFunc("POST /v1/workers/{id}/complete", protect(func(w http.ResponseWriter, q *http.Request, _ WorkerGrant, id string) {
		var b workerCompletion
		if !workerBody(w, q, &b) {
			reject(w)
			return
		}
		j, e := r.completeWorker(id, b, time.Now().UTC())
		if e != nil {
			reject(w)
			return
		}
		writeJSON(w, 200, j)
	}))
}
