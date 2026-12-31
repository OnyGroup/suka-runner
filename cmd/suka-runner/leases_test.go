package main

import (
	"context"
	"io"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func fixtureWorkers(p Policy) WorkerConfig {
	return WorkerConfig{1, 5, map[string]WorkerGrant{
		"worker-a": {tokenDigest(strings.Repeat("a", 64)), []string{"test/repo"}, []string{"unit"}},
		"worker-b": {tokenDigest(strings.Repeat("b", 64)), []string{"test/repo"}, []string{"unit"}},
	}}
}
func TestWorkerLeaseAdmissionIsolationExpiryAndRecovery(t *testing.T) {
	p, req := fixture(t)
	cfg := fixtureWorkers(p)
	root := t.TempDir()
	r, e := openRunnerConfigured(root, p, "leased-fixture", &cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if r != nil {
			r.close()
		}
	}()
	now := time.Now().UTC()
	if _, ok := r.workerGrant("worker-a", "Bearer "+strings.Repeat("b", 64)); ok {
		t.Fatal("cross-worker token accepted")
	}
	if _, e := r.registerWorker("worker-a", "incorrect", now); e == nil {
		t.Fatal("wrong policy accepted")
	}
	if _, e := r.claimWorker("worker-a", "unregistered", cfg.Workers["worker-a"], now); e == nil {
		t.Fatal("unregistered worker accepted")
	}
	a, e := r.registerWorker("worker-a", digest(p), now)
	if e != nil {
		t.Fatal(e)
	}
	b, e := r.registerWorker("worker-b", digest(p), now)
	if e != nil {
		t.Fatal(e)
	}
	j1, e := r.submit(req, "first")
	if e != nil {
		t.Fatal(e)
	}
	j2, e := r.submit(req, "second")
	if e != nil {
		t.Fatal(e)
	}
	denied := req
	denied.Profile = "slow"
	j3, e := r.submit(denied, "third")
	if e != nil {
		t.Fatal(e)
	}
	x, e := r.claimWorker("worker-a", a.ID, cfg.Workers["worker-a"], now)
	if e != nil || x == nil || x.ID != j1.ID {
		t.Fatalf("first FIFO claim: %v", e)
	}
	y, e := r.claimWorker("worker-b", b.ID, cfg.Workers["worker-b"], now)
	if e != nil || y == nil || y.ID != j2.ID || x.ID == y.ID {
		t.Fatalf("second claim: %v", e)
	}
	if _, e = r.claimWorker("worker-a", a.ID, cfg.Workers["worker-a"], now); e == nil {
		t.Fatal("second concurrent lease accepted")
	}
	if _, e = r.registerWorker("worker-a", digest(p), now); e == nil {
		t.Fatal("active worker re-registered")
	}
	if _, e = r.heartbeatWorker("worker-b", workerPulse{b.ID, x.ID, x.Lease.ID}, now); e == nil {
		t.Fatal("cross-worker renewal accepted")
	}
	if _, e = r.completeWorker("worker-b", workerCompletion{b.ID, x.ID, x.Lease.ID, "succeeded", "sha256:" + strings.Repeat("a", 64), false}, now); e == nil {
		t.Fatal("cross-worker completion accepted")
	}
	if _, e = r.heartbeatWorker("worker-a", workerPulse{a.ID, x.ID, x.Lease.ID}, now.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	if _, e = r.completeWorker("worker-b", workerCompletion{b.ID, y.ID, y.Lease.ID, "succeeded", "sha256:" + strings.Repeat("a", 64), false}, now.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	if j, e := r.claimWorker("worker-b", b.ID, cfg.Workers["worker-b"], now.Add(time.Second)); e != nil || j != nil {
		t.Fatal("disallowed profile claimed")
	}
	later := now.Add(7 * time.Second)
	r.mu.Lock()
	e = r.expireLeasesLocked(later)
	r.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	expired, _ := r.get(x.ID)
	if expired.Status != "interrupted" {
		t.Fatalf("lease not interrupted: %s", expired.Status)
	}
	if _, e = r.completeWorker("worker-a", workerCompletion{a.ID, x.ID, x.Lease.ID, "succeeded", "sha256:" + strings.Repeat("a", 64), false}, later); e == nil {
		t.Fatal("expired completion accepted")
	}
	if _, e = r.registerWorker("worker-a", digest(p), later); e == nil {
		t.Fatal("unreconciled worker registered")
	}
	r.close()
	r = nil
	r, e = openRunnerConfigured(root, p, "leased-fixture", &cfg)
	if e != nil {
		t.Fatal(e)
	}
	expired, _ = r.get(x.ID)
	waiting, _ := r.get(j3.ID)
	if expired.Status != "interrupted" || waiting.Status != "queued" {
		t.Fatal("durability or no-retry invariant failed")
	}
	if _, e = r.registerWorker("worker-a", digest(p), later); e == nil {
		t.Fatal("fence lost after restart")
	}
}
func TestTwoFixtureWorkersExecuteIndependentJobs(t *testing.T) {
	p, req := fixture(t)
	cfg := fixtureWorkers(p)
	r, e := openRunnerConfigured(t.TempDir(), p, "leased-fixture", &cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer r.close()
	srv := httptest.NewServer(r.handler("admin-fixture"))
	defer srv.Close()
	j1, e := r.submit(req, "one")
	if e != nil {
		t.Fatal(e)
	}
	j2, e := r.submit(req, "two")
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i, id := range []string{"worker-a", "worker-b"} {
		token := strings.Repeat(string(rune('a'+i)), 64)
		c, e := newFixtureWorkerClient(srv.URL, id, token)
		if e != nil {
			t.Fatal(e)
		}
		root := t.TempDir()
		wg.Add(1)
		go func() { defer wg.Done(); errs <- runFixtureWorker(ctx, c, p, root, true, io.Discard) }()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	a, _ := r.get(j1.ID)
	b, _ := r.get(j2.ID)
	if a.Status != "succeeded" || b.Status != "succeeded" || !a.WorkerReported || !b.WorkerReported || a.Lease == nil || b.Lease == nil || a.Lease.Worker == b.Lease.Worker {
		t.Fatalf("jobs not distributed: %s %s", a.Status, b.Status)
	}
}

func TestLeaseCancelAndRestartFence(t *testing.T) {
	p, req := fixture(t)
	cfg := fixtureWorkers(p)
	root := t.TempDir()
	r, err := openRunnerConfigured(root, p, "leased-fixture", &cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if r != nil {
			r.close()
		}
	}()
	now := time.Now().UTC()
	for _, id := range []string{"worker-a", "worker-b"} {
		s, err := r.registerWorker(id, digest(p), now)
		if err != nil {
			t.Fatal(err)
		}
		_, err = r.submit(req, id)
		if err != nil {
			t.Fatal(err)
		}
		j, err := r.claimWorker(id, s.ID, cfg.Workers[id], now)
		if err != nil || j == nil {
			t.Fatalf("claim: %v", err)
		}
		if id == "worker-a" {
			got, err := r.cancelJob(j.ID)
			if err != nil || got.Status != "cancelled" {
				t.Fatalf("cancel: %v", err)
			}
			if _, err = r.heartbeatWorker(id, workerPulse{s.ID, j.ID, j.Lease.ID}, now); err == nil {
				t.Fatal("cancelled lease renewed")
			}
		}
	}
	r.close()
	r = nil
	r, err = openRunnerConfigured(root, p, "leased-fixture", &cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"worker-a", "worker-b"} {
		if _, err := r.registerWorker(id, digest(p), now); err == nil {
			t.Fatal("unreconciled identity registered after restart")
		}
	}
	for _, j := range r.jobs {
		if j.Lease.Worker == "worker-a" && j.Status != "cancelled" || j.Lease.Worker == "worker-b" && j.Status != "interrupted" {
			t.Fatal("incorrect recovered status")
		}
	}
}
