package main

import (
	"context"
	"errors"
	"github.com/actions/scaleset"
	"sync"
	"testing"
	"time"
)

type fakeAPI struct {
	mu                     sync.Mutex
	jit, removed, acquired int
}

func (f *fakeAPI) GenerateJitRunnerConfig(_ context.Context, s *scaleset.RunnerScaleSetJitRunnerSetting, _ int) (*scaleset.RunnerScaleSetJitRunnerConfig, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.jit++
	return &scaleset.RunnerScaleSetJitRunnerConfig{Runner: &scaleset.RunnerReference{ID: f.jit, Name: s.Name}, EncodedJITConfig: "synthetic-only"}, nil
}
func (f *fakeAPI) RemoveRunner(_ context.Context, _ int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removed++
	return nil
}
func (f *fakeAPI) AcquireJobs(_ context.Context, ids []int64) ([]int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.acquired += len(ids)
	return ids, nil
}

type mockDriver struct {
	started chan workerSpec
	release chan struct{}
	err     error
}

func (d mockDriver) Run(ctx context.Context, s workerSpec) error {
	d.started <- s
	select {
	case <-d.release:
		return d.err
	case <-ctx.Done():
		return ctx.Err()
	}
}
func TestScaleAcquiresAndBoundsWorkers(t *testing.T) {
	ctx, c := context.WithCancel(context.Background())
	defer c()
	api := &fakeAPI{}
	driver := mockDriver{make(chan workerSpec, 4), make(chan struct{}), nil}
	s := &scaler{reg: api, acquire: api, driver: driver, setID: 1, capacity: 2, lifetime: 60, ctx: ctx}
	msg := &scaleset.RunnerScaleSetMessage{Statistics: &scaleset.RunnerScaleSetStatistic{}, JobAvailableMessages: []*scaleset.JobAvailable{
		{JobMessageBase: scaleset.JobMessageBase{RunnerRequestID: 1}}, {JobMessageBase: scaleset.JobMessageBase{RunnerRequestID: 1}}, {JobMessageBase: scaleset.JobMessageBase{RunnerRequestID: 2}}, {JobMessageBase: scaleset.JobMessageBase{RunnerRequestID: 3}},
	}}
	if e := s.Scale(ctx, msg); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		select {
		case worker := <-driver.started:
			if worker.JIT != "synthetic-only" || worker.LifetimeSeconds != 60 {
				t.Fatal("incorrect worker contract")
			}
		case <-time.After(time.Second):
			t.Fatal("worker did not start")
		}
	}
	if e := s.Scale(ctx, nil); e != nil {
		t.Fatal(e)
	}
	if n, _ := s.count(); n != 2 {
		t.Fatalf("capacity mismatch %d", n)
	}
	close(driver.release)
	s.wg.Wait()
	if api.jit != 2 || api.acquired != 2 || api.removed != 2 {
		t.Fatalf("unexpected counts: %+v", api)
	}
}
func TestProviderFailureStopsFurtherAdmission(t *testing.T) {
	ctx, c := context.WithCancel(context.Background())
	defer c()
	api := &fakeAPI{}
	d := mockDriver{make(chan workerSpec, 1), make(chan struct{}), errors.New("driver failure")}
	s := &scaler{reg: api, acquire: api, driver: d, setID: 1, capacity: 1, lifetime: 60, ctx: ctx}
	if e := s.Scale(ctx, &scaleset.RunnerScaleSetMessage{Statistics: &scaleset.RunnerScaleSetStatistic{TotalAssignedJobs: 1}}); e != nil {
		t.Fatal(e)
	}
	close(d.release)
	s.wg.Wait()
	if e := s.Scale(ctx, nil); e == nil {
		t.Fatal("failure did not fence provisioning")
	}
}
func TestRepositoryScope(t *testing.T) {
	for _, v := range []string{"https://github.com/owner", "http://github.com/owner/repo", "https://github.com.evil.invalid/owner/repo", "https://a@github.com/owner/repo", "https://github.com/owner/repo?q=1"} {
		if validRepoURL(v) {
			t.Fatalf("invalid scope accepted: %s", v)
		}
	}
	if !validRepoURL("https://github.com/owner/repo") {
		t.Fatal("repo denied")
	}
}
