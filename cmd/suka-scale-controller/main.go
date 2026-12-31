// A bounded GitHub scale-set adapter. This process never runs workflow code.
// Its external provisioner must create and destroy an independently isolated VM.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/actions/scaleset"
	"github.com/actions/scaleset/listener"
)

type registration interface {
	GenerateJitRunnerConfig(context.Context, *scaleset.RunnerScaleSetJitRunnerSetting, int) (*scaleset.RunnerScaleSetJitRunnerConfig, error)
	RemoveRunner(context.Context, int64) error
}
type acquisition interface {
	AcquireJobs(context.Context, []int64) ([]int64, error)
}
type workerSpec struct {
	Name            string `json:"name"`
	JIT             string `json:"encoded_jit_config"`
	LifetimeSeconds int    `json:"lifetime_seconds"`
}
type provisioner interface {
	Run(context.Context, workerSpec) error
}

// A trusted driver uses stdin only for the JIT credential. Its output is discarded.
// The driver must own cleanup, including crash/host-loss cleanup via provider TTL.
type externalDriver struct{ path string }

func (d externalDriver) Run(ctx context.Context, s workerSpec) error {
	b, e := json.Marshal(s)
	if e != nil {
		return e
	}
	c := exec.CommandContext(ctx, d.path)
	c.Stdin = strings.NewReader(string(b))
	c.Stdout = io.Discard
	c.Stderr = io.Discard
	c.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	c.Cancel = func() error { return c.Process.Signal(syscall.SIGTERM) }
	c.WaitDelay = 30 * time.Second
	if e = c.Run(); e != nil {
		return errors.New("worker provisioner failed or did not confirm cleanup")
	}
	return nil
}

type scaler struct {
	reg                       registration
	acquire                   acquisition
	driver                    provisioner
	setID, capacity, lifetime int
	ctx                       context.Context
	wg                        sync.WaitGroup
	mu                        sync.Mutex
	running                   int
	failure                   bool
	desired                   int
}

func (s *scaler) count() (int, bool) { s.mu.Lock(); defer s.mu.Unlock(); return s.running, s.failure }
func (s *scaler) stopWithError()     { s.mu.Lock(); s.failure = true; s.mu.Unlock() }
func (s *scaler) Scale(ctx context.Context, m *scaleset.RunnerScaleSetMessage) error {
	if _, failed := s.count(); failed {
		return errors.New("provisioning failed; operator reconciliation required")
	}
	if m == nil {
		return nil
	}
	{
		if m.Statistics == nil {
			return errors.New("missing scale-set statistics")
		}
		assigned := m.Statistics.TotalAssignedJobs
		if assigned < 0 {
			return errors.New("invalid assigned job count")
		}
		// A scale set belongs only to the approved repository/group. Do not accept
		// more than configured capacity. Existing runners are never killed because
		// demand shrank; GitHub's official runner exits after one job.
		pending := max(0, s.capacity-assigned)
		ids := make([]int64, 0, pending)
		seen := map[int64]bool{}
		for _, job := range m.JobAvailableMessages {
			if len(ids) >= pending {
				break
			}
			if job != nil && job.RunnerRequestID > 0 && !seen[job.RunnerRequestID] {
				seen[job.RunnerRequestID] = true
				ids = append(ids, job.RunnerRequestID)
			}
		}
		if len(ids) > 0 {
			acquired, e := s.acquire.AcquireJobs(ctx, ids)
			if e != nil {
				return errors.New("job acquisition failed")
			}
			if len(acquired) > len(ids) {
				return errors.New("unexpected job acquisition count")
			}
			acknowledged := map[int64]bool{}
			for _, id := range acquired {
				if !seen[id] || acknowledged[id] {
					return errors.New("unexpected acquired job")
				}
				acknowledged[id] = true
			}
			assigned += len(acquired)
		}
		s.desired = min(s.capacity, assigned)
	}
	count, failed := s.count()
	if failed {
		return errors.New("provisioning failed; operator reconciliation required")
	}
	// At most the deficit measured once per fresh message; a fast-exiting
	// driver must not cause an unbounded spawn loop on stale statistics.
	for i := 0; i < s.desired-count; i++ {
		if _, failed := s.count(); failed {
			return errors.New("provisioning failed; operator reconciliation required")
		}
		if e := s.start(ctx); e != nil {
			return e
		}
	}
	return nil
}
func (s *scaler) start(ctx context.Context) error {
	var nonce [12]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return errors.New("worker name generation failed")
	}
	name := "suka-" + hex.EncodeToString(nonce[:])
	cfg, e := s.reg.GenerateJitRunnerConfig(ctx, &scaleset.RunnerScaleSetJitRunnerSetting{Name: name, WorkFolder: "_work"}, s.setID)
	if e != nil || cfg == nil || cfg.Runner == nil || cfg.Runner.ID <= 0 || cfg.EncodedJITConfig == "" {
		return errors.New("JIT registration failed")
	}
	s.mu.Lock()
	s.running++
	s.mu.Unlock()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		workerCtx, c := context.WithTimeout(s.ctx, time.Duration(s.lifetime)*time.Second)
		e := s.driver.Run(workerCtx, workerSpec{name, cfg.EncodedJITConfig, s.lifetime})
		c()
		// The driver must confirm worker destruction. Remove the GitHub registration
		// regardless, without exposing SDK errors or JIT credentials in logs.
		cleanup, done := context.WithTimeout(context.Background(), 15*time.Second)
		ce := s.reg.RemoveRunner(cleanup, int64(cfg.Runner.ID))
		done()
		// An ephemeral runner normally unregisters itself; a 404 is expected.
		if errors.Is(ce, scaleset.NotFoundError) || errors.Is(ce, scaleset.RunnerNotFoundError) {
			ce = nil
		}
		s.mu.Lock()
		s.running--
		if e != nil || ce != nil {
			s.failure = true
		}
		s.mu.Unlock()
	}()
	return nil
}
func validRepoURL(raw string) bool {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Host != "github.com" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" {
		return false
	}
	p := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(p) != 2 {
		return false
	}
	for _, x := range p {
		if x == "" || x == "." || x == ".." || strings.ContainsAny(x, " \t\n\r") {
			return false
		}
	}
	return true
}
func safeFile(path string) bool {
	st, e := os.Lstat(path)
	return e == nil && st.Mode().IsRegular() && st.Mode().Perm()&0077 == 0
}
func run() error {
	repo := flag.String("repository", "", "repository-scoped GitHub URL (https://github.com/owner/repo)")
	setID := flag.Int("scale-set-id", 0, "existing, operator-approved scale set ID")
	setName := flag.String("scale-set-name", "", "expected scale set name")
	clientID := flag.String("app-client-id", "", "GitHub App client ID")
	installation := flag.Int64("installation-id", 0, "GitHub App installation ID")
	keyPath := flag.String("app-key-file", "", "owner-only PEM file, never passed to workers")
	execute := flag.Bool("execute", false, "start provisioning; default is read-only connection probe")
	driver := flag.String("provisioner", "", "absolute path to independently qualified VM driver")
	cap := flag.Int("capacity", 1, "maximum concurrent ephemeral runners (1-4)")
	lifetime := flag.Int("lifetime-seconds", 1800, "maximum worker lifetime (60-3600)")
	flag.Parse()
	if !validRepoURL(*repo) || *setID <= 0 || *setName == "" || *clientID == "" || *installation <= 0 || !safeFile(*keyPath) || *cap < 1 || *cap > 4 || *lifetime < 60 || *lifetime > 3600 {
		return errors.New("invalid repository-scoped configuration or private key permissions")
	}
	if *execute && (!filepath.IsAbs(*driver) || os.Getuid() == 0) {
		return errors.New("execution requires a non-root controller and absolute path to an approved worker driver")
	}
	if *execute {
		st, e := os.Lstat(*driver)
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 || st.Mode().Perm()&0022 != 0 {
			return errors.New("invalid or writable provisioner")
		}
	}
	key, e := os.ReadFile(*keyPath)
	if e != nil {
		return errors.New("cannot read application key")
	}
	client, e := scaleset.NewClientWithGitHubApp(scaleset.ClientWithGitHubAppConfig{
		GitHubConfigURL: *repo, GitHubAppAuth: scaleset.GitHubAppAuth{ClientID: *clientID, InstallationID: *installation, PrivateKey: string(key)},
	})
	clear(key)
	if e != nil {
		return errors.New("invalid GitHub App configuration")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	probe, done := context.WithTimeout(ctx, 30*time.Second)
	remote, e := client.GetRunnerScaleSetByID(probe, *setID)
	done()
	if e != nil || remote == nil || remote.ID != *setID || remote.Name != *setName {
		return errors.New("could not verify existing scale set identity")
	}
	fmt.Println("Configured GitHub scale set verified")
	if !*execute {
		return nil
	}
	session, e := client.MessageSessionClient(ctx, *setID, "suka-scale-controller")
	if e != nil {
		return errors.New("could not open scale set session")
	}
	defer func() {
		clean, c := context.WithTimeout(context.Background(), 20*time.Second)
		defer c()
		if session.Close(clean) != nil {
			log.Print("session cleanup requires operator reconciliation")
		}
	}()
	l, e := listener.New(session, listener.Config{ScaleSetID: *setID, MaxRunners: *cap})
	if e != nil {
		return errors.New("could not configure listener")
	}
	s := &scaler{reg: client, acquire: session, driver: externalDriver{*driver}, setID: *setID, capacity: *cap, lifetime: *lifetime, ctx: ctx}
	e = l.Run(ctx, s)
	cancel()
	s.wg.Wait()
	if e != nil && !errors.Is(e, context.Canceled) {
		return errors.New("scale set listener stopped; inspect GitHub and provisioner state")
	}
	if _, failed := s.count(); failed {
		return errors.New("worker cleanup requires operator reconciliation")
	}
	return nil
}
func main() {
	if e := run(); e != nil {
		log.Fatal(e)
	}
}
