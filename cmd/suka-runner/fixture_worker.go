package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type workerClient struct {
	base, id, token string
	http            *http.Client
}

func newFixtureWorkerClient(raw, id, token string) (workerClient, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || !namePattern.MatchString(id) || !workerTokenPattern.MatchString(token) {
		return workerClient{}, errors.New("fixture worker requires loopback HTTP, explicit port and approved worker identity")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	return workerClient{strings.TrimRight(raw, "/"), id, token, &http.Client{Transport: tr, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}}, nil
}
func (c workerClient) call(ctx context.Context, op string, payload any, out any) (bool, error) {
	b, e := json.Marshal(payload)
	if e != nil {
		return false, e
	}
	q, e := http.NewRequestWithContext(ctx, "POST", c.base+"/v1/workers/"+c.id+"/"+op, bytes.NewReader(b))
	if e != nil {
		return false, e
	}
	q.Header.Set("Authorization", "Bearer "+c.token)
	q.Header.Set("Content-Type", "application/json")
	resp, e := c.http.Do(q)
	if e != nil {
		return false, errors.New("worker transport failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode == 204 && op == "claim" {
		return false, nil
	}
	if resp.StatusCode != 200 {
		return false, fmt.Errorf("worker %s refused (HTTP %d)", op, resp.StatusCode)
	}
	body, e := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if e != nil || len(body) > 65536 || strictDecode(body, out) != nil {
		return false, errors.New("invalid worker response")
	}
	return true, nil
}
func readWorkerToken(path string) (string, error) {
	s, e := os.Lstat(path)
	if e != nil || !s.Mode().IsRegular() || s.Mode().Perm()&0077 != 0 || s.Size() > 65 {
		return "", errors.New("worker token must be an owner-only regular file")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return "", errors.New("worker token unreadable")
	}
	token := strings.TrimSpace(string(b))
	if !workerTokenPattern.MatchString(token) {
		return "", errors.New("invalid worker token format")
	}
	return token, nil
}
func runFixtureWorker(ctx context.Context, c workerClient, p Policy, root string, once bool, out io.Writer) error {
	if e := validateFixturePolicy(p); e != nil {
		return e
	}
	var s WorkerSession
	if _, e := c.call(ctx, "register", workerRegistration{digest(p)}, &s); e != nil {
		return e
	}
	if !idPattern.MatchString(s.ID) {
		return errors.New("invalid worker session")
	}
	fmt.Fprintln(out, "fixture worker registered")
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var j Job
		claimed, e := c.call(ctx, "claim", workerClaim{s.ID}, &j)
		if e != nil {
			return e
		}
		if !claimed {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(500 * time.Millisecond):
				continue
			}
		}
		l := j.Lease
		if l == nil || l.Worker != c.id || l.Session != s.ID || !idPattern.MatchString(l.ID) || !idPattern.MatchString(j.ID) || j.Status != "running" || j.Backend != "leased-fixture" || j.PolicyDigest != digest(p) || j.RequestDigest != digest(j.Request) || admit(j.Request, p) != nil || !time.Now().Before(l.ExpiresAt) || l.Deadline.After(time.Now().Add(time.Duration(p.Profiles[j.Request.Profile].TimeoutSeconds)*time.Second+time.Second)) {
			return errors.New("worker refused invalid or expired lease")
		}
		jobCtx, cancel := context.WithDeadline(ctx, l.Deadline)
		pulse := workerPulse{s.ID, j.ID, l.ID}
		lost := make(chan error, 1)
		finished := make(chan struct{})
		heartDone := make(chan struct{})
		go func() {
			defer close(heartDone)
			tick := time.NewTicker(time.Second)
			defer tick.Stop()
			for {
				select {
				case <-finished:
					return
				case <-jobCtx.Done():
					return
				case <-tick.C:
					var update WorkerLease
					if _, e := c.call(jobCtx, "heartbeat", pulse, &update); e != nil {
						select {
						case <-finished:
							return
						default:
						}
						lost <- e
						cancel()
						return
					}
					if update.ID != l.ID || update.Worker != l.Worker || update.Session != l.Session || !update.Deadline.Equal(l.Deadline) || !time.Now().Before(update.ExpiresAt) {
						lost <- errors.New("invalid heartbeat lease")
						cancel()
						return
					}
				}
			}
		}()
		// Existing executor operates only on locally approved synthetic source.
		executor := Runner{root: root, policy: p, backend: "trusted-local", stop: cancel}
		result := executor.execute(jobCtx, j)
		close(finished)
		<-heartDone
		cancel()
		select {
		case <-lost:
			return errors.New("worker lost lease; job stopped; operator reconciliation required")
		default:
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var terminal Job
		if _, e := c.call(ctx, "complete", workerCompletion{s.ID, j.ID, l.ID, result.Status, result.LogDigest, result.LogTruncated}, &terminal); e != nil {
			return e
		}
		if terminal.ID != j.ID || terminal.Status != result.Status || !terminal.WorkerReported {
			return errors.New("invalid terminal result")
		}
		fmt.Fprintf(out, "fixture job %s: %s (worker-reported local evidence)\n", j.ID, terminal.Status)
		if once {
			return nil
		}
	}
}
func runFixtureWorkerCLI(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("worker start", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fixture := fs.Bool("fixture-only", false, "explicitly enable a trusted local synthetic-only worker; no independent CI acceptance")
	server := fs.String("server", "", "loopback controller URL")
	id := fs.String("worker-id", "", "approved identity")
	tokenFile := fs.String("token-file", "", "private token file")
	policyPath := fs.String("policy", "", "operator local fixture policy")
	data := fs.String("data", "", "private worker directory, outside fixture repositories")
	once := fs.Bool("once", false, "stop after one terminal fixture job")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return 2
	}
	if !*fixture {
		fmt.Fprintln(errOut, "worker start: independent CI not enabled; explicit --fixture-only required")
		return 1
	}
	if *data == "" || *policyPath == "" || *tokenFile == "" {
		fmt.Fprintln(errOut, "worker start: policy, data and private token file required")
		return 2
	}
	token, e := readWorkerToken(*tokenFile)
	if e != nil {
		fmt.Fprintln(errOut, e)
		return 1
	}
	client, e := newFixtureWorkerClient(*server, *id, token)
	if e != nil {
		fmt.Fprintln(errOut, e)
		return 1
	}
	b, e := os.ReadFile(*policyPath)
	var p Policy
	if e != nil || strictDecode(b, &p) != nil || validateFixturePolicy(p) != nil {
		fmt.Fprintln(errOut, "invalid local fixture policy")
		return 1
	}
	root, e := filepath.Abs(*data)
	if e != nil {
		fmt.Fprintln(errOut, e)
		return 1
	}
	for _, repo := range p.Repositories {
		for _, path := range []string{root, *tokenFile, *policyPath} {
			if ensureOutsideWorktree(path, repo.URL) != nil {
				fmt.Fprintln(errOut, "worker state, policy and credential must be outside fixture source")
				return 1
			}
		}
	}
	if e = os.MkdirAll(root, 0700); e != nil {
		fmt.Fprintln(errOut, e)
		return 1
	}
	st, e := os.Stat(root)
	if e != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		fmt.Fprintln(errOut, "worker data directory must be private")
		return 1
	}
	lock, e := os.OpenFile(filepath.Join(root, "worker.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		fmt.Fprintln(errOut, "cannot open worker lock")
		return 1
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		fmt.Fprintln(errOut, "worker state already in use")
		return 1
	}
	ctx, cancel := signalContext()
	defer cancel()
	if e = runFixtureWorker(ctx, client, p, root, *once, out); e != nil {
		fmt.Fprintln(errOut, e)
		return 1
	}
	return 0
}
