package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	runnerVersion      = "0.5.0"
	localReceiptSchema = 1
	defaultGateLimit   = 3600
	maxGateTimeout     = 14400
	maxGateLog         = 4 << 20
)

var (
	gateIDPattern     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	envNamePattern    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	githubRemotePat   = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$`)
	sshGithubRemote   = regexp.MustCompile(`^git@github\.com:([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?$`)
	sensitiveEnvValue = regexp.MustCompile(`(?i)(token|secret|password|passwd|credential|api[_-]?key|private[_-]?key|access[_-]?key|session[_-]?key|^aws_|^github_|^gh_|^git_)`)
)

type LocalGate struct {
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	Command        []string `json:"command"`
	Builtin        string   `json:"builtin,omitempty"`
	Workdir        string   `json:"workdir,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
	AllowEnv       []string `json:"allow_env,omitempty"`
}

type LocalProfile struct {
	Description    string      `json:"description,omitempty"`
	TimeoutSeconds int         `json:"timeout_seconds,omitempty"`
	Gates          []LocalGate `json:"gates"`
}

type LocalProfileFile struct {
	Schema     int                     `json:"schema"`
	Repository string                  `json:"repository,omitempty"`
	Profiles   map[string]LocalProfile `json:"profiles"`
}

type WorktreeReceipt struct {
	Path           string `json:"path"`
	Branch         string `json:"branch"`
	Commit         string `json:"commit"`
	Dirty          bool   `json:"dirty"`
	StatusDigest   string `json:"status_digest"`
	DiffDigest     string `json:"diff_digest"`
	WorktreeDigest string `json:"worktree_digest"`
}

type GateResult struct {
	ID           string    `json:"id"`
	Title        string    `json:"title"`
	Command      []string  `json:"command"`
	Builtin      string    `json:"builtin,omitempty"`
	Status       string    `json:"status"`
	ExitCode     int       `json:"exit_code"`
	Error        string    `json:"error,omitempty"`
	StartedAt    time.Time `json:"started_at"`
	FinishedAt   time.Time `json:"finished_at"`
	DurationMs   int64     `json:"duration_ms"`
	LogFile      string    `json:"log_file"`
	LogDigest    string    `json:"log_digest"`
	LogBytes     int       `json:"log_bytes"`
	LogTruncated bool      `json:"log_truncated"`
}

type LocalReceipt struct {
	Schema            int               `json:"schema"`
	ReceiptID         string            `json:"receipt_id"`
	CreatedAt         time.Time         `json:"created_at"`
	RunnerVersion     string            `json:"runner_version"`
	ExecutionMode     string            `json:"execution_mode"`
	Authority         string            `json:"authority"`
	IndependentCI     bool              `json:"independent_ci"`
	Repository        string            `json:"repository,omitempty"`
	RepositoryMatched bool              `json:"repository_matched"`
	Agent             string            `json:"agent"`
	Profile           string            `json:"profile"`
	ProfileDigest     string            `json:"profile_digest"`
	Worktree          WorktreeReceipt   `json:"worktree"`
	Environment       map[string]string `json:"environment"`
	Gates             []GateResult      `json:"gates"`
	Result            string            `json:"result"`
	Passed            int               `json:"passed"`
	Failed            int               `json:"failed"`
	DurationMs        int64             `json:"duration_ms"`
	Failure           string            `json:"failure,omitempty"`
	Digest            string            `json:"digest"`
}

type ValidateOptions struct {
	Workspace    string
	ProfileName  string
	ProfileFile  string
	Agent        string
	ReceiptDir   string
	RequireClean bool
	Out          io.Writer
	Env          []string
}

func validateLocalProfileFile(f LocalProfileFile) error {
	if f.Schema != 1 || len(f.Profiles) == 0 {
		return errors.New("invalid local profile file")
	}
	if f.Repository != "" && !repoPattern.MatchString(f.Repository) {
		return errors.New("invalid repository in profile")
	}
	for name, p := range f.Profiles {
		if !namePattern.MatchString(name) || len(p.Gates) == 0 || len(p.Gates) > 64 {
			return errors.New("invalid local profile")
		}
		if p.TimeoutSeconds < 0 || p.TimeoutSeconds > maxGateTimeout {
			return errors.New("invalid profile timeout")
		}
		seen := map[string]bool{}
		for _, g := range p.Gates {
			if !gateIDPattern.MatchString(g.ID) || seen[g.ID] || strings.TrimSpace(g.Title) == "" || len(g.Title) > 160 {
				return errors.New("invalid gate identity")
			}
			seen[g.ID] = true
			hasCommand := len(g.Command) > 0
			hasBuiltin := g.Builtin != ""
			if hasCommand == hasBuiltin {
				return errors.New("gate must declare exactly one of command or builtin")
			}
			if hasBuiltin {
				if g.Builtin != "secret-scan" {
					return errors.New("unsupported builtin gate")
				}
				if g.Workdir != "" || len(g.AllowEnv) > 0 {
					return errors.New("builtin gate does not accept workdir or allow_env")
				}
			} else {
				if len(g.Command) > 64 || g.Command[0] == "" {
					return errors.New("invalid gate command")
				}
				for _, arg := range g.Command {
					if strings.ContainsRune(arg, 0) || len(arg) > 16384 {
						return errors.New("invalid gate command argument")
					}
				}
				if g.Workdir != "" {
					if filepath.IsAbs(g.Workdir) {
						return errors.New("gate workdir must be relative")
					}
					clean := filepath.Clean(g.Workdir)
					if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
						return errors.New("gate workdir escapes workspace")
					}
				}
				for _, n := range g.AllowEnv {
					if !envNamePattern.MatchString(n) {
						return errors.New("invalid allow_env name")
					}
				}
			}
			if g.TimeoutSeconds < 0 || g.TimeoutSeconds > maxGateTimeout {
				return errors.New("invalid gate timeout")
			}
		}
	}
	return nil
}

func loadLocalProfile(path, profileName, detectedRepo string) (LocalProfile, string, string, error) {
	f, e := os.Open(path)
	if e != nil {
		return LocalProfile{}, "", "", e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if e != nil {
		return LocalProfile{}, "", "", e
	}
	if len(b) > 1<<20 {
		return LocalProfile{}, "", "", errors.New("profile file too large")
	}
	var pf LocalProfileFile
	if e = strictDecode(b, &pf); e != nil {
		return LocalProfile{}, "", "", fmt.Errorf("invalid profile file: %w", e)
	}
	if e = validateLocalProfileFile(pf); e != nil {
		return LocalProfile{}, "", "", e
	}
	p, ok := pf.Profiles[profileName]
	if !ok {
		return LocalProfile{}, "", "", fmt.Errorf("profile %q not declared", profileName)
	}
	if pf.Repository != "" {
		if detectedRepo != "" && !strings.EqualFold(pf.Repository, detectedRepo) {
			return LocalProfile{}, "", "", fmt.Errorf("profile repository %q does not match worktree origin %q", pf.Repository, detectedRepo)
		}
	}
	repo := pf.Repository
	if repo == "" {
		repo = detectedRepo
	}
	return p, repo, digest(p), nil
}

func gitLocalEnv() []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0",
		"LANG=C",
	}
}

func gitOutput(ctx context.Context, dir string, args ...string) (string, error) {
	base := []string{"git", "-C", dir, "-c", "core.hooksPath=/dev/null", "-c", "protocol.ext.allow=never", "-c", "protocol.file.allow=never"}
	c := exec.CommandContext(ctx, base[0], append(base[1:], args...)...)
	c.Env = gitLocalEnv()
	var out, errb strings.Builder
	c.Stdout = &out
	c.Stderr = &errb
	if e := c.Run(); e != nil {
		msg := strings.TrimSpace(errb.String())
		if msg != "" {
			return "", fmt.Errorf("git %s: %s", strings.Join(args, " "), msg)
		}
		return "", e
	}
	return strings.TrimSpace(out.String()), nil
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}

func sanitizeRepository(remote string) string {
	remote = strings.TrimSpace(remote)
	if m := githubRemotePat.FindStringSubmatch(remote); len(m) == 2 {
		return m[1]
	}
	if m := sshGithubRemote.FindStringSubmatch(remote); len(m) == 2 {
		return m[1]
	}
	return ""
}

func inspectWorktree(ctx context.Context, workspace string) (WorktreeReceipt, string, error) {
	abs, e := filepath.Abs(workspace)
	if e != nil {
		return WorktreeReceipt{}, "", e
	}
	if st, e := os.Stat(abs); e != nil {
		return WorktreeReceipt{}, "", e
	} else if !st.IsDir() {
		return WorktreeReceipt{}, "", errors.New("workspace is not a directory")
	}
	inside, e := gitOutput(ctx, abs, "rev-parse", "--is-inside-work-tree")
	if e != nil || inside != "true" {
		return WorktreeReceipt{}, "", errors.New("workspace is not a Git worktree")
	}
	root, e := gitOutput(ctx, abs, "rev-parse", "--show-toplevel")
	if e != nil || root == "" {
		return WorktreeReceipt{}, "", errors.New("could not resolve worktree root")
	}
	commit, e := gitOutput(ctx, root, "rev-parse", "--verify", "HEAD")
	if e != nil || !shaPattern.MatchString(commit) {
		return WorktreeReceipt{}, "", errors.New("worktree has no resolvable HEAD commit")
	}
	branch, e := gitOutput(ctx, root, "symbolic-ref", "--quiet", "--short", "HEAD")
	if e != nil || branch == "" {
		branch = "(detached)"
	}
	status, e := gitOutput(ctx, root, "status", "--porcelain=v1", "--untracked-files=all")
	if e != nil {
		return WorktreeReceipt{}, "", e
	}
	diff, e := gitOutput(ctx, root, "diff", "HEAD", "--binary")
	if e != nil {
		return WorktreeReceipt{}, "", e
	}
	statusDigest := sha256Hex([]byte(status))
	diffDigest := sha256Hex([]byte(diff))
	wtDigest := sha256Hex([]byte(commit + "\n" + diffDigest + "\n" + statusDigest))
	remote, _ := gitOutput(ctx, root, "remote", "get-url", "origin")
	repo := sanitizeRepository(remote)
	return WorktreeReceipt{
		Path:           root,
		Branch:         branch,
		Commit:         commit,
		Dirty:          status != "",
		StatusDigest:   statusDigest,
		DiffDigest:     diffDigest,
		WorktreeDigest: wtDigest,
	}, repo, nil
}

func findProfileFile(root, explicit, repo string) (string, error) {
	if explicit != "" {
		return filepath.Abs(explicit)
	}
	if v := os.Getenv("SUKA_RUNNER_PROFILE_FILE"); v != "" {
		return filepath.Abs(v)
	}
	candidates := []string{filepath.Join(root, ".suka", "runner.json")}
	var dirs []string
	if v := os.Getenv("SUKA_RUNNER_PROFILE_DIR"); v != "" {
		dirs = append(dirs, v)
	}
	if v := os.Getenv("XDG_CONFIG_HOME"); v != "" {
		dirs = append(dirs, filepath.Join(v, "suka-runner", "profiles"))
	} else if home, e := os.UserHomeDir(); e == nil {
		dirs = append(dirs, filepath.Join(home, ".config", "suka-runner", "profiles"))
	}
	name := repo
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	if name != "" {
		for _, d := range dirs {
			candidates = append(candidates, filepath.Join(d, name+".json"))
		}
	}
	for _, c := range candidates {
		if st, e := os.Stat(c); e == nil && st.Mode().IsRegular() {
			return c, nil
		}
	}
	return "", errors.New("no execution profile found: pass --profile-file or set SUKA_RUNNER_PROFILE_FILE")
}

type gateLog struct {
	mu        sync.Mutex
	f         *os.File
	limit     int
	written   int
	truncated bool
}

func (w *gateLog) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(p)
	allow := w.limit - w.written
	if allow < n {
		w.truncated = true
	}
	if allow > n {
		allow = n
	}
	if allow > 0 {
		m, e := w.f.Write(p[:allow])
		w.written += m
		if e != nil {
			return m, e
		}
	}
	return n, nil
}

func isSensitiveEnv(name string) bool {
	return sensitiveEnvValue.MatchString(name)
}

func localGateEnv(allow []string) []string {
	allowed := map[string]bool{}
	for _, n := range allow {
		allowed[n] = true
	}
	essential := map[string]bool{"PATH": true, "HOME": true, "USER": true, "LOGNAME": true, "TMPDIR": true, "LANG": true, "LC_ALL": true, "TERM": true, "SHELL": true}
	out := []string{}
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			continue
		}
		if len(allowed) > 0 && !allowed[k] && !essential[k] {
			continue
		}
		if isSensitiveEnv(k) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func executeGate(parent context.Context, root string, gate LocalGate, timeout time.Duration, logPath string, env []string) GateResult {
	res := GateResult{
		ID:        gate.ID,
		Title:     gate.Title,
		Command:   gate.Command,
		Builtin:   gate.Builtin,
		Status:    "failed",
		ExitCode:  -1,
		StartedAt: time.Now().UTC(),
		LogFile:   filepath.ToSlash(filepath.Join("logs", gate.ID+".log")),
	}
	f, e := os.OpenFile(logPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if e != nil {
		res.Error = "log creation failed"
		res.FinishedAt = time.Now().UTC()
		return res
	}
	w := &gateLog{f: f, limit: maxGateLog}
	ctx, cancel := context.WithTimeout(parent, timeout)
	var err error
	if gate.Builtin != "" {
		err = runBuiltinGate(ctx, root, gate.Builtin, w)
	} else {
		dir := root
		if gate.Workdir != "" {
			dir = filepath.Join(root, gate.Workdir)
		}
		err = command(ctx, dir, env, w, gate.Command...)
	}
	timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded)
	cancelled := errors.Is(ctx.Err(), context.Canceled)
	cancel()
	switch {
	case timedOut:
		res.Status = "timed_out"
		res.Error = "gate deadline exceeded"
	case cancelled:
		res.Status = "cancelled"
		res.Error = "validation cancelled"
	case err != nil:
		res.Status = "failed"
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			res.ExitCode = ee.ExitCode()
			res.Error = fmt.Sprintf("gate exited with status %d", res.ExitCode)
		} else if errors.Is(err, exec.ErrNotFound) {
			res.Error = "gate executable not found"
		} else if errors.Is(err, errScanFindings) {
			res.ExitCode = 1
			res.Error = errScanFindings.Error()
		} else if gate.Builtin != "" {
			res.ExitCode = 1
			res.Error = "baseline security scan failed"
		} else {
			res.Error = "gate could not be executed"
		}
	default:
		res.Status = "passed"
		res.ExitCode = 0
	}
	_ = f.Sync()
	_ = f.Close()
	if b, e := os.ReadFile(logPath); e == nil {
		res.LogDigest = sha256Hex(b)
		res.LogBytes = len(b)
		res.LogTruncated = w.truncated
	} else {
		res.Error = "log receipt failed"
		if res.Status == "passed" {
			res.Status = "failed"
		}
	}
	res.FinishedAt = time.Now().UTC()
	res.DurationMs = res.FinishedAt.Sub(res.StartedAt).Milliseconds()
	return res
}

func versionCommand(name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	c.Env = os.Environ()
	b, e := c.Output()
	if e != nil {
		return ""
	}
	v := strings.TrimSpace(strings.SplitN(string(b), "\n", 2)[0])
	if len(v) > 120 {
		v = v[:120]
	}
	return v
}

func localEnvironment() map[string]string {
	env := map[string]string{
		"os":     runtime.GOOS,
		"arch":   runtime.GOARCH,
		"go":     runtime.Version(),
		"runner": runnerVersion,
	}
	for k, v := range map[string][]string{
		"git":     {"git", "--version"},
		"node":    {"node", "--version"},
		"pnpm":    {"pnpm", "--version"},
		"python3": {"python3", "--version"},
	} {
		if out := versionCommand(v[0], v[1:]...); out != "" {
			env[k] = out
		}
	}
	return env
}

func receiptDigest(r LocalReceipt) string {
	r.Digest = ""
	b, _ := json.Marshal(r)
	return sha256Hex(b)
}

func defaultReceiptDir() string {
	if v := os.Getenv("XDG_STATE_HOME"); v != "" {
		return filepath.Join(v, "suka-runner", "receipts")
	}
	if home, e := os.UserHomeDir(); e == nil {
		return filepath.Join(home, ".local", "state", "suka-runner", "receipts")
	}
	return filepath.Join(os.TempDir(), "suka-runner-receipts")
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		return "", e
	}
	return hex.EncodeToString(b), nil
}

func effectiveGateTimeout(p LocalProfile, g LocalGate) time.Duration {
	s := g.TimeoutSeconds
	if s == 0 {
		s = p.TimeoutSeconds
	}
	if s == 0 {
		s = defaultGateLimit
	}
	return time.Duration(s) * time.Second
}

func validateLocal(ctx context.Context, opts ValidateOptions) (LocalReceipt, error) {
	if opts.ProfileName == "" {
		opts.ProfileName = "review"
	}
	if !namePattern.MatchString(opts.ProfileName) {
		return LocalReceipt{}, errors.New("invalid profile name")
	}
	wt, detectedRepo, e := inspectWorktree(ctx, opts.Workspace)
	if e != nil {
		return LocalReceipt{}, e
	}
	if opts.RequireClean && wt.Dirty {
		return LocalReceipt{}, errors.New("worktree is dirty and --require-clean was requested")
	}
	profilePath, e := findProfileFile(wt.Path, opts.ProfileFile, detectedRepo)
	if e != nil {
		return LocalReceipt{}, e
	}
	p, repo, profileDigest, e := loadLocalProfile(profilePath, opts.ProfileName, detectedRepo)
	if e != nil {
		return LocalReceipt{}, e
	}
	receiptDir := opts.ReceiptDir
	if receiptDir == "" {
		receiptDir = defaultReceiptDir()
	}
	receiptDir, e = filepath.Abs(receiptDir)
	if e != nil {
		return LocalReceipt{}, e
	}
	if e = os.MkdirAll(receiptDir, 0700); e != nil {
		return LocalReceipt{}, e
	}
	id, e := randomHex(16)
	if e != nil {
		return LocalReceipt{}, e
	}
	short := wt.Commit
	if len(short) > 8 {
		short = short[:8]
	}
	runDir := filepath.Join(receiptDir, time.Now().UTC().Format("20060102T150405Z")+"-"+short+"-"+opts.ProfileName+"-"+id[:8])
	if e = os.Mkdir(runDir, 0700); e != nil {
		return LocalReceipt{}, e
	}
	logDir := filepath.Join(runDir, "logs")
	if e = os.Mkdir(logDir, 0700); e != nil {
		return LocalReceipt{}, e
	}
	agent := opts.Agent
	if agent == "" {
		agent = "local-operator"
	}
	receipt := LocalReceipt{
		Schema:            localReceiptSchema,
		ReceiptID:         id,
		CreatedAt:         time.Now().UTC(),
		RunnerVersion:     runnerVersion,
		ExecutionMode:     "local-worktree",
		Authority:         "local-developer-evidence",
		IndependentCI:     false,
		Repository:        repo,
		RepositoryMatched: detectedRepo != "" && repo != "" && strings.EqualFold(repo, detectedRepo),
		Agent:             agent,
		Profile:           opts.ProfileName,
		ProfileDigest:     profileDigest,
		Worktree:          wt,
		Environment:       localEnvironment(),
		Gates:             make([]GateResult, 0, len(p.Gates)),
	}
	started := time.Now()
	out := opts.Out
	if out == nil {
		out = io.Discard
	}
	fmt.Fprintf(out, "SUKA RUNNER — local worktree validation\n")
	fmt.Fprintf(out, "Repository: %s\n", repo)
	fmt.Fprintf(out, "Agent: %s\n", agent)
	fmt.Fprintf(out, "Profile: %s\n", opts.ProfileName)
	fmt.Fprintf(out, "Worktree: %s [%s]\n", wt.Path, wt.Branch)
	state := "clean"
	if wt.Dirty {
		state = "dirty"
	}
	fmt.Fprintf(out, "Commit: %s (%s)\n\n", wt.Commit, state)
	for _, g := range p.Gates {
		if ctx.Err() != nil {
			break
		}
		env := localGateEnv(g.AllowEnv)
		logPath := filepath.Join(logDir, g.ID+".log")
		res := executeGate(ctx, wt.Path, g, effectiveGateTimeout(p, g), logPath, env)
		receipt.Gates = append(receipt.Gates, res)
		label := strings.ToUpper(res.Status)
		if res.Status == "passed" {
			label = "PASS"
		} else if res.Status == "failed" || res.Status == "timed_out" {
			label = "FAIL"
		}
		fmt.Fprintf(out, "%s  %s (%.1fs)\n", label, res.Title, float64(res.DurationMs)/1000.0)
	}
	for _, g := range receipt.Gates {
		if g.Status == "passed" {
			receipt.Passed++
		} else {
			receipt.Failed++
		}
	}
	receipt.Result = "passed"
	if len(receipt.Gates) == 0 || receipt.Failed > 0 {
		receipt.Result = "failed"
		failedIDs := []string{}
		for _, g := range receipt.Gates {
			if g.Status != "passed" {
				failedIDs = append(failedIDs, g.ID)
			}
		}
		if len(failedIDs) > 0 {
			receipt.Failure = "failed gates: " + strings.Join(failedIDs, ", ")
		} else {
			receipt.Failure = "no gates executed"
		}
	}
	if ctx.Err() != nil && receipt.Failed == 0 {
		receipt.Result = "failed"
		receipt.Failure = "validation cancelled"
	}
	receipt.DurationMs = time.Since(started).Milliseconds()
	receipt.Digest = receiptDigest(receipt)
	receiptPath := filepath.Join(runDir, "receipt.json")
	if e = writeAtomic(receiptPath, receipt); e != nil {
		return receipt, e
	}
	fmt.Fprintf(out, "\nResult: %d/%d passed (%s)\n", receipt.Passed, len(receipt.Gates), receipt.Result)
	fmt.Fprintf(out, "Authority: local developer evidence — NOT independent CI acceptance\n")
	if receipt.Result != "passed" {
		fmt.Fprintf(out, "Acceptance blocked: %s\n", receipt.Failure)
	}
	fmt.Fprintf(out, "Receipt: %s\n", receiptPath)
	fmt.Fprintf(out, "Digest: %s\n", receipt.Digest)
	return receipt, nil
}

func verifyLocalReceiptFile(path string) (LocalReceipt, error) {
	b, e := os.ReadFile(path)
	if e != nil {
		return LocalReceipt{}, e
	}
	var r LocalReceipt
	if e = json.Unmarshal(b, &r); e != nil {
		return LocalReceipt{}, fmt.Errorf("invalid receipt JSON: %w", e)
	}
	if r.Schema != localReceiptSchema || r.ExecutionMode != "local-worktree" {
		return LocalReceipt{}, errors.New("unsupported receipt schema")
	}
	if r.IndependentCI {
		return LocalReceipt{}, errors.New("local receipt must not claim independent CI acceptance")
	}
	if r.Digest == "" || r.Digest != receiptDigest(r) {
		return LocalReceipt{}, errors.New("receipt digest mismatch")
	}
	base := filepath.Dir(path)
	passed := 0
	for _, g := range r.Gates {
		if g.Status == "passed" {
			passed++
		}
		if g.LogFile == "" {
			return LocalReceipt{}, fmt.Errorf("gate %s has no log reference", g.ID)
		}
		clean := filepath.Clean(g.LogFile)
		if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			return LocalReceipt{}, fmt.Errorf("gate %s log path escapes receipt directory", g.ID)
		}
		data, e := os.ReadFile(filepath.Join(base, clean))
		if e != nil {
			return LocalReceipt{}, fmt.Errorf("gate %s log missing: %w", g.ID, e)
		}
		if len(data) != g.LogBytes || sha256Hex(data) != g.LogDigest {
			return LocalReceipt{}, fmt.Errorf("gate %s log digest mismatch", g.ID)
		}
	}
	if r.Passed != passed || r.Passed+r.Failed != len(r.Gates) {
		return LocalReceipt{}, errors.New("receipt gate counts are inconsistent")
	}
	if (r.Result == "passed") != (r.Failed == 0 && len(r.Gates) > 0) {
		return LocalReceipt{}, errors.New("receipt result is inconsistent with gate outcomes")
	}
	return r, nil
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func runValidateCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	workspace := fs.String("workspace", ".", "path inside the Git worktree to validate")
	profile := fs.String("profile", "review", "declared execution profile name")
	profileFile := fs.String("profile-file", "", "path to the declarative profile file (default: discovery)")
	agent := fs.String("agent", "local-operator", "agent identity recorded in the receipt")
	receiptDir := fs.String("receipt-dir", "", "directory for receipts and gate logs (default: user state directory)")
	requireClean := fs.Bool("require-clean", false, "refuse to validate a dirty worktree")
	if e := fs.Parse(args); e != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "suka-runner validate: unexpected arguments")
		return 2
	}
	ctx, cancel := signalContext()
	defer cancel()
	r, e := validateLocal(ctx, ValidateOptions{
		Workspace:    *workspace,
		ProfileName:  *profile,
		ProfileFile:  *profileFile,
		Agent:        *agent,
		ReceiptDir:   *receiptDir,
		RequireClean: *requireClean,
		Out:          stdout,
	})
	if e != nil {
		fmt.Fprintf(stderr, "suka-runner validate: %v\n", e)
		return 1
	}
	if r.Result != "passed" {
		return 1
	}
	return 0
}

func runVerifyReceiptCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-receipt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("receipt", "", "path to a local validation receipt")
	if e := fs.Parse(args); e != nil {
		return 2
	}
	if *path == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "suka-runner verify-receipt: --receipt is required")
		return 2
	}
	r, e := verifyLocalReceiptFile(*path)
	if e != nil {
		fmt.Fprintf(stderr, "suka-runner verify-receipt: %v\n", e)
		return 1
	}
	fmt.Fprintf(stdout, "receipt verified: %s\n", r.ReceiptID)
	fmt.Fprintf(stdout, "commit: %s dirty=%t result=%s gates=%d/%d\n", r.Worktree.Commit, r.Worktree.Dirty, r.Result, r.Passed, len(r.Gates))
	fmt.Fprintf(stdout, "authority: %s (independent_ci=%t)\n", r.Authority, r.IndependentCI)
	fmt.Fprintf(stdout, "digest: %s\n", r.Digest)
	return 0
}
