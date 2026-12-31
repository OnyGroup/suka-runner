package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	scanReportSchema = 1
	maxScanFileBytes = 2 << 20
	maxScanFindings  = 200
)

var errScanFindings = errors.New("baseline security findings detected")

type ScanFinding struct {
	Rule   string `json:"rule"`
	Path   string `json:"path"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
}

type ScanReport struct {
	Schema         int             `json:"schema"`
	RunnerVersion  string          `json:"runner_version"`
	Worktree       WorktreeReceipt `json:"worktree"`
	FilesScanned   int             `json:"files_scanned"`
	FilesSkipped   int             `json:"files_skipped"`
	SkippedBinary  int             `json:"skipped_binary"`
	SkippedLarge   int             `json:"skipped_large"`
	SkippedSymlink int             `json:"skipped_symlink"`
	Truncated      bool            `json:"truncated"`
	Findings       []ScanFinding   `json:"findings"`
	Result         string          `json:"result"`
}

type scanRule struct {
	ID      string
	Pattern *regexp.Regexp
}

var scanRules = []scanRule{
	{ID: "aws-access-key-id", Pattern: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{ID: "github-token", Pattern: regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b`)},
	{ID: "gitlab-token", Pattern: regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`)},
	{ID: "slack-token", Pattern: regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)},
	{ID: "stripe-live-key", Pattern: regexp.MustCompile(`\b(?:sk|rk)_live_[0-9A-Za-z]{24,}\b`)},
	{ID: "google-api-key", Pattern: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{ID: "openai-api-key", Pattern: regexp.MustCompile(`\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}\b`)},
	{ID: "openrouter-api-key", Pattern: regexp.MustCompile(`\bsk-or-v1-[0-9a-f]{64}\b`)},
	{ID: "npm-token", Pattern: regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)},
	{ID: "huggingface-token", Pattern: regexp.MustCompile(`\bhf_[A-Za-z0-9]{30,}\b`)},
	{ID: "sendgrid-api-key", Pattern: regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b`)},
	{ID: "resend-api-key", Pattern: regexp.MustCompile(`\bre_[A-Za-z0-9_-]{24,}\b`)},
	{ID: "database-url-credentials", Pattern: regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?)://[^:\s/@]+:[A-Za-z0-9._~%!*'()+,;=&-]{8,}@[^/\s]+`)},
	{ID: "private-key-pem", Pattern: regexp.MustCompile(`(?s)-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----[\r\n]+(?:[A-Za-z0-9+/=]{16,}[\r\n]+)+-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----`)},
}

func gitListFiles(ctx context.Context, root string) ([]string, error) {
	args := []string{"-C", root, "-c", "core.hooksPath=/dev/null", "-c", "protocol.ext.allow=never", "-c", "protocol.file.allow=never", "ls-files", "-z", "--cached", "--others", "--exclude-standard"}
	c := exec.CommandContext(ctx, "git", args...)
	c.Env = gitLocalEnv()
	var out, errb bytes.Buffer
	c.Stdout = &out
	c.Stderr = &errb
	if e := c.Run(); e != nil {
		msg := strings.TrimSpace(errb.String())
		if msg != "" {
			return nil, fmt.Errorf("git ls-files: %s", msg)
		}
		return nil, e
	}
	seen := map[string]bool{}
	files := make([]string, 0)
	for _, b := range bytes.Split(out.Bytes(), []byte{0}) {
		if len(b) == 0 {
			continue
		}
		name := string(b)
		if path.IsAbs(name) {
			return nil, errors.New("git returned an absolute path")
		}
		clean := path.Clean(name)
		if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
			return nil, errors.New("git returned a path outside the worktree")
		}
		if seen[clean] {
			continue
		}
		seen[clean] = true
		files = append(files, clean)
	}
	sort.Strings(files)
	return files, nil
}

func isLikelyBinary(data []byte) bool {
	sample := data
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	return bytes.IndexByte(sample, 0) >= 0
}

func scanLineColumn(data []byte, offset int) (int, int) {
	line := 1 + bytes.Count(data[:offset], []byte{'\n'})
	lastNewline := bytes.LastIndexByte(data[:offset], '\n')
	return line, offset - lastNewline
}

var dbURLHostPattern = regexp.MustCompile(`@([^/\s]+)`)

func shouldIgnoreFinding(ruleID string, match []byte) bool {
	if ruleID != "database-url-credentials" {
		return false
	}
	host := dbURLHostPattern.FindSubmatch(match)
	if len(host) < 2 {
		return true
	}
	name := strings.ToLower(string(host[1]))
	if i := strings.IndexByte(name, ':'); i >= 0 {
		name = name[:i]
	}
	if !strings.Contains(name, ".") ||
		strings.HasPrefix(name, "localhost") ||
		strings.HasPrefix(name, "127.") ||
		strings.HasPrefix(name, "0.0.0.0") ||
		strings.Contains(name, "example") ||
		strings.Contains(name, "xxxxx") ||
		strings.HasSuffix(name, ".local") ||
		strings.HasSuffix(name, ".test") ||
		strings.HasSuffix(name, ".invalid") {
		return true
	}
	return false
}

func scanWorktree(ctx context.Context, workspace string) (ScanReport, error) {
	wt, _, e := inspectWorktree(ctx, workspace)
	if e != nil {
		return ScanReport{}, e
	}
	files, e := gitListFiles(ctx, wt.Path)
	if e != nil {
		return ScanReport{}, e
	}
	report := ScanReport{
		Schema:        scanReportSchema,
		RunnerVersion: runnerVersion,
		Worktree:      wt,
		Findings:      make([]ScanFinding, 0),
		Result:        "passed",
	}
	for _, rel := range files {
		if ctx.Err() != nil {
			return report, ctx.Err()
		}
		full := filepath.Join(wt.Path, filepath.FromSlash(rel))
		st, e := os.Lstat(full)
		if e != nil {
			if os.IsNotExist(e) {
				continue
			}
			return report, fmt.Errorf("stat %s: %w", rel, e)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			report.FilesSkipped++
			report.SkippedSymlink++
			continue
		}
		if !st.Mode().IsRegular() {
			report.FilesSkipped++
			continue
		}
		if st.Size() > maxScanFileBytes {
			report.FilesSkipped++
			report.SkippedLarge++
			continue
		}
		data, e := os.ReadFile(full)
		if e != nil {
			if os.IsNotExist(e) {
				continue
			}
			return report, fmt.Errorf("read %s: %w", rel, e)
		}
		if len(data) > maxScanFileBytes {
			report.FilesSkipped++
			report.SkippedLarge++
			continue
		}
		if isLikelyBinary(data) {
			report.FilesSkipped++
			report.SkippedBinary++
			continue
		}
		report.FilesScanned++
		for _, rule := range scanRules {
			for _, match := range rule.Pattern.FindAllIndex(data, -1) {
				if shouldIgnoreFinding(rule.ID, data[match[0]:match[1]]) {
					continue
				}
				if len(report.Findings) >= maxScanFindings {
					report.Truncated = true
					break
				}
				line, col := scanLineColumn(data, match[0])
				report.Findings = append(report.Findings, ScanFinding{Rule: rule.ID, Path: rel, Line: line, Column: col})
			}
			if report.Truncated {
				break
			}
		}
		if report.Truncated {
			break
		}
	}
	if len(report.Findings) > 0 {
		report.Result = "failed"
	}
	return report, nil
}

func redactSecretMatches(data []byte) ([]byte, int) {
	total := 0
	for i := len(scanRules) - 1; i >= 0; i-- {
		rule := scanRules[i]
		matches := rule.Pattern.FindAllIndex(data, -1)
		if len(matches) == 0 {
			continue
		}
		total += len(matches)
		data = rule.Pattern.ReplaceAll(data, []byte("[REDACTED]"))
	}
	return data, total
}

func writeScanText(w io.Writer, r ScanReport) {
	fmt.Fprintln(w, "SUKA SCAN — portable baseline security scan")
	fmt.Fprintf(w, "Runner: %s\n", r.RunnerVersion)
	fmt.Fprintf(w, "Worktree: %s [%s]\n", r.Worktree.Path, r.Worktree.Branch)
	state := "clean"
	if r.Worktree.Dirty {
		state = "dirty"
	}
	fmt.Fprintf(w, "Commit: %s (%s)\n", r.Worktree.Commit, state)
	fmt.Fprintf(w, "Files: %d scanned, %d skipped (binary %d, large %d, symlink %d)\n", r.FilesScanned, r.FilesSkipped, r.SkippedBinary, r.SkippedLarge, r.SkippedSymlink)
	fmt.Fprintf(w, "Result: %s\n", r.Result)
	if r.Truncated {
		fmt.Fprintf(w, "Findings: %d (truncated)\n", len(r.Findings))
	} else {
		fmt.Fprintf(w, "Findings: %d\n", len(r.Findings))
	}
	for _, f := range r.Findings {
		fmt.Fprintf(w, "FAIL  %s  %s:%d:%d  (secret redacted)\n", f.Rule, f.Path, f.Line, f.Column)
	}
	fmt.Fprintln(w, "Authority: local baseline security evidence — NOT independent security assessment or CI acceptance")
}

func writeScanJSON(w io.Writer, r ScanReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func runBuiltinGate(ctx context.Context, root, builtin string, w io.Writer) error {
	switch builtin {
	case "secret-scan":
		report, e := scanWorktree(ctx, root)
		if e != nil {
			return fmt.Errorf("baseline secret scan failed: %w", e)
		}
		writeScanText(w, report)
		if report.Result != "passed" {
			return errScanFindings
		}
		return nil
	default:
		return errors.New("unsupported builtin gate")
	}
}

func runScanCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	workspace := fs.String("workspace", ".", "path inside the Git worktree to scan")
	format := fs.String("format", "text", "output format: text or json")
	if e := fs.Parse(args); e != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "suka-runner scan: unexpected arguments")
		return 2
	}
	if *format != "text" && *format != "json" {
		fmt.Fprintln(stderr, "suka-runner scan: --format must be text or json")
		return 2
	}
	ctx, cancel := signalContext()
	defer cancel()
	report, e := scanWorktree(ctx, *workspace)
	if e != nil {
		fmt.Fprintf(stderr, "suka-runner scan: %v\n", e)
		return 1
	}
	if *format == "json" {
		if e := writeScanJSON(stdout, report); e != nil {
			fmt.Fprintf(stderr, "suka-runner scan: %v\n", e)
			return 1
		}
	} else {
		writeScanText(stdout, report)
	}
	if report.Result != "passed" {
		return 1
	}
	return 0
}
