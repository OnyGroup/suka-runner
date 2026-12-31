package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

const findingsSchema = 1

var findingsIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
var findingsSeverity = map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "info": true}
var findingsStatus = map[string]bool{"open": true, "confirmed": true, "revoked": true, "suspected": true, "false_positive": true}

type FindingAsset struct {
	Repository  string `json:"repository,omitempty"`
	Commit      string `json:"commit,omitempty"`
	Path        string `json:"path,omitempty"`
	Service     string `json:"service,omitempty"`
	Environment string `json:"environment,omitempty"`
}

type ExternalFinding struct {
	ID          string       `json:"id"`
	RuleID      string       `json:"rule_id"`
	Title       string       `json:"title"`
	Category    string       `json:"category"`
	Severity    string       `json:"severity"`
	Status      string       `json:"status"`
	Asset       FindingAsset `json:"asset"`
	EvidenceRef string       `json:"evidence_ref,omitempty"`
	Summary     string       `json:"summary,omitempty"`
}

type FindingsEnvelope struct {
	Schema       int               `json:"schema"`
	Provider     string            `json:"provider"`
	Product      string            `json:"product"`
	AssessmentID string            `json:"assessment_id"`
	GeneratedAt  string            `json:"generated_at"`
	Findings     []ExternalFinding `json:"findings"`
}

type FindingsAdapter interface {
	Name() string
	Normalize(input []byte) (FindingsEnvelope, error)
}

type normalizedFindingsAdapter struct {
	name           string
	provider       string
	product        string
	requireProduct bool
}

func (a normalizedFindingsAdapter) Name() string { return a.name }

func (a normalizedFindingsAdapter) Normalize(input []byte) (FindingsEnvelope, error) {
	var env FindingsEnvelope
	if e := strictDecode(input, &env); e != nil {
		return FindingsEnvelope{}, fmt.Errorf("invalid %s findings payload: %w", a.name, e)
	}
	if e := validateFindingsEnvelope(env, a.provider, a.product, a.requireProduct); e != nil {
		return FindingsEnvelope{}, e
	}
	for i := range env.Findings {
		f := &env.Findings[i]
		f.Title = redactFindingText(f.Title)
		f.Summary = redactFindingText(f.Summary)
		f.EvidenceRef = redactFindingText(f.EvidenceRef)
	}
	return env, nil
}

func redactFindingText(s string) string {
	b, _ := redactSecretMatches([]byte(s))
	return string(b)
}

func findingContainsSecret(values ...string) bool {
	joined := strings.Join(values, "\n")
	_, count := redactSecretMatches([]byte(joined))
	return count > 0
}

func validateFindingsEnvelope(env FindingsEnvelope, provider, product string, requireProduct bool) error {
	if env.Schema != findingsSchema {
		return errors.New("unsupported external findings schema")
	}
	if !findingsIDPattern.MatchString(env.Provider) || !findingsIDPattern.MatchString(env.Product) || !findingsIDPattern.MatchString(env.AssessmentID) {
		return errors.New("findings provider, product and assessment_id are required identifiers")
	}
	if provider != "" && !strings.EqualFold(env.Provider, provider) {
		return fmt.Errorf("findings provider %q does not match adapter %q", env.Provider, provider)
	}
	if requireProduct && !strings.EqualFold(env.Product, product) {
		return fmt.Errorf("findings product %q does not match adapter %q", env.Product, product)
	}
	t, e := time.Parse(time.RFC3339, env.GeneratedAt)
	if e != nil || t.IsZero() {
		return errors.New("findings generated_at must be RFC3339")
	}
	if env.Findings == nil {
		return errors.New("findings array is required")
	}
	seen := map[string]bool{}
	for i, f := range env.Findings {
		if !findingsIDPattern.MatchString(f.ID) || !findingsIDPattern.MatchString(f.RuleID) {
			return fmt.Errorf("finding %d has invalid id or rule_id", i)
		}
		if seen[f.ID] {
			return fmt.Errorf("duplicate finding id %q", f.ID)
		}
		seen[f.ID] = true
		if strings.TrimSpace(f.Title) == "" || !findingsIDPattern.MatchString(f.Category) {
			return fmt.Errorf("finding %q requires title and category", f.ID)
		}
		if !findingsSeverity[strings.ToLower(f.Severity)] {
			return fmt.Errorf("finding %q has unsupported severity", f.ID)
		}
		if !findingsStatus[strings.ToLower(f.Status)] {
			return fmt.Errorf("finding %q has unsupported status", f.ID)
		}
		if f.Asset.Repository == "" && f.Asset.Commit == "" && f.Asset.Path == "" && f.Asset.Service == "" && f.Asset.Environment == "" {
			return fmt.Errorf("finding %q requires at least one asset field", f.ID)
		}
		if findingContainsSecret(f.ID, f.RuleID, f.Title, f.Category, f.Severity, f.Status, f.Asset.Repository, f.Asset.Commit, f.Asset.Path, f.Asset.Service, f.Asset.Environment, f.EvidenceRef, f.Summary) {
			return fmt.Errorf("finding %q contains unredacted secret material", f.ID)
		}
	}
	return nil
}

var findingsAdapterRegistry = map[string]FindingsAdapter{
	"generic":       normalizedFindingsAdapter{name: "generic"},
	"softguard":     normalizedFindingsAdapter{name: "softguard", provider: "cyber-guard-africa", product: "softguard", requireProduct: true},
	"intruderxlabs": normalizedFindingsAdapter{name: "intruderxlabs", provider: "cyber-guard-africa", product: "intruderxlabs", requireProduct: true},
	"hunters":       normalizedFindingsAdapter{name: "hunters", provider: "cyber-guard-africa", product: "hunters", requireProduct: true},
	"badger":        normalizedFindingsAdapter{name: "badger", provider: "cyber-guard-africa", product: "badger", requireProduct: true},
}

func normalizeExternalFindings(adapterName string, input []byte) (FindingsEnvelope, error) {
	adapter, ok := findingsAdapterRegistry[strings.ToLower(strings.TrimSpace(adapterName))]
	if !ok {
		return FindingsEnvelope{}, fmt.Errorf("unsupported findings adapter %q", adapterName)
	}
	return adapter.Normalize(input)
}

func runFindingsCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "normalize" {
		fmt.Fprintln(stderr, "suka-runner findings: use 'findings normalize --adapter <name> --input <file|->'")
		return 2
	}
	fs := flag.NewFlagSet("findings normalize", flag.ContinueOnError)
	fs.SetOutput(stderr)
	adapterName := fs.String("adapter", "", "findings adapter: generic, softguard, intruderxlabs, hunters, badger")
	inputPath := fs.String("input", "", "path to a normalized findings JSON export, or - for stdin")
	if e := fs.Parse(args[1:]); e != nil {
		return 2
	}
	if fs.NArg() != 0 || *adapterName == "" || *inputPath == "" {
		fmt.Fprintln(stderr, "suka-runner findings normalize: --adapter and --input are required")
		return 2
	}
	var data []byte
	var e error
	if *inputPath == "-" {
		data, e = io.ReadAll(io.LimitReader(os.Stdin, 4<<20+1))
	} else {
		data, e = os.ReadFile(*inputPath)
	}
	if e != nil {
		fmt.Fprintln(stderr, "suka-runner findings normalize: cannot read findings payload")
		return 1
	}
	if len(data) > 4<<20 {
		fmt.Fprintln(stderr, "suka-runner findings normalize: findings payload too large")
		return 1
	}
	env, e := normalizeExternalFindings(*adapterName, data)
	if e != nil {
		fmt.Fprintf(stderr, "suka-runner findings normalize: %v\n", e)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if e := enc.Encode(env); e != nil {
		fmt.Fprintln(stderr, "suka-runner findings normalize: cannot write normalized findings")
		return 1
	}
	fmt.Fprintln(stderr, "authority: normalized external finding evidence — not validated as current or active until independently confirmed")
	return 0
}
