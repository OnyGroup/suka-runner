package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sampleFindingsEnvelope() map[string]any {
	return map[string]any{
		"schema":        1,
		"provider":      "cyber-guard-africa",
		"product":       "softguard",
		"assessment_id": "CG-2026-001",
		"generated_at":  "2026-12-31T10:00:00Z",
		"findings": []map[string]any{
			{
				"id":           "F-001",
				"rule_id":      "SG-IAM-001",
				"title":        "Privileged account without phishing-resistant MFA",
				"category":     "identity",
				"severity":     "high",
				"status":       "suspected",
				"asset":        map[string]any{"repository": "OnyGroup/yapa", "service": "passport"},
				"evidence_ref": "cg-evidence://CG-2026-001/F-001",
				"summary":      "Evidence reference only; secret values are not embedded.",
			},
		},
	}
}

func marshalFindingsFixture(t *testing.T, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func TestFindingsNormalizeSoftGuardContract(t *testing.T) {
	env, e := normalizeExternalFindings("softguard", marshalFindingsFixture(t, sampleFindingsEnvelope()))
	if e != nil {
		t.Fatal(e)
	}
	if env.Provider != "cyber-guard-africa" || env.Product != "softguard" || len(env.Findings) != 1 || env.Findings[0].Status != "suspected" {
		t.Fatalf("normalized findings unexpected: %+v", env)
	}
	if _, e := normalizeExternalFindings("softguard", marshalFindingsFixture(t, map[string]any{
		"schema": 1, "provider": "other", "product": "softguard", "assessment_id": "A", "generated_at": "2026-12-31T10:00:00Z", "findings": []any{},
	})); e == nil || !strings.Contains(e.Error(), "provider") {
		t.Fatalf("provider mismatch accepted: %v", e)
	}
	if _, e := normalizeExternalFindings("softguard", marshalFindingsFixture(t, map[string]any{
		"schema": 1, "provider": "cyber-guard-africa", "product": "badger", "assessment_id": "A", "generated_at": "2026-12-31T10:00:00Z", "findings": []any{},
	})); e == nil || !strings.Contains(e.Error(), "product") {
		t.Fatalf("product mismatch accepted: %v", e)
	}
}

func TestFindingsRejectUnredactedSecretsAndInvalidSchema(t *testing.T) {
	secret := "ghp_" + strings.Repeat("E", 36)
	base := sampleFindingsEnvelope()
	f := base["findings"].([]map[string]any)[0]
	f["summary"] = "leaked " + secret
	_, e := normalizeExternalFindings("softguard", marshalFindingsFixture(t, base))
	if e == nil || !strings.Contains(e.Error(), "unredacted secret") || strings.Contains(e.Error(), secret) {
		t.Fatalf("unredacted secret not rejected safely: %v", e)
	}
	bad := []func(map[string]any){
		func(m map[string]any) { m["schema"] = 2 },
		func(m map[string]any) { m["generated_at"] = "yesterday" },
		func(m map[string]any) { m["findings"] = nil },
		func(m map[string]any) { m["findings"].([]map[string]any)[0]["severity"] = "urgent" },
		func(m map[string]any) { m["findings"].([]map[string]any)[0]["status"] = "maybe" },
		func(m map[string]any) { m["findings"].([]map[string]any)[0]["asset"] = map[string]any{} },
		func(m map[string]any) {
			dup := sampleFindingsEnvelope()["findings"].([]map[string]any)[0]
			m["findings"] = []map[string]any{dup, dup}
		},
		func(m map[string]any) { m["raw_payload"] = "not allowed" },
	}
	for i, mutate := range bad {
		m := sampleFindingsEnvelope()
		mutate(m)
		if _, e := normalizeExternalFindings("softguard", marshalFindingsFixture(t, m)); e == nil {
			t.Fatalf("invalid findings payload %d accepted", i)
		}
	}
	if _, e := normalizeExternalFindings("unknown", marshalFindingsFixture(t, sampleFindingsEnvelope())); e == nil {
		t.Fatal("unknown findings adapter accepted")
	}
}

func TestFindingsCLI(t *testing.T) {
	p := filepath.Join(t.TempDir(), "softguard.json")
	if e := os.WriteFile(p, marshalFindingsFixture(t, sampleFindingsEnvelope()), 0600); e != nil {
		t.Fatal(e)
	}
	var stdout, stderr bytes.Buffer
	if code := runFindingsCLI([]string{"normalize", "--adapter", "softguard", "--input", p}, &stdout, &stderr); code != 0 {
		t.Fatalf("findings normalize failed: code=%d err=%s", code, stderr.String())
	}
	var env FindingsEnvelope
	if e := json.Unmarshal(stdout.Bytes(), &env); e != nil || len(env.Findings) != 1 {
		t.Fatalf("findings CLI output invalid: %v %s", e, stdout.String())
	}
	if !strings.Contains(stderr.String(), "not validated as current or active") {
		t.Fatalf("authority caveat missing: %s", stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := runFindingsCLI([]string{"normalize"}, &stdout, &stderr); code != 2 {
		t.Fatalf("missing flags exit=%d", code)
	}
}
