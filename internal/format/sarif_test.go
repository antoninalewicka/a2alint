package format

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/antoninalewicka/a2alint/internal/rules"
)

func TestWriteSARIF(t *testing.T) {
	findings := []rules.Finding{
		{
			RuleID:   "A2A004",
			Severity: rules.SeverityError,
			Message:  `url uses unencrypted http:// URL`,
			Hint:     "Use https://",
			File:     "./.well-known/agent-card.json",
			Field:    "url",
			Line:     4,
		},
		{
			RuleID:   "A2A008",
			Severity: rules.SeverityInfo,
			Message:  "missing provider",
			File:     "https://agent.example.com/.well-known/agent-card.json",
		},
	}

	var buf bytes.Buffer
	all := rules.All()
	if err := WriteSARIF(&buf, findings, all, "1.0.0"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var log sarifLog
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatalf("failed to unmarshal SARIF: %v", err)
	}

	if log.Version != "2.1.0" || log.Schema != sarifSchema {
		t.Fatalf("unexpected SARIF header: version=%q schema=%q", log.Version, log.Schema)
	}
	if len(log.Runs) != 1 {
		t.Fatalf("got %d runs, want 1", len(log.Runs))
	}

	driver := log.Runs[0].Tool.Driver
	if driver.Name != "a2alint" || driver.Version != "1.0.0" || driver.InformationURI != toolInfoURI {
		t.Errorf("unexpected driver metadata: %+v", driver)
	}
	if len(driver.Rules) != len(all) {
		t.Fatalf("got %d driver rules, want %d", len(driver.Rules), len(all))
	}
	for i, r := range driver.Rules {
		wantHelp := toolInfoURI + "/blob/main/docs/rules.md#" + strings.ToLower(all[i].ID())
		if r.HelpURI != wantHelp {
			t.Errorf("rule[%d].HelpURI = %q, want %q", i, r.HelpURI, wantHelp)
		}
	}

	results := log.Runs[0].Results
	if len(results) != 2 {
		t.Fatalf("got %d results, want 2", len(results))
	}
	if results[0].RuleID != "A2A004" || results[0].Level != "error" {
		t.Errorf("unexpected first result: %+v", results[0])
	}
	if !strings.Contains(results[0].Message.Text, "(hint: Use https://)") {
		t.Errorf("expected hint in message: %q", results[0].Message.Text)
	}
	loc0 := results[0].Locations[0].PhysicalLocation
	if loc0.ArtifactLocation.URI != ".well-known/agent-card.json" || loc0.Region == nil || loc0.Region.StartLine != 4 {
		t.Errorf("unexpected first location: %+v", loc0)
	}

	if results[1].Level != "note" {
		t.Errorf("expected info severity mapped to note, got %q", results[1].Level)
	}
	loc1 := results[1].Locations[0].PhysicalLocation
	if loc1.ArtifactLocation.URI != "https://agent.example.com/.well-known/agent-card.json" || loc1.Region != nil {
		t.Errorf("unexpected second location: %+v", loc1)
	}
}
