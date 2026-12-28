package rules

import (
	"testing"

	"github.com/antoninalewicka/a2alint/internal/config"
	"github.com/antoninalewicka/a2alint/internal/parser"
)

type stubRule struct {
	id       string
	severity Severity
	findings []Finding
}

func (s stubRule) ID() string                { return s.id }
func (s stubRule) Description() string       { return "stub rule" }
func (s stubRule) DefaultSeverity() Severity { return s.severity }
func (s stubRule) Check(*parser.AgentCard) []Finding {
	return s.findings
}

func TestRunnerDefaultsAndDeterministicOrder(t *testing.T) {
	r := NewRunner(
		stubRule{
			id:       "A2A002",
			severity: SeverityError,
			findings: []Finding{
				{Field: "skills[1].id", Line: 10, Message: "late finding"},
				{Field: "skills[0].id", Line: 5, Message: "second on line 5"},
			},
		},
		stubRule{
			id:       "A2A001",
			severity: SeverityWarning,
			findings: []Finding{
				{Field: "url", Line: 5, Message: "first on line 5"},
			},
		},
	)

	card := &parser.AgentCard{Path: "agent-card.json"}
	got := r.Run(card)
	if len(got) != 3 {
		t.Fatalf("got %d findings, want 3", len(got))
	}

	if got[0].RuleID != "A2A001" || got[0].Severity != SeverityWarning || got[0].File != "agent-card.json" {
		t.Errorf("unexpected first finding: %+v", got[0])
	}
	if got[1].RuleID != "A2A002" || got[1].Line != 5 || got[1].Severity != SeverityError {
		t.Errorf("unexpected second finding: %+v", got[1])
	}
	if got[2].RuleID != "A2A002" || got[2].Line != 10 {
		t.Errorf("unexpected third finding: %+v", got[2])
	}
}

func TestRunnerPreservesExplicitFields(t *testing.T) {
	r := NewRunner(
		stubRule{
			id:       "A2A001",
			severity: SeverityError,
			findings: []Finding{
				{
					RuleID:   "CUSTOM001",
					Severity: SeverityInfo,
					File:     "override.json",
					Field:    "name",
					Line:     2,
					Message:  "explicit metadata",
				},
			},
		},
	)

	got := r.Run(&parser.AgentCard{Path: "agent-card.json"})
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1", len(got))
	}
	if got[0].RuleID != "CUSTOM001" || got[0].Severity != SeverityInfo || got[0].File != "override.json" {
		t.Errorf("explicit finding fields were overwritten: %+v", got[0])
	}
}

func TestRunnerNilCard(t *testing.T) {
	r := NewRunner(stubRule{id: "A2A001", severity: SeverityError})
	if got := r.Run(nil); got != nil {
		t.Fatalf("got %v, want nil", got)
	}
}

func TestRunnerRulesReturnsCopy(t *testing.T) {
	r := NewRunner(stubRule{id: "A2A001", severity: SeverityError})
	got := r.Rules()
	if len(got) != 1 || got[0].ID() != "A2A001" {
		t.Fatalf("unexpected rules: %+v", got)
	}
	got[0] = nil
	if r.Rules()[0] == nil {
		t.Fatal("mutating returned slice modified runner rules")
	}
}

func TestSeverityRank(t *testing.T) {
	if SeverityError.Rank() <= SeverityWarning.Rank() ||
		SeverityWarning.Rank() <= SeverityInfo.Rank() ||
		SeverityInfo.Rank() <= Severity("unknown").Rank() {
		t.Fatalf("unexpected severity ranking: error=%d warning=%d info=%d unknown=%d",
			SeverityError.Rank(), SeverityWarning.Rank(), SeverityInfo.Rank(), Severity("unknown").Rank())
	}
}

func TestParseSeverity(t *testing.T) {
	tests := []struct {
		raw     string
		want    Severity
		wantErr bool
	}{
		{raw: "error", want: SeverityError},
		{raw: " WARNING ", want: SeverityWarning},
		{raw: "Info", want: SeverityInfo},
		{raw: "critical", wantErr: true},
	}

	for _, tc := range tests {
		got, err := ParseSeverity(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseSeverity(%q): expected error, got %q", tc.raw, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("ParseSeverity(%q) = (%q, %v), want (%q, nil)", tc.raw, got, err, tc.want)
		}
	}
}

func TestHasFindingsAtOrAbove(t *testing.T) {
	findings := []Finding{{Severity: SeverityWarning}}
	if HasFindingsAtOrAbove(findings, SeverityError) {
		t.Error("expected false for warning finding against error threshold")
	}
	if !HasFindingsAtOrAbove(findings, SeverityWarning) {
		t.Error("expected true for warning finding against warning threshold")
	}
	if !HasFindingsAtOrAbove(findings, SeverityInfo) {
		t.Error("expected true for warning finding against info threshold")
	}
	if HasFindingsAtOrAbove(nil, SeverityInfo) {
		t.Error("expected false for empty findings")
	}
}

func TestAll(t *testing.T) {
	all := All()
	wantIDs := []string{
		"A2A001", "A2A002", "A2A003",
		"A2A004", "A2A005", "A2A006",
		"A2A007", "A2A008", "A2A009",
	}
	if len(all) != len(wantIDs) {
		t.Fatalf("got %d rules, want %d", len(all), len(wantIDs))
	}
	for i, rule := range all {
		if rule.ID() != wantIDs[i] {
			t.Errorf("rule[%d].ID() = %q, want %q", i, rule.ID(), wantIDs[i])
		}
		if rule.DefaultSeverity().Rank() == 0 {
			t.Errorf("rule %s has invalid default severity %q", rule.ID(), rule.DefaultSeverity())
		}
		if rule.Description() == "" {
			t.Errorf("rule %s has empty description", rule.ID())
		}
	}
}

func TestRunnerWithConfigFilteringAndSeverity(t *testing.T) {
	lintCfg := &config.Config{
		Ignore:       []string{"A2A008"},
		Severity:     map[string]string{"A2A009": "error"},
		AllowedHosts: []string{"*.corp.internal", "metadata.google.internal"},
		Files: map[string]config.RuleOverride{
			"examples/*.json": {Ignore: []string{"A2A003"}},
		},
	}

	card := &parser.AgentCard{
		Path:              "examples/dev.json",
		Name:              "Corp Agent",
		Description:       "Internal agent",
		URL:               "http://agent.corp.internal/a2a",
		Version:           "1.0.0",
		DocumentationURL:  "http://metadata.google.internal/computeMetadata/v1/",
		DefaultInputModes: []string{"bad-mime"},
		Security:          []map[string][]string{{"undefinedScheme": {}}},
		Skills:            []parser.AgentSkill{{ID: "s1", Name: "Skill 1", Line: 10}},
		Lines:             map[string]int{"url": 4, "documentationUrl": 6, "defaultInputModes": 8},
	}

	got := NewRunner(All()...).WithConfig(lintCfg).Run(card)

	// Expected remaining findings:
	// - A2A005 on documentationUrl (cloud metadata must NEVER be bypassed by allowed_hosts)
	// - A2A009 on defaultInputModes[0] with overridden severity "error"
	// Suppressed:
	// - A2A003 (file-level ignore on examples/*.json)
	// - A2A004 on url (*.corp.internal) and documentationUrl (metadata.google.internal in allowed_hosts)
	// - A2A007 on securitySchemes (url host matches *.corp.internal)
	// - A2A008 (global ignore)
	if len(got) != 2 {
		t.Fatalf("got %d findings (%+v), want 2", len(got), got)
	}
	if got[0].RuleID != "A2A005" || got[0].Field != "documentationUrl" {
		t.Errorf("unexpected first finding: %+v", got[0])
	}
	if got[1].RuleID != "A2A009" || got[1].Severity != SeverityError {
		t.Errorf("unexpected second finding: %+v", got[1])
	}
}
