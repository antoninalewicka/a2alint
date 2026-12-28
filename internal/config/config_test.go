package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseValidConfig(t *testing.T) {
	input := `
ignore:
  - A2A008
severity:
  A2A007: error
  a2a009: INFO
allowed_hosts:
  - "*.corp.internal"
  - dev.example.com
files:
  "examples/*.json":
    ignore:
      - A2A004
`

	cfg, err := Parse([]byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !cfg.IsIgnored("A2A008", "agent-card.json") {
		t.Error("expected A2A008 to be ignored globally")
	}
	if !cfg.IsIgnored("a2a008", "agent-card.json") {
		t.Error("expected case-insensitive global ignore")
	}
	if !cfg.IsIgnored("A2A004", "examples/dev.json") {
		t.Error("expected A2A004 to be ignored for examples/dev.json")
	}
	if cfg.IsIgnored("A2A004", "prod/agent-card.json") {
		t.Error("expected A2A004 not to be ignored for prod/agent-card.json")
	}

	if sev, ok := cfg.SeverityOverride("A2A007"); !ok || sev != "error" {
		t.Errorf("SeverityOverride(A2A007) = (%q, %v), want (error, true)", sev, ok)
	}
	if sev, ok := cfg.SeverityOverride("A2A009"); !ok || sev != "info" {
		t.Errorf("SeverityOverride(A2A009) = (%q, %v), want (info, true)", sev, ok)
	}
	if _, ok := cfg.SeverityOverride("A2A001"); ok {
		t.Error("expected no override for A2A001")
	}

	if !cfg.IsHostAllowed("agent.corp.internal") {
		t.Error("expected wildcard host match")
	}
	if cfg.IsHostAllowed("corp.internal") {
		t.Error("wildcard *.corp.internal must not match apex domain")
	}
	if !cfg.IsHostAllowed("DEV.EXAMPLE.COM.") {
		t.Error("expected exact host match ignoring case and trailing dot")
	}
	if cfg.IsHostAllowed("evil.example.com") {
		t.Error("expected unmatched host to be rejected")
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{
			name:  "unknown field rejected",
			input: "unknown_key: true\n",
		},
		{
			name:  "invalid severity rejected",
			input: "severity:\n  A2A007: critical\n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.input)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestParseEmptyConfig(t *testing.T) {
	cfg, err := Parse([]byte(""))
	if err != nil {
		t.Fatalf("unexpected error for empty YAML: %v", err)
	}
	if cfg.IsIgnored("A2A001", "agent-card.json") {
		t.Error("empty config should not ignore rules")
	}
}

func TestNilConfigHelpers(t *testing.T) {
	var cfg *Config
	if cfg.IsIgnored("A2A001", "agent-card.json") {
		t.Error("nil config should not ignore rules")
	}
	if _, ok := cfg.SeverityOverride("A2A001"); ok {
		t.Error("nil config should not return severity overrides")
	}
	if cfg.IsHostAllowed("example.com") {
		t.Error("nil config should not allow hosts")
	}
}

func TestLoadFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), DefaultFileName)
	if err := os.WriteFile(path, []byte("ignore:\n  - A2A008\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.IsIgnored("A2A008", "agent-card.json") {
		t.Error("expected loaded config to ignore A2A008")
	}

	if _, err := LoadFile(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("expected error for missing config file")
	}
}
