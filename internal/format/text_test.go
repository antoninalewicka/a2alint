package format

import (
	"bytes"
	"strings"
	"testing"

	"github.com/antoninalewicka/a2alint/internal/rules"
)

func TestWriteTextEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteText(&buf, nil, false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("expected empty output, got %q", buf.String())
	}
}

func TestWriteTextPlain(t *testing.T) {
	findings := []rules.Finding{
		{
			RuleID:   "A2A004",
			Severity: rules.SeverityError,
			Message:  `url uses unencrypted http:// URL "http://agent.example.com"`,
			Hint:     "Use https://",
			File:     "agent-card.json",
			Field:    "url",
			Line:     4,
		},
		{
			RuleID:   "A2A008",
			Severity: rules.SeverityWarning,
			Message:  `missing "provider.organization" metadata`,
			File:     "agent-card.json",
			Field:    "provider",
		},
		{
			RuleID:   "A2A009",
			Severity: rules.SeverityInfo,
			Message:  "informational note",
			File:     "agent-card.json",
		},
	}

	var buf bytes.Buffer
	if err := WriteText(&buf, findings, false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	out := buf.String()
	for _, want := range []string{
		"agent-card.json:4  error    A2A004  [url] url uses unencrypted http:// URL",
		"  hint: Use https://",
		`agent-card.json  warning  A2A008  [provider] missing "provider.organization" metadata`,
		"agent-card.json  info     A2A009  informational note",
		"Found 3 issues (1 error, 1 warning, 1 info)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\033[") {
		t.Errorf("plain output should not contain ANSI escape codes:\n%s", out)
	}
}

func TestWriteTextColor(t *testing.T) {
	findings := []rules.Finding{
		{
			RuleID:   "A2A001",
			Severity: rules.SeverityError,
			Message:  `missing required field "name"`,
			Hint:     `Add "name"`,
			File:     "agent-card.json",
			Line:     1,
		},
	}

	var buf bytes.Buffer
	if err := WriteText(&buf, findings, true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, ansiRed) || !strings.Contains(out, ansiBold) || !strings.Contains(out, ansiDim) {
		t.Errorf("expected ANSI color codes in output:\n%q", out)
	}
	if !strings.Contains(out, "Found 1 issue (1 error)") {
		t.Errorf("unexpected summary:\n%s", out)
	}
}
