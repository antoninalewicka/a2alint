package format

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/antoninalewicka/a2alint/internal/rules"
)

func TestWriteJSONEmptySlice(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := strings.TrimSpace(buf.String()); got != "[]" {
		t.Fatalf("got %q, want []", got)
	}
}

func TestWriteJSONFindings(t *testing.T) {
	input := []rules.Finding{
		{
			RuleID:   "A2A004",
			Severity: rules.SeverityError,
			Message:  "plaintext http:// URL",
			Hint:     "Use https://",
			File:     "agent-card.json",
			Field:    "url",
			Line:     4,
		},
	}

	var buf bytes.Buffer
	if err := WriteJSON(&buf, input); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var decoded []rules.Finding
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("failed to unmarshal JSON output: %v", err)
	}
	if len(decoded) != 1 || decoded[0] != input[0] {
		t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", decoded, input)
	}
}
