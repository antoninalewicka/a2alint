package rules

import (
	"testing"

	"github.com/antoninalewicka/a2alint/internal/parser"
)

func TestA2A009(t *testing.T) {
	tests := []struct {
		name       string
		card       *parser.AgentCard
		wantFields []string
	}{
		{
			name: "standard MIME types pass",
			card: &parser.AgentCard{
				DefaultInputModes:  []string{"text/plain", "application/json; charset=utf-8"},
				DefaultOutputModes: []string{"application/json", "image/*", "x-custom/a2a"},
				Skills: []parser.AgentSkill{
					{
						ID:          "s1",
						InputModes:  []string{"audio/mpeg", "multipart/form-data"},
						OutputModes: []string{"text/markdown", "*/*"},
					},
				},
			},
			wantFields: nil,
		},
		{
			name: "malformed and unrecognized MIME types reported",
			card: &parser.AgentCard{
				DefaultInputModes:  []string{"text", ""},
				DefaultOutputModes: []string{"app/json"},
				Skills: []parser.AgentSkill{
					{
						ID:          "s1",
						InputModes:  []string{"text/plain/extra"},
						OutputModes: []string{"bad type/json", "text/"},
						Line:        14,
					},
				},
				Lines: map[string]int{
					"defaultInputModes":  8,
					"defaultOutputModes": 9,
				},
			},
			wantFields: []string{
				"defaultInputModes[0]",
				"defaultInputModes[1]",
				"defaultOutputModes[0]",
				"skills[0].inputModes[0]",
				"skills[0].outputModes[0]",
				"skills[0].outputModes[1]",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := A2A009{}.Check(tc.card)
			if len(got) != len(tc.wantFields) {
				t.Fatalf("got %d findings (%+v), want %d (%v)", len(got), got, len(tc.wantFields), tc.wantFields)
			}
			for i, wantField := range tc.wantFields {
				if got[i].Field != wantField {
					t.Errorf("finding[%d].Field = %q, want %q", i, got[i].Field, wantField)
				}
			}
		})
	}
}
