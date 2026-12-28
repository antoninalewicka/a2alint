package rules

import (
	"testing"

	"github.com/antoninalewicka/a2alint/internal/parser"
)

func TestA2A003(t *testing.T) {
	tests := []struct {
		name       string
		card       *parser.AgentCard
		wantFields []string
	}{
		{
			name: "matching schemes and requirements pass",
			card: &parser.AgentCard{
				SecuritySchemes: map[string]parser.SecurityScheme{
					"bearerAuth": {Name: "bearerAuth", Type: "http", Scheme: "bearer", Line: 5},
					"oauth":      {Name: "oauth", Type: "oauth2", Line: 10},
				},
				Security: []map[string][]string{
					{"bearerAuth": {}},
				},
				Skills: []parser.AgentSkill{
					{
						ID:       "read",
						Security: []map[string][]string{{"oauth": {"read"}}},
						Line:     20,
					},
				},
			},
			wantFields: nil,
		},
		{
			name: "dangling top-level and skill-level references reported",
			card: &parser.AgentCard{
				SecuritySchemes: map[string]parser.SecurityScheme{
					"bearerAuth": {Name: "bearerAuth", Type: "http", Line: 5},
				},
				Security: []map[string][]string{
					{"missingTop": {}},
				},
				Skills: []parser.AgentSkill{
					{
						ID:       "write",
						Security: []map[string][]string{{"missingSkill": {"write"}}},
						Line:     20,
					},
				},
				Lines: map[string]int{"security": 12},
			},
			wantFields: []string{"security[0].missingTop", "skills[0].security[0].missingSkill"},
		},
		{
			name: "invalid and missing security scheme types reported",
			card: &parser.AgentCard{
				SecuritySchemes: map[string]parser.SecurityScheme{
					"bad":   {Name: "bad", Type: "basic", Line: 5},
					"empty": {Name: "empty", Type: "", Line: 8},
				},
			},
			wantFields: []string{"securitySchemes.bad.type", "securitySchemes.empty.type"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := A2A003{}.Check(tc.card)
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
