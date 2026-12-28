package rules

import (
	"testing"

	"github.com/antoninalewicka/a2alint/internal/parser"
)

func TestA2A002(t *testing.T) {
	tests := []struct {
		name       string
		skills     []parser.AgentSkill
		wantFields []string
	}{
		{
			name: "unique valid IDs pass",
			skills: []parser.AgentSkill{
				{ID: "weather.forecast", Name: "Forecast", Line: 10},
				{ID: "alerts:v1/list", Name: "Alerts", Line: 15},
				{ID: "status_check-1", Name: "Status", Line: 20},
			},
			wantFields: nil,
		},
		{
			name: "empty and whitespace IDs reported",
			skills: []parser.AgentSkill{
				{ID: "", Name: "Empty", Line: 10},
				{ID: "   ", Name: "Spaces", Line: 15},
			},
			wantFields: []string{"skills[0].id", "skills[1].id"},
		},
		{
			name: "duplicate IDs reported on subsequent entries",
			skills: []parser.AgentSkill{
				{ID: "forecast", Name: "First", Line: 10},
				{ID: "forecast", Name: "Second", Line: 15},
			},
			wantFields: []string{"skills[1].id"},
		},
		{
			name: "malformed IDs reported",
			skills: []parser.AgentSkill{
				{ID: "has spaces", Name: "Spaces", Line: 10},
				{ID: "-starts-with-dash", Name: "Dash", Line: 15},
			},
			wantFields: []string{"skills[0].id", "skills[1].id"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := A2A002{}.Check(&parser.AgentCard{Skills: tc.skills})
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
