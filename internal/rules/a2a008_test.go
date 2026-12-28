package rules

import (
	"testing"

	"github.com/antoninalewicka/a2alint/internal/parser"
)

func TestA2A008(t *testing.T) {
	tests := []struct {
		name       string
		card       *parser.AgentCard
		wantFields []string
	}{
		{
			name: "well-documented card passes",
			card: &parser.AgentCard{
				Description: "Provides multi-day weather forecasts and severe weather alerts.",
				Provider:    &parser.AgentProvider{Organization: "Example Corp", URL: "https://example.com"},
				Skills: []parser.AgentSkill{
					{
						ID:          "forecast",
						Name:        "Get Forecast",
						Description: "Returns a 5-day forecast for a given city.",
						Tags:        []string{"weather", "forecast"},
						Examples:    []string{"What is the weather in Warsaw?"},
					},
				},
			},
			wantFields: nil,
		},
		{
			name: "short description, missing provider, and incomplete skills reported",
			card: &parser.AgentCard{
				Description: "Weather",
				Skills: []parser.AgentSkill{
					{
						ID:          "s1",
						Description: "",
						Tags:        []string{"  "},
						Examples:    nil,
						Line:        12,
					},
					{
						ID:          "s2",
						Description: "Short",
						Tags:        []string{"ok"},
						Examples:    []string{"Run s2"},
						Line:        20,
					},
				},
				Lines: map[string]int{"description": 3},
			},
			wantFields: []string{
				"description",
				"provider",
				"skills[0].description",
				"skills[0].tags",
				"skills[0].examples",
				"skills[1].description",
			},
		},
		{
			name: "empty card description is left to A2A001",
			card: &parser.AgentCard{
				Description: "",
				Provider:    &parser.AgentProvider{Organization: "Example Corp"},
			},
			wantFields: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := A2A008{}.Check(tc.card)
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
