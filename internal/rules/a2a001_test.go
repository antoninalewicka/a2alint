package rules

import (
	"testing"

	"github.com/antoninalewicka/a2alint/internal/parser"
)

func TestA2A001(t *testing.T) {
	tests := []struct {
		name       string
		card       *parser.AgentCard
		wantFields []string
	}{
		{
			name: "valid card passes",
			card: &parser.AgentCard{
				Name:             "Weather Agent",
				Description:      "Returns weather forecasts.",
				URL:              "https://weather.example.com/a2a",
				Version:          "1.2.3-beta.1+build.4",
				ProtocolVersion:  "0.3.0",
				DocumentationURL: "https://weather.example.com/docs",
				IconURL:          "https://weather.example.com/icon.png",
				Provider:         &parser.AgentProvider{Organization: "Example", URL: "https://example.com"},
				Skills:           []parser.AgentSkill{{ID: "forecast", Name: "Forecast"}},
				AdditionalInterfaces: []parser.AgentInterface{
					{URL: "https://weather.example.com/grpc", Transport: "GRPC"},
				},
			},
			wantFields: nil,
		},
		{
			name:       "empty card reports all required fields",
			card:       &parser.AgentCard{},
			wantFields: []string{"name", "description", "url", "version", "skills"},
		},
		{
			name: "invalid URLs and versions reported",
			card: &parser.AgentCard{
				Name:             "Bad Agent",
				Description:      "Has bad URLs and versions.",
				URL:              "ftp://example.com/a2a",
				Version:          "v1.0",
				ProtocolVersion:  "latest",
				DocumentationURL: "/relative/docs",
				IconURL:          "not-a-url",
				Provider:         &parser.AgentProvider{Organization: "Org", URL: "://bad"},
				Skills:           []parser.AgentSkill{{ID: "s1", Name: ""}},
				AdditionalInterfaces: []parser.AgentInterface{
					{URL: ""},
					{URL: "http:///no-host"},
				},
			},
			wantFields: []string{
				"url",
				"version",
				"protocolVersion",
				"skills[0].name",
				"documentationUrl",
				"iconUrl",
				"provider.url",
				"additionalInterfaces[0].url",
				"additionalInterfaces[1].url",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := A2A001{}.Check(tc.card)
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
