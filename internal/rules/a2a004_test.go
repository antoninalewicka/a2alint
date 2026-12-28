package rules

import (
	"testing"

	"github.com/antoninalewicka/a2alint/internal/parser"
)

func TestA2A004(t *testing.T) {
	tests := []struct {
		name       string
		card       *parser.AgentCard
		wantFields []string
	}{
		{
			name: "https and localhost http URLs pass",
			card: &parser.AgentCard{
				URL:              "https://agent.example.com/a2a",
				DocumentationURL: "https://agent.example.com/docs",
				IconURL:          "http://localhost:8080/icon.png",
				Provider:         &parser.AgentProvider{URL: "http://127.0.0.1:3000"},
				AdditionalInterfaces: []parser.AgentInterface{
					{URL: "http://[::1]:9000/grpc", Transport: "GRPC", Line: 15},
					{URL: "http://dev.localhost/rest", Transport: "HTTP+JSON", Line: 19},
				},
			},
			wantFields: nil,
		},
		{
			name: "remote http URLs reported",
			card: &parser.AgentCard{
				URL:              "http://agent.example.com/a2a",
				DocumentationURL: "http://docs.example.com",
				IconURL:          "http://cdn.example.com/icon.png",
				Provider:         &parser.AgentProvider{URL: "http://example.com"},
				AdditionalInterfaces: []parser.AgentInterface{
					{URL: "http://grpc.example.com", Transport: "GRPC", Line: 20},
				},
				Lines: map[string]int{
					"url":              3,
					"documentationUrl": 6,
					"iconUrl":          7,
					"provider":         8,
				},
			},
			wantFields: []string{
				"url",
				"documentationUrl",
				"iconUrl",
				"provider.url",
				"additionalInterfaces[0].url",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := A2A004{}.Check(tc.card)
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
