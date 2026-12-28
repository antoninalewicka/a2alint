package rules

import (
	"testing"

	"github.com/antoninalewicka/a2alint/internal/parser"
)

func TestA2A006(t *testing.T) {
	tests := []struct {
		name       string
		card       *parser.AgentCard
		wantFields []string
	}{
		{
			name: "clean card and placeholder params pass",
			card: &parser.AgentCard{
				Name:        "Safe Agent",
				Description: "Provides forecasts. Authenticate using your own API key.",
				URL:         "https://agent.example.com/a2a",
				SecuritySchemes: map[string]parser.SecurityScheme{
					"apiKey": {Name: "apiKey", Type: "apiKey", In: "header", KeyName: "X-API-Key"},
				},
				Skills: []parser.AgentSkill{
					{
						ID:          "forecast",
						Description: "Get weather forecast for a city.",
						Examples:    []string{"What is the weather in Krakow?"},
					},
				},
				Capabilities: parser.AgentCapabilities{
					Extensions: []parser.AgentExtension{
						{
							URI: "https://example.com/ext",
							Params: map[string]any{
								"api_key": "${API_KEY}",
								"token":   "<your-token>",
							},
						},
					},
				},
			},
			wantFields: nil,
		},
		{
			name: "embedded URL credentials and leaked tokens reported",
			card: &parser.AgentCard{
				Description: "Use key sk-proj-abcdefghijklmnopqrstuvwxyz1234 to call me",
				URL:         "https://admin:supersecret@agent.example.com/a2a",
				SecuritySchemes: map[string]parser.SecurityScheme{
					"apiKey": {
						Name:    "apiKey",
						Type:    "apiKey",
						KeyName: "ghp_1234567890abcdefghijklmnopqrstuv",
						Line:    10,
					},
				},
				Skills: []parser.AgentSkill{
					{
						ID:       "s1",
						Examples: []string{"Authorization: AKIAIOSFODNN7EXAMPLE"},
						Line:     20,
					},
				},
				Capabilities: parser.AgentCapabilities{
					Extensions: []parser.AgentExtension{
						{
							URI: "https://example.com/ext",
							Params: map[string]any{
								"client_secret": "hardcoded-value-123",
							},
						},
					},
				},
			},
			wantFields: []string{
				"url",
				"description",
				"securitySchemes.apiKey.name",
				"skills[0].examples[0]",
				"capabilities.extensions[0].params.client_secret",
			},
		},
		{
			name: "private key and JWT in descriptions reported",
			card: &parser.AgentCard{
				Description: "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA",
				Skills: []parser.AgentSkill{
					{
						ID:          "jwt",
						Description: "Sample eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
					},
				},
			},
			wantFields: []string{"description", "skills[0].description"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := A2A006{}.Check(tc.card)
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
