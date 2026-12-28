package rules

import (
	"testing"

	"github.com/antoninalewicka/a2alint/internal/parser"
)

func TestA2A005(t *testing.T) {
	tests := []struct {
		name       string
		card       *parser.AgentCard
		wantFields []string
	}{
		{
			name: "public hosts and localhost pass",
			card: &parser.AgentCard{
				URL:              "https://agent.example.com/a2a",
				DocumentationURL: "http://localhost:8080/docs",
				IconURL:          "http://127.0.0.1:8080/icon.png",
				SecuritySchemes: map[string]parser.SecurityScheme{
					"oidc": {
						Name:             "oidc",
						Type:             "openIdConnect",
						OpenIDConnectURL: "https://auth.example.com/.well-known/openid-configuration",
					},
				},
			},
			wantFields: nil,
		},
		{
			name: "cloud metadata endpoints reported",
			card: &parser.AgentCard{
				URL:              "http://169.254.169.254/latest/meta-data/",
				DocumentationURL: "http://metadata.google.internal/computeMetadata/v1/",
				AdditionalInterfaces: []parser.AgentInterface{
					{URL: "http://[fd00:ec2::254]/latest/api/token", Line: 18},
				},
				SecuritySchemes: map[string]parser.SecurityScheme{
					"oauth": {
						Name: "oauth",
						Type: "oauth2",
						Line: 10,
						Flows: &parser.OAuthFlows{
							ClientCredentials: &parser.OAuthFlow{
								TokenURL: "http://100.100.100.200/latest/meta-data/",
							},
						},
					},
				},
			},
			wantFields: []string{
				"url",
				"documentationUrl",
				"additionalInterfaces[0].url",
				"securitySchemes.oauth.flows.clientCredentials.tokenUrl",
			},
		},
		{
			name: "private and unspecified IP addresses reported",
			card: &parser.AgentCard{
				URL:              "https://10.0.0.5/a2a",
				DocumentationURL: "https://192.168.1.10/docs",
				IconURL:          "https://172.16.0.2/icon.png",
				Provider:         &parser.AgentProvider{URL: "https://0.0.0.0/"},
				AdditionalInterfaces: []parser.AgentInterface{
					{URL: "https://[fe80::1]/grpc", Line: 22},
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
			got := A2A005{}.Check(tc.card)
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
