package rules

import (
	"testing"

	"github.com/antoninalewicka/a2alint/internal/parser"
)

func TestA2A007(t *testing.T) {
	tests := []struct {
		name       string
		card       *parser.AgentCard
		wantFields []string
	}{
		{
			name: "localhost without auth passes",
			card: &parser.AgentCard{
				URL: "http://localhost:8080/a2a",
			},
			wantFields: nil,
		},
		{
			name: "remote agent with strong HTTPS OAuth2 passes",
			card: &parser.AgentCard{
				URL: "https://agent.example.com/a2a",
				SecuritySchemes: map[string]parser.SecurityScheme{
					"oauth": {
						Name: "oauth",
						Type: "oauth2",
						Flows: &parser.OAuthFlows{
							ClientCredentials: &parser.OAuthFlow{
								TokenURL: "https://auth.example.com/token",
							},
						},
					},
				},
				Security: []map[string][]string{{"oauth": {}}},
			},
			wantFields: nil,
		},
		{
			name: "remote agent without auth reported",
			card: &parser.AgentCard{
				URL:   "https://agent.example.com/a2a",
				Lines: map[string]int{"url": 4},
			},
			wantFields: []string{"securitySchemes"},
		},
		{
			name: "weak schemes and HTTP auth URLs reported",
			card: &parser.AgentCard{
				URL: "https://agent.example.com/a2a",
				SecuritySchemes: map[string]parser.SecurityScheme{
					"basic": {Name: "basic", Type: "http", Scheme: "Basic", Line: 5},
					"oauth": {
						Name: "oauth",
						Type: "oauth2",
						Line: 10,
						Flows: &parser.OAuthFlows{
							Implicit: &parser.OAuthFlow{
								AuthorizationURL: "http://auth.example.com/authorize",
							},
							Password: &parser.OAuthFlow{
								TokenURL: "http://auth.example.com/token",
							},
						},
					},
					"oidc": {
						Name:             "oidc",
						Type:             "openIdConnect",
						OpenIDConnectURL: "http://auth.example.com/.well-known/openid-configuration",
						Line:             20,
					},
					"qkey": {Name: "qkey", Type: "apiKey", In: "query", KeyName: "api_key", Line: 25},
				},
			},
			wantFields: []string{
				"securitySchemes.basic.scheme",
				"securitySchemes.oauth.flows.implicit",
				"securitySchemes.oauth.flows.password",
				"securitySchemes.oauth.flows.implicit.authorizationUrl",
				"securitySchemes.oauth.flows.password.tokenUrl",
				"securitySchemes.oidc.openIdConnectUrl",
				"securitySchemes.qkey.in",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := A2A007{}.Check(tc.card)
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
