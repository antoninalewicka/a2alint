package parser

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseFullAgentCard(t *testing.T) {
	input := `{
  "name": "Weather Agent",
  "description": "Provides weather forecasts.",
  "url": "https://weather.example.com/a2a",
  "version": "1.2.0",
  "protocolVersion": "0.3.0",
  "preferredTransport": "JSONRPC",
  "documentationUrl": "https://weather.example.com/docs",
  "iconUrl": "https://weather.example.com/icon.png",
  "provider": {
    "organization": "Example Corp",
    "url": "https://example.com"
  },
  "capabilities": {
    "streaming": true,
    "pushNotifications": false,
    "stateTransitionHistory": true
  },
  "securitySchemes": {
    "bearerAuth": {
      "type": "http",
      "scheme": "bearer",
      "bearerFormat": "JWT"
    },
    "oauth": {
      "type": "oauth2",
      "flows": {
        "clientCredentials": {
          "tokenUrl": "https://auth.example.com/token",
          "scopes": {"weather:read": "Read forecasts"}
        }
      }
    }
  },
  "security": [
    {"bearerAuth": []}
  ],
  "defaultInputModes": ["text/plain"],
  "defaultOutputModes": ["application/json"],
  "skills": [
    {
      "id": "forecast",
      "name": "Get Forecast",
      "description": "Returns a 5-day forecast.",
      "tags": ["weather", "forecast"],
      "examples": ["What is the weather in Warsaw?"],
      "inputModes": ["text/plain"],
      "outputModes": ["application/json"]
    }
  ],
  "supportsAuthenticatedExtendedCard": true,
  "additionalInterfaces": [
    {
      "url": "https://weather.example.com/grpc",
      "transport": "GRPC"
    }
  ]
}`

	card, err := Parse("agent-card.json", []byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if card.Path != "agent-card.json" || card.Name != "Weather Agent" || card.Version != "1.2.0" {
		t.Errorf("unexpected top-level metadata: path=%q name=%q version=%q", card.Path, card.Name, card.Version)
	}
	if card.Provider == nil || card.Provider.Organization != "Example Corp" {
		t.Errorf("unexpected provider: %+v", card.Provider)
	}
	if card.Capabilities.Streaming == nil || !*card.Capabilities.Streaming {
		t.Errorf("expected capabilities.streaming=true, got %v", card.Capabilities.Streaming)
	}
	if card.SupportsAuthenticatedExtendedCard == nil || !*card.SupportsAuthenticatedExtendedCard {
		t.Errorf("expected supportsAuthenticatedExtendedCard=true")
	}

	bearer, ok := card.SecuritySchemes["bearerAuth"]
	if !ok || bearer.Name != "bearerAuth" || bearer.Type != "http" || bearer.Scheme != "bearer" {
		t.Errorf("unexpected bearerAuth scheme: %+v", bearer)
	}
	oauth, ok := card.SecuritySchemes["oauth"]
	if !ok || oauth.Flows == nil || oauth.Flows.ClientCredentials == nil ||
		oauth.Flows.ClientCredentials.TokenURL != "https://auth.example.com/token" {
		t.Errorf("unexpected oauth scheme: %+v", oauth)
	}

	if len(card.Skills) != 1 || card.Skills[0].ID != "forecast" {
		t.Fatalf("unexpected skills: %+v", card.Skills)
	}
	if len(card.AdditionalInterfaces) != 1 || card.AdditionalInterfaces[0].Transport != "GRPC" {
		t.Fatalf("unexpected additionalInterfaces: %+v", card.AdditionalInterfaces)
	}
}

func TestParseLineTracking(t *testing.T) {
	input := `{
  "name": "Line Test",
  "url": "https://example.com/a2a",
  "securitySchemes": {
    "apiKey": {
      "type": "apiKey",
      "in": "header",
      "name": "X-API-Key"
    },
    "bearer": {
      "type": "http",
      "scheme": "bearer"
    }
  },
  "skills": [
    {
      "id": "s1",
      "name": "Skill 1"
    },
    {
      "id": "s2",
      "name": "Skill 2"
    }
  ],
  "additionalInterfaces": [
    {
      "url": "https://example.com/rest",
      "transport": "HTTP+JSON"
    }
  ]
}`

	card, err := Parse("agent-card.json", []byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if got := card.LineOf("name"); got != 2 {
		t.Errorf("LineOf(name) = %d, want 2", got)
	}
	if got := card.LineOf("url"); got != 3 {
		t.Errorf("LineOf(url) = %d, want 3", got)
	}
	if got := card.LineOf("missing"); got != 0 {
		t.Errorf("LineOf(missing) = %d, want 0", got)
	}
	if got := card.SecuritySchemes["apiKey"].Line; got != 5 {
		t.Errorf("securitySchemes[apiKey].Line = %d, want 5", got)
	}
	if got := card.SecuritySchemes["bearer"].Line; got != 10 {
		t.Errorf("securitySchemes[bearer].Line = %d, want 10", got)
	}
	if len(card.Skills) != 2 || card.Skills[0].Line != 16 || card.Skills[1].Line != 20 {
		t.Errorf("unexpected skill lines: %+v", card.Skills)
	}
	if len(card.AdditionalInterfaces) != 1 || card.AdditionalInterfaces[0].Line != 26 {
		t.Errorf("unexpected interface lines: %+v", card.AdditionalInterfaces)
	}
}

func TestParseJSONC(t *testing.T) {
	input := `{
  // Agent metadata
  "name": "JSONC Agent",
  /* Multi-line
     comment */
  "url": "https://example.com/v1//a2a", // keep URL intact
  "description": "/* not a comment */",
  "skills": [
    {
      "id": "demo",
      "name": "Demo",
    },
  ],
}`

	card, err := Parse("agent-card.json", []byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if card.URL != "https://example.com/v1//a2a" {
		t.Errorf("URL corrupted: %q", card.URL)
	}
	if card.Description != "/* not a comment */" {
		t.Errorf("Description corrupted: %q", card.Description)
	}
	if got := card.LineOf("url"); got != 6 {
		t.Errorf("LineOf(url) = %d, want 6", got)
	}
	if len(card.Skills) != 1 || card.Skills[0].Line != 9 {
		t.Errorf("unexpected skills: %+v", card.Skills)
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{name: "invalid JSON", input: `{invalid`},
		{name: "empty input", input: `   `},
		{name: "null root", input: `null`},
		{name: "array root", input: `[{"name": "a"}]`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse("bad.json", []byte(tc.input)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestParseNullCollections(t *testing.T) {
	input := `{
  "name": "Minimal",
  "securitySchemes": null,
  "skills": null,
  "additionalInterfaces": null
}`

	card, err := Parse("minimal.json", []byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if card.LineOf("name") != 2 || card.LineOf("skills") != 4 {
		t.Errorf("unexpected lines: %+v", card.Lines)
	}
}

func TestParseFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent-card.json")
	if err := os.WriteFile(path, []byte(`{"name":"Disk Agent","url":"https://example.com"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	card, err := ParseFile(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if card.Path != path || card.Name != "Disk Agent" {
		t.Fatalf("unexpected card: %+v", card)
	}

	if _, err := ParseFile(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
}
