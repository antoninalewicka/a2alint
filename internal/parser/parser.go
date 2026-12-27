// Package parser parses A2A Agent Card files into a normalized model.
package parser

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"github.com/antoninalewicka/jsonc"
)

// AgentCard represents a parsed A2A Agent Card document.
type AgentCard struct {
	Path                              string                    `json:"-"`
	Name                              string                    `json:"name"`
	Description                       string                    `json:"description"`
	URL                               string                    `json:"url"`
	Version                           string                    `json:"version"`
	ProtocolVersion                   string                    `json:"protocolVersion"`
	PreferredTransport                string                    `json:"preferredTransport"`
	DocumentationURL                  string                    `json:"documentationUrl"`
	IconURL                           string                    `json:"iconUrl"`
	Provider                          *AgentProvider            `json:"provider"`
	Capabilities                      AgentCapabilities         `json:"capabilities"`
	SecuritySchemes                   map[string]SecurityScheme `json:"securitySchemes"`
	Security                          []map[string][]string     `json:"security"`
	DefaultInputModes                 []string                  `json:"defaultInputModes"`
	DefaultOutputModes                []string                  `json:"defaultOutputModes"`
	Skills                            []AgentSkill              `json:"skills"`
	SupportsAuthenticatedExtendedCard *bool                     `json:"supportsAuthenticatedExtendedCard"`
	AdditionalInterfaces              []AgentInterface          `json:"additionalInterfaces"`

	// Lines maps top-level JSON field names to their 1-based line numbers.
	Lines map[string]int `json:"-"`
	// Raw holds the comment-stripped JSON bytes used for parsing.
	Raw []byte `json:"-"`
}

// LineOf returns the 1-based line number of a top-level JSON field, or 0 if absent.
func (c *AgentCard) LineOf(field string) int {
	if c == nil || c.Lines == nil {
		return 0
	}
	return c.Lines[field]
}

// AgentProvider describes the organization providing the agent.
type AgentProvider struct {
	Organization string `json:"organization"`
	URL          string `json:"url"`
}

// AgentCapabilities declares optional A2A protocol features supported by the agent.
type AgentCapabilities struct {
	Streaming              *bool            `json:"streaming"`
	PushNotifications      *bool            `json:"pushNotifications"`
	StateTransitionHistory *bool            `json:"stateTransitionHistory"`
	Extensions             []AgentExtension `json:"extensions"`
}

// AgentExtension describes a protocol extension declared in agent capabilities.
type AgentExtension struct {
	URI         string         `json:"uri"`
	Description string         `json:"description"`
	Required    bool           `json:"required"`
	Params      map[string]any `json:"params"`
}

// SecurityScheme describes an authentication scheme (OpenAPI 3.0 Security Scheme Object).
type SecurityScheme struct {
	Name             string      `json:"-"`
	Type             string      `json:"type"`
	Description      string      `json:"description"`
	In               string      `json:"in"`
	KeyName          string      `json:"name"`
	Scheme           string      `json:"scheme"`
	BearerFormat     string      `json:"bearerFormat"`
	OpenIDConnectURL string      `json:"openIdConnectUrl"`
	Flows            *OAuthFlows `json:"flows"`
	Line             int         `json:"-"`
}

// OAuthFlows holds OAuth 2.0 flow configurations for a security scheme.
type OAuthFlows struct {
	Implicit          *OAuthFlow `json:"implicit"`
	Password          *OAuthFlow `json:"password"`
	ClientCredentials *OAuthFlow `json:"clientCredentials"`
	AuthorizationCode *OAuthFlow `json:"authorizationCode"`
}

// OAuthFlow describes a single OAuth 2.0 flow configuration.
type OAuthFlow struct {
	AuthorizationURL string            `json:"authorizationUrl"`
	TokenURL         string            `json:"tokenUrl"`
	RefreshURL       string            `json:"refreshUrl"`
	Scopes           map[string]string `json:"scopes"`
}

// AgentSkill represents a discrete capability advertised by an agent.
type AgentSkill struct {
	ID          string                `json:"id"`
	Name        string                `json:"name"`
	Description string                `json:"description"`
	Tags        []string              `json:"tags"`
	Examples    []string              `json:"examples"`
	InputModes  []string              `json:"inputModes"`
	OutputModes []string              `json:"outputModes"`
	Security    []map[string][]string `json:"security"`
	Line        int                   `json:"-"`
}

// AgentInterface describes an additional transport endpoint exposed by the agent.
type AgentInterface struct {
	URL       string `json:"url"`
	Transport string `json:"transport"`
	Line      int    `json:"-"`
}

// ParseFile reads and parses an A2A Agent Card file from disk.
func ParseFile(path string) (*AgentCard, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return Parse(path, data)
}

// Parse parses raw A2A Agent Card bytes (JSON or JSONC) into an AgentCard.
func Parse(path string, data []byte) (*AgentCard, error) {
	clean := jsonc.ToJSON(data)
	trimmed := bytes.TrimSpace(clean)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("parse %s: expected JSON object", path)
	}

	var card AgentCard
	if err := json.Unmarshal(clean, &card); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}

	idx := indexLines(clean)

	card.Path = path
	card.Raw = clean
	card.Lines = idx.fields
	for name, scheme := range card.SecuritySchemes {
		scheme.Name = name
		scheme.Line = idx.securitySchemes[name]
		card.SecuritySchemes[name] = scheme
	}
	for i := range card.Skills {
		if i < len(idx.skills) {
			card.Skills[i].Line = idx.skills[i]
		}
	}
	for i := range card.AdditionalInterfaces {
		if i < len(idx.interfaces) {
			card.AdditionalInterfaces[i].Line = idx.interfaces[i]
		}
	}

	return &card, nil
}
