package rules

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/antoninalewicka/a2alint/internal/parser"
)

var semverPattern = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

// A2A001 verifies that required A2A Agent Card fields are present and formatted correctly.
type A2A001 struct{}

// ID returns the rule identifier.
func (A2A001) ID() string { return "A2A001" }

// Description returns a short summary of the rule.
func (A2A001) Description() string {
	return "Agent Card must define required A2A fields with valid URL and version formats"
}

// DefaultSeverity returns the default severity for A2A001.
func (A2A001) DefaultSeverity() Severity { return SeverityError }

// Check validates required fields, URL syntax, and semantic version fields on card.
func (A2A001) Check(card *parser.AgentCard) []Finding {
	var findings []Finding

	if strings.TrimSpace(card.Name) == "" {
		findings = append(findings, Finding{
			Message: `missing required field "name"`,
			Hint:    `Add a non-empty human-readable "name" for the agent`,
			Field:   "name",
			Line:    card.LineOf("name"),
		})
	}

	if strings.TrimSpace(card.Description) == "" {
		findings = append(findings, Finding{
			Message: `missing required field "description"`,
			Hint:    `Add a clear "description" explaining what the agent does`,
			Field:   "description",
			Line:    card.LineOf("description"),
		})
	}

	if strings.TrimSpace(card.URL) == "" {
		findings = append(findings, Finding{
			Message: `missing required field "url"`,
			Hint:    `Set "url" to the agent's primary HTTPS endpoint`,
			Field:   "url",
			Line:    card.LineOf("url"),
		})
	} else if !isValidHTTPURL(card.URL) {
		findings = append(findings, Finding{
			Message: fmt.Sprintf(`invalid URL %q in "url"`, card.URL),
			Hint:    `Use an absolute http(s) URL with a valid host (e.g. "https://agent.example.com/a2a")`,
			Field:   "url",
			Line:    card.LineOf("url"),
		})
	}

	if strings.TrimSpace(card.Version) == "" {
		findings = append(findings, Finding{
			Message: `missing required field "version"`,
			Hint:    `Set "version" using semantic versioning (e.g. "1.0.0")`,
			Field:   "version",
			Line:    card.LineOf("version"),
		})
	} else if !semverPattern.MatchString(strings.TrimSpace(card.Version)) {
		findings = append(findings, Finding{
			Message: fmt.Sprintf(`invalid semantic version %q in "version"`, card.Version),
			Hint:    `Use semantic versioning in MAJOR.MINOR.PATCH format (e.g. "1.0.0")`,
			Field:   "version",
			Line:    card.LineOf("version"),
		})
	}

	if pv := strings.TrimSpace(card.ProtocolVersion); pv != "" && !semverPattern.MatchString(pv) {
		findings = append(findings, Finding{
			Message: fmt.Sprintf(`invalid semantic version %q in "protocolVersion"`, card.ProtocolVersion),
			Hint:    `Use semantic versioning for "protocolVersion" (e.g. "0.3.0")`,
			Field:   "protocolVersion",
			Line:    card.LineOf("protocolVersion"),
		})
	}

	if len(card.Skills) == 0 {
		findings = append(findings, Finding{
			Message: `missing required field "skills" (must declare at least one skill)`,
			Hint:    `Add at least one entry to "skills" describing what the agent can do`,
			Field:   "skills",
			Line:    card.LineOf("skills"),
		})
	} else {
		for i, skill := range card.Skills {
			if strings.TrimSpace(skill.Name) == "" {
				findings = append(findings, Finding{
					Message: fmt.Sprintf(`missing required field "name" in skills[%d]`, i),
					Hint:    `Give every skill a non-empty human-readable "name"`,
					Field:   fmt.Sprintf("skills[%d].name", i),
					Line:    skill.Line,
				})
			}
		}
	}

	if u := strings.TrimSpace(card.DocumentationURL); u != "" && !isValidHTTPURL(u) {
		findings = append(findings, Finding{
			Message: fmt.Sprintf(`invalid URL %q in "documentationUrl"`, card.DocumentationURL),
			Hint:    `Use an absolute http(s) URL with a valid host`,
			Field:   "documentationUrl",
			Line:    card.LineOf("documentationUrl"),
		})
	}

	if u := strings.TrimSpace(card.IconURL); u != "" && !isValidHTTPURL(u) {
		findings = append(findings, Finding{
			Message: fmt.Sprintf(`invalid URL %q in "iconUrl"`, card.IconURL),
			Hint:    `Use an absolute http(s) URL with a valid host`,
			Field:   "iconUrl",
			Line:    card.LineOf("iconUrl"),
		})
	}

	if card.Provider != nil {
		if u := strings.TrimSpace(card.Provider.URL); u != "" && !isValidHTTPURL(u) {
			findings = append(findings, Finding{
				Message: fmt.Sprintf(`invalid URL %q in "provider.url"`, card.Provider.URL),
				Hint:    `Use an absolute http(s) URL with a valid host`,
				Field:   "provider.url",
				Line:    card.LineOf("provider"),
			})
		}
	}

	for i, iface := range card.AdditionalInterfaces {
		if strings.TrimSpace(iface.URL) == "" {
			findings = append(findings, Finding{
				Message: fmt.Sprintf(`missing required field "url" in additionalInterfaces[%d]`, i),
				Hint:    `Set "url" on every entry in "additionalInterfaces"`,
				Field:   fmt.Sprintf("additionalInterfaces[%d].url", i),
				Line:    iface.Line,
			})
		} else if !isValidHTTPURL(iface.URL) {
			findings = append(findings, Finding{
				Message: fmt.Sprintf(`invalid URL %q in additionalInterfaces[%d].url`, iface.URL, i),
				Hint:    `Use an absolute http(s) URL with a valid host`,
				Field:   fmt.Sprintf("additionalInterfaces[%d].url", i),
				Line:    iface.Line,
			})
		}
	}

	return findings
}

func isValidHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	return (scheme == "http" || scheme == "https") && u.Hostname() != ""
}
