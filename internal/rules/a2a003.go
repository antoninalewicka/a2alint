package rules

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/antoninalewicka/a2alint/internal/parser"
)

var validSecuritySchemeTypes = map[string]struct{}{
	"apiKey":        {},
	"http":          {},
	"oauth2":        {},
	"openIdConnect": {},
	"mutualTLS":     {},
}

// A2A003 checks that security requirements reference defined securitySchemes with valid types.
type A2A003 struct{}

// ID returns the rule identifier.
func (A2A003) ID() string { return "A2A003" }

// Description returns a short summary of the rule.
func (A2A003) Description() string {
	return "Security requirements must reference schemes defined in securitySchemes"
}

// DefaultSeverity returns the default severity for A2A003.
func (A2A003) DefaultSeverity() Severity { return SeverityWarning }

// Check validates securityScheme types and references in card-level and skill-level security.
func (A2A003) Check(card *parser.AgentCard) []Finding {
	var findings []Finding

	for _, name := range slices.Sorted(maps.Keys(card.SecuritySchemes)) {
		scheme := card.SecuritySchemes[name]
		schemeType := strings.TrimSpace(scheme.Type)
		if _, ok := validSecuritySchemeTypes[schemeType]; !ok {
			findings = append(findings, Finding{
				Message: fmt.Sprintf(`securitySchemes.%s has invalid or missing type %q`, name, scheme.Type),
				Hint:    `Use a valid OpenAPI/A2A security scheme type: apiKey, http, oauth2, openIdConnect, or mutualTLS`,
				Field:   fmt.Sprintf("securitySchemes.%s.type", name),
				Line:    scheme.Line,
			})
		}
	}

	secLine := card.LineOf("security")
	for i, req := range card.Security {
		for _, schemeName := range slices.Sorted(maps.Keys(req)) {
			if _, ok := card.SecuritySchemes[schemeName]; !ok {
				findings = append(findings, Finding{
					Message: fmt.Sprintf(`security[%d] references undefined security scheme %q`, i, schemeName),
					Hint:    fmt.Sprintf(`Define %q under "securitySchemes" or remove the dangling reference`, schemeName),
					Field:   fmt.Sprintf("security[%d].%s", i, schemeName),
					Line:    secLine,
				})
			}
		}
	}

	for si, skill := range card.Skills {
		for ri, req := range skill.Security {
			for _, schemeName := range slices.Sorted(maps.Keys(req)) {
				if _, ok := card.SecuritySchemes[schemeName]; !ok {
					findings = append(findings, Finding{
						Message: fmt.Sprintf(`skills[%d].security[%d] references undefined security scheme %q`, si, ri, schemeName),
						Hint:    fmt.Sprintf(`Define %q under "securitySchemes" or remove the dangling reference`, schemeName),
						Field:   fmt.Sprintf("skills[%d].security[%d].%s", si, ri, schemeName),
						Line:    skill.Line,
					})
				}
			}
		}
	}

	return findings
}
