package rules

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/antoninalewicka/a2alint/internal/parser"
)

const minDescriptionLength = 10

// A2A008 checks discovery metadata quality (descriptions, tags, examples, and provider).
type A2A008 struct{}

// ID returns the rule identifier.
func (A2A008) ID() string { return "A2A008" }

// Description returns a short summary of the rule.
func (A2A008) Description() string {
	return "Agent Card and skills should provide rich discovery metadata (descriptions, tags, examples, provider)"
}

// DefaultSeverity returns the default severity for A2A008.
func (A2A008) DefaultSeverity() Severity { return SeverityWarning }

// Check inspects card-level and skill-level discovery metadata for completeness.
func (A2A008) Check(card *parser.AgentCard) []Finding {
	var findings []Finding

	if desc := strings.TrimSpace(card.Description); desc != "" && utf8.RuneCountInString(desc) < minDescriptionLength {
		findings = append(findings, Finding{
			Message: fmt.Sprintf(`agent "description" is too short (%d chars, recommend at least %d)`, utf8.RuneCountInString(desc), minDescriptionLength),
			Hint:    `Provide a descriptive summary so orchestrators and registries can route tasks accurately`,
			Field:   "description",
			Line:    card.LineOf("description"),
		})
	}

	if card.Provider == nil || strings.TrimSpace(card.Provider.Organization) == "" {
		findings = append(findings, Finding{
			Message: `missing "provider.organization" metadata`,
			Hint:    `Declare "provider" with an "organization" (and optional "url") to establish agent ownership`,
			Field:   "provider",
			Line:    card.LineOf("provider"),
		})
	}

	for i, skill := range card.Skills {
		desc := strings.TrimSpace(skill.Description)
		switch {
		case desc == "":
			findings = append(findings, Finding{
				Message: fmt.Sprintf(`skills[%d] is missing a "description"`, i),
				Hint:    `Describe what the skill does so callers know when to invoke it`,
				Field:   fmt.Sprintf("skills[%d].description", i),
				Line:    skill.Line,
			})
		case utf8.RuneCountInString(desc) < minDescriptionLength:
			findings = append(findings, Finding{
				Message: fmt.Sprintf(`skills[%d].description is too short (%d chars, recommend at least %d)`, i, utf8.RuneCountInString(desc), minDescriptionLength),
				Hint:    `Expand the skill description to clarify inputs, outputs, and intended use`,
				Field:   fmt.Sprintf("skills[%d].description", i),
				Line:    skill.Line,
			})
		}

		if !hasNonEmptyEntry(skill.Tags) {
			findings = append(findings, Finding{
				Message: fmt.Sprintf(`skills[%d] has no "tags"`, i),
				Hint:    `Add at least one tag to improve skill search and categorization`,
				Field:   fmt.Sprintf("skills[%d].tags", i),
				Line:    skill.Line,
			})
		}

		if !hasNonEmptyEntry(skill.Examples) {
			findings = append(findings, Finding{
				Message: fmt.Sprintf(`skills[%d] has no "examples"`, i),
				Hint:    `Include at least one example prompt or query demonstrating how to call this skill`,
				Field:   fmt.Sprintf("skills[%d].examples", i),
				Line:    skill.Line,
			})
		}
	}

	return findings
}

func hasNonEmptyEntry(items []string) bool {
	for _, item := range items {
		if strings.TrimSpace(item) != "" {
			return true
		}
	}
	return false
}
