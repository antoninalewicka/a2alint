package rules

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/antoninalewicka/a2alint/internal/parser"
)

var validSkillIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]*$`)

// A2A002 verifies that every skill has a unique, non-empty, well-formed ID.
type A2A002 struct{}

// ID returns the rule identifier.
func (A2A002) ID() string { return "A2A002" }

// Description returns a short summary of the rule.
func (A2A002) Description() string {
	return "Agent Card skills must have unique, non-empty, well-formed IDs"
}

// DefaultSeverity returns the default severity for A2A002.
func (A2A002) DefaultSeverity() Severity { return SeverityError }

// Check inspects card skills for empty, malformed, or duplicate IDs.
func (A2A002) Check(card *parser.AgentCard) []Finding {
	var findings []Finding
	seen := make(map[string]int, len(card.Skills))

	for i, skill := range card.Skills {
		id := strings.TrimSpace(skill.ID)
		field := fmt.Sprintf("skills[%d].id", i)

		if id == "" {
			findings = append(findings, Finding{
				Message: fmt.Sprintf(`missing or empty "id" in skills[%d]`, i),
				Hint:    `Assign a unique, stable identifier to each skill (e.g. "get-forecast")`,
				Field:   field,
				Line:    skill.Line,
			})
			continue
		}

		if !validSkillIDPattern.MatchString(id) {
			findings = append(findings, Finding{
				Message: fmt.Sprintf(`invalid skill ID %q in skills[%d]`, skill.ID, i),
				Hint:    `Use an identifier starting with a letter or digit containing only letters, digits, ".", "_", ":", "/", or "-"`,
				Field:   field,
				Line:    skill.Line,
			})
		}

		if firstIdx, dup := seen[id]; dup {
			findings = append(findings, Finding{
				Message: fmt.Sprintf(`duplicate skill ID %q (first defined at skills[%d])`, id, firstIdx),
				Hint:    `Give every skill a distinct "id" so callers can address skills unambiguously`,
				Field:   field,
				Line:    skill.Line,
			})
		} else {
			seen[id] = i
		}
	}

	return findings
}
