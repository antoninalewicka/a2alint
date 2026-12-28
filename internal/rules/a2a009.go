package rules

import (
	"fmt"
	"mime"
	"strings"

	"github.com/antoninalewicka/a2alint/internal/parser"
)

var validTopLevelMediaTypes = map[string]struct{}{
	"application": {},
	"audio":       {},
	"example":     {},
	"font":        {},
	"image":       {},
	"message":     {},
	"model":       {},
	"multipart":   {},
	"text":        {},
	"video":       {},
	"*":           {},
}

// A2A009 validates MIME types declared in inputModes and outputModes.
type A2A009 struct{}

// ID returns the rule identifier.
func (A2A009) ID() string { return "A2A009" }

// Description returns a short summary of the rule.
func (A2A009) Description() string {
	return "Input and output modes must be valid MIME media types (type/subtype)"
}

// DefaultSeverity returns the default severity for A2A009.
func (A2A009) DefaultSeverity() Severity { return SeverityWarning }

// Check inspects defaultInputModes, defaultOutputModes, and per-skill inputModes/outputModes.
func (A2A009) Check(card *parser.AgentCard) []Finding {
	var findings []Finding

	findings = append(findings, checkModeList("defaultInputModes", card.DefaultInputModes, card.LineOf("defaultInputModes"))...)
	findings = append(findings, checkModeList("defaultOutputModes", card.DefaultOutputModes, card.LineOf("defaultOutputModes"))...)

	for i, skill := range card.Skills {
		findings = append(findings, checkModeList(fmt.Sprintf("skills[%d].inputModes", i), skill.InputModes, skill.Line)...)
		findings = append(findings, checkModeList(fmt.Sprintf("skills[%d].outputModes", i), skill.OutputModes, skill.Line)...)
	}

	return findings
}

func checkModeList(field string, modes []string, line int) []Finding {
	var findings []Finding
	for i, mode := range modes {
		if !isValidMIMEType(mode) {
			findings = append(findings, Finding{
				Message: fmt.Sprintf(`invalid MIME type %q in %s[%d]`, mode, field, i),
				Hint:    `Use a standard MIME media type in "type/subtype" format (e.g. "text/plain", "application/json")`,
				Field:   fmt.Sprintf("%s[%d]", field, i),
				Line:    line,
			})
		}
	}
	return findings
}

func isValidMIMEType(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(trimmed)
	if err != nil {
		return false
	}
	top, sub, ok := strings.Cut(mediaType, "/")
	if !ok || top == "" || sub == "" || strings.Contains(sub, "/") {
		return false
	}
	if strings.HasPrefix(top, "x-") {
		return true
	}
	_, valid := validTopLevelMediaTypes[top]
	return valid
}
