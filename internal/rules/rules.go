// Package rules defines the lint rule interface, findings model, and execution engine for a2alint.
package rules

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/antoninalewicka/a2alint/internal/parser"
)

// Severity indicates the impact level of a lint finding.
type Severity string

const (
	// SeverityInfo marks informational findings.
	SeverityInfo Severity = "info"
	// SeverityWarning marks non-blocking warnings.
	SeverityWarning Severity = "warning"
	// SeverityError marks schema or security violations.
	SeverityError Severity = "error"
)

// Rank returns a numeric weight used to compare severities.
func (s Severity) Rank() int {
	switch s {
	case SeverityError:
		return 3
	case SeverityWarning:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// ParseSeverity converts a case-insensitive severity name into a Severity value.
func ParseSeverity(raw string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(SeverityError):
		return SeverityError, nil
	case string(SeverityWarning):
		return SeverityWarning, nil
	case string(SeverityInfo):
		return SeverityInfo, nil
	default:
		return "", fmt.Errorf("unknown severity %q (expected error, warning, or info)", raw)
	}
}

// Finding represents a single issue reported by a rule.
type Finding struct {
	RuleID   string   `json:"ruleId"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
	Hint     string   `json:"hint,omitempty"`
	File     string   `json:"file"`
	Field    string   `json:"field,omitempty"`
	Line     int      `json:"line,omitempty"`
}

// Rule inspects a parsed A2A Agent Card and reports findings.
type Rule interface {
	ID() string
	Description() string
	DefaultSeverity() Severity
	Check(card *parser.AgentCard) []Finding
}

// Runner executes a set of rules against parsed A2A Agent Cards.
type Runner struct {
	rules []Rule
}

// NewRunner creates a Runner with the provided rules.
func NewRunner(rules ...Rule) *Runner {
	return &Runner{rules: append([]Rule(nil), rules...)}
}

// Rules returns a copy of the registered rules.
func (r *Runner) Rules() []Rule {
	return append([]Rule(nil), r.rules...)
}

// Run executes all registered rules on card and returns deterministically sorted findings.
func (r *Runner) Run(card *parser.AgentCard) []Finding {
	if card == nil {
		return nil
	}

	var out []Finding
	for _, rule := range r.rules {
		for _, f := range rule.Check(card) {
			if f.RuleID == "" {
				f.RuleID = rule.ID()
			}
			if f.Severity == "" {
				f.Severity = rule.DefaultSeverity()
			}
			if f.File == "" {
				f.File = card.Path
			}
			out = append(out, f)
		}
	}

	sortFindings(out)
	return out
}

// HasFindingsAtOrAbove reports whether any finding meets or exceeds threshold.
func HasFindingsAtOrAbove(findings []Finding, threshold Severity) bool {
	minRank := threshold.Rank()
	for _, f := range findings {
		if f.Severity.Rank() >= minRank {
			return true
		}
	}
	return false
}

func sortFindings(findings []Finding) {
	slices.SortFunc(findings, func(a, b Finding) int {
		return cmp.Or(
			cmp.Compare(a.File, b.File),
			cmp.Compare(a.Line, b.Line),
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.Field, b.Field),
			cmp.Compare(a.Message, b.Message),
		)
	})
}

// All returns the full set of built-in rules in ID order.
func All() []Rule {
	return []Rule{
		A2A001{},
		A2A002{},
		A2A003{},
		A2A004{},
		A2A005{},
		A2A006{},
		A2A007{},
		A2A008{},
		A2A009{},
	}
}
