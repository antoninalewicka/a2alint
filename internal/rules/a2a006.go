package rules

import (
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/antoninalewicka/a2alint/internal/parser"
)

var secretValuePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b`),
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
	regexp.MustCompile(`\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b`),
	regexp.MustCompile(`\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b`),
	regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\bxox[bpa]-[A-Za-z0-9-]{10,}\b`),
	regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{30,}\b`),
	regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{16,}\b`),
	regexp.MustCompile(`\bnpm_[A-Za-z0-9]{20,}\b`),
	regexp.MustCompile(`-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
}

var sensitiveParamTokens = []string{
	"SECRET", "TOKEN", "PASSWORD", "PASSWD", "API_KEY", "APIKEY",
	"ACCESS_KEY", "PRIVATE_KEY", "CREDENTIAL", "AUTHORIZATION",
	"BEARER",
}

// A2A006 detects hardcoded secrets, API keys, private keys, or embedded credentials in an Agent Card.
type A2A006 struct{}

// ID returns the rule identifier.
func (A2A006) ID() string { return "A2A006" }

// Description returns a short summary of the rule.
func (A2A006) Description() string {
	return "Agent Card must not contain hardcoded secrets, tokens, private keys, or embedded URL credentials"
}

// DefaultSeverity returns the default severity for A2A006.
func (A2A006) DefaultSeverity() Severity { return SeverityError }

// Check scans URLs, descriptions, examples, security schemes, and extension params for leaked secrets.
func (A2A006) Check(card *parser.AgentCard) []Finding {
	var findings []Finding

	for _, target := range allURLTargets(card) {
		raw := strings.TrimSpace(target.raw)
		if raw == "" {
			continue
		}
		if hasEmbeddedURLCredentials(raw) {
			findings = append(findings, Finding{
				Message: fmt.Sprintf(`%s contains embedded credentials in URL`, target.field),
				Hint:    `Remove username/password or token from the URL and declare authentication via "securitySchemes"`,
				Field:   target.field,
				Line:    target.line,
			})
			continue
		}
		if containsSecretValue(raw) {
			findings = append(findings, secretFinding(target.field, target.line))
		}
	}

	if containsSecretValue(card.Description) {
		findings = append(findings, secretFinding("description", card.LineOf("description")))
	}

	for _, name := range slices.Sorted(maps.Keys(card.SecuritySchemes)) {
		scheme := card.SecuritySchemes[name]
		if containsSecretValue(scheme.Description) {
			findings = append(findings, secretFinding(fmt.Sprintf("securitySchemes.%s.description", name), scheme.Line))
		}
		if containsSecretValue(scheme.KeyName) {
			findings = append(findings, secretFinding(fmt.Sprintf("securitySchemes.%s.name", name), scheme.Line))
		}
	}

	for i, skill := range card.Skills {
		if containsSecretValue(skill.Description) {
			findings = append(findings, secretFinding(fmt.Sprintf("skills[%d].description", i), skill.Line))
		}
		for j, ex := range skill.Examples {
			if containsSecretValue(ex) {
				findings = append(findings, secretFinding(fmt.Sprintf("skills[%d].examples[%d]", i, j), skill.Line))
			}
		}
	}

	capLine := card.LineOf("capabilities")
	for i, ext := range card.Capabilities.Extensions {
		if containsSecretValue(ext.Description) {
			findings = append(findings, secretFinding(fmt.Sprintf("capabilities.extensions[%d].description", i), capLine))
		}
		findings = append(findings, checkParamsForSecrets(
			fmt.Sprintf("capabilities.extensions[%d].params", i),
			ext.Params,
			capLine,
		)...)
	}

	return findings
}

func secretFinding(field string, line int) Finding {
	return Finding{
		Message: fmt.Sprintf(`possible hardcoded secret detected in %s`, field),
		Hint:    `Agent Cards are public discovery documents; remove literal secrets and rotate any exposed credentials`,
		Field:   field,
		Line:    line,
	}
}

func hasEmbeddedURLCredentials(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return false
	}
	return u.User.String() != ""
}

func containsSecretValue(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return false
	}
	for _, pat := range secretValuePatterns {
		if pat.MatchString(trimmed) {
			return true
		}
	}
	return false
}

func checkParamsForSecrets(prefix string, params map[string]any, line int) []Finding {
	var findings []Finding
	for _, key := range slices.Sorted(maps.Keys(params)) {
		field := prefix + "." + key
		val := params[key]
		switch v := val.(type) {
		case string:
			trimmed := strings.TrimSpace(v)
			if trimmed == "" || isPlaceholder(trimmed) {
				continue
			}
			if containsSecretValue(trimmed) || isSensitiveParamKey(key) {
				findings = append(findings, secretFinding(field, line))
			}
		case map[string]any:
			findings = append(findings, checkParamsForSecrets(field, v, line)...)
		case []any:
			for idx, elem := range v {
				if s, ok := elem.(string); ok && containsSecretValue(s) {
					findings = append(findings, secretFinding(fmt.Sprintf("%s[%d]", field, idx), line))
				}
			}
		}
	}
	return findings
}

func isSensitiveParamKey(key string) bool {
	upper := strings.ToUpper(key)
	for _, tok := range sensitiveParamTokens {
		if strings.Contains(upper, tok) {
			return true
		}
	}
	return false
}

func isPlaceholder(val string) bool {
	if strings.HasPrefix(val, "${") && strings.HasSuffix(val, "}") {
		return true
	}
	if strings.HasPrefix(val, "<") && strings.HasSuffix(val, ">") {
		return true
	}
	return false
}
