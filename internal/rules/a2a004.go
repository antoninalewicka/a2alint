package rules

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/antoninalewicka/a2alint/internal/parser"
)

// A2A004 detects unencrypted http:// URLs pointing to non-localhost hosts.
type A2A004 struct{}

// ID returns the rule identifier.
func (A2A004) ID() string { return "A2A004" }

// Description returns a short summary of the rule.
func (A2A004) Description() string {
	return "Agent Card URLs must use https:// instead of plaintext http:// for remote hosts"
}

// DefaultSeverity returns the default severity for A2A004.
func (A2A004) DefaultSeverity() Severity { return SeverityError }

type urlTarget struct {
	field string
	raw   string
	line  int
}

// Check inspects Agent Card endpoints and metadata URLs for unencrypted remote http:// schemes.
func (A2A004) Check(card *parser.AgentCard) []Finding {
	var findings []Finding
	for _, target := range cardURLTargets(card) {
		raw := strings.TrimSpace(target.raw)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || !strings.EqualFold(u.Scheme, "http") {
			continue
		}
		host := u.Hostname()
		if host == "" || isLoopbackHost(host) {
			continue
		}
		findings = append(findings, Finding{
			Message: fmt.Sprintf(`%s uses unencrypted http:// URL %q`, target.field, raw),
			Hint:    `Use https:// for remote endpoints to protect agent traffic and credentials in transit`,
			Field:   target.field,
			Line:    target.line,
		})
	}
	return findings
}

func cardURLTargets(card *parser.AgentCard) []urlTarget {
	targets := []urlTarget{
		{field: "url", raw: card.URL, line: card.LineOf("url")},
		{field: "documentationUrl", raw: card.DocumentationURL, line: card.LineOf("documentationUrl")},
		{field: "iconUrl", raw: card.IconURL, line: card.LineOf("iconUrl")},
	}
	if card.Provider != nil {
		targets = append(targets, urlTarget{
			field: "provider.url",
			raw:   card.Provider.URL,
			line:  card.LineOf("provider"),
		})
	}
	for i, iface := range card.AdditionalInterfaces {
		targets = append(targets, urlTarget{
			field: fmt.Sprintf("additionalInterfaces[%d].url", i),
			raw:   iface.URL,
			line:  iface.Line,
		})
	}
	return targets
}

func isLoopbackHost(host string) bool {
	lower := strings.ToLower(strings.TrimSpace(host))
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return true
	}
	if ip := net.ParseIP(lower); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}
