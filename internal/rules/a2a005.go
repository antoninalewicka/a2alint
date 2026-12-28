package rules

import (
	"fmt"
	"maps"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/antoninalewicka/a2alint/internal/parser"
)

var cloudMetadataHosts = []string{
	"169.254.169.254",
	"169.254.170.2",
	"fd00:ec2::254",
	"metadata.google.internal",
	"metadata.goog",
	"100.100.100.200",
}

// A2A005 detects cloud instance metadata endpoints and private/internal IP targets (SSRF risk).
type A2A005 struct{}

// ID returns the rule identifier.
func (A2A005) ID() string { return "A2A005" }

// Description returns a short summary of the rule.
func (A2A005) Description() string {
	return "Agent Card URLs must not target cloud metadata endpoints or private/internal IP addresses"
}

// DefaultSeverity returns the default severity for A2A005.
func (A2A005) DefaultSeverity() Severity { return SeverityError }

// Check inspects all Agent Card URLs for cloud metadata hosts and private/link-local IP addresses.
func (A2A005) Check(card *parser.AgentCard) []Finding {
	var findings []Finding
	for _, target := range allURLTargets(card) {
		raw := strings.TrimSpace(target.raw)
		if raw == "" {
			continue
		}
		if host := findMetadataHost(raw); host != "" {
			findings = append(findings, Finding{
				Message: fmt.Sprintf(`%s references cloud metadata endpoint %q`, target.field, host),
				Hint:    `Remove cloud metadata addresses to prevent SSRF and cloud credential exposure`,
				Field:   target.field,
				Line:    target.line,
			})
			continue
		}
		if ip := findPrivateIPHost(raw); ip != "" {
			findings = append(findings, Finding{
				Message: fmt.Sprintf(`%s targets private or internal IP address %q`, target.field, ip),
				Hint:    `Use a public HTTPS hostname rather than a private, link-local, or unspecified IP address`,
				Field:   target.field,
				Line:    target.line,
			})
		}
	}
	return findings
}

func allURLTargets(card *parser.AgentCard) []urlTarget {
	targets := cardURLTargets(card)
	for _, name := range slices.Sorted(maps.Keys(card.SecuritySchemes)) {
		scheme := card.SecuritySchemes[name]
		if scheme.OpenIDConnectURL != "" {
			targets = append(targets, urlTarget{
				field: fmt.Sprintf("securitySchemes.%s.openIdConnectUrl", name),
				raw:   scheme.OpenIDConnectURL,
				line:  scheme.Line,
			})
		}
		if scheme.Flows == nil {
			continue
		}
		for _, flow := range namedOAuthFlows(scheme.Flows) {
			if flow.cfg == nil {
				continue
			}
			prefix := fmt.Sprintf("securitySchemes.%s.flows.%s", name, flow.name)
			if flow.cfg.AuthorizationURL != "" {
				targets = append(targets, urlTarget{
					field: prefix + ".authorizationUrl",
					raw:   flow.cfg.AuthorizationURL,
					line:  scheme.Line,
				})
			}
			if flow.cfg.TokenURL != "" {
				targets = append(targets, urlTarget{
					field: prefix + ".tokenUrl",
					raw:   flow.cfg.TokenURL,
					line:  scheme.Line,
				})
			}
			if flow.cfg.RefreshURL != "" {
				targets = append(targets, urlTarget{
					field: prefix + ".refreshUrl",
					raw:   flow.cfg.RefreshURL,
					line:  scheme.Line,
				})
			}
		}
	}
	return targets
}

type namedFlow struct {
	name string
	cfg  *parser.OAuthFlow
}

func namedOAuthFlows(flows *parser.OAuthFlows) []namedFlow {
	return []namedFlow{
		{name: "authorizationCode", cfg: flows.AuthorizationCode},
		{name: "clientCredentials", cfg: flows.ClientCredentials},
		{name: "implicit", cfg: flows.Implicit},
		{name: "password", cfg: flows.Password},
	}
}

func findMetadataHost(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
		h := strings.ToLower(u.Hostname())
		for _, meta := range cloudMetadataHosts {
			if h == meta {
				return meta
			}
		}
	}
	lower := strings.ToLower(raw)
	for _, meta := range cloudMetadataHosts {
		if strings.Contains(lower, meta) {
			return meta
		}
	}
	return ""
}

func findPrivateIPHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return ""
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsLoopback() {
		return ""
	}
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return host
	}
	return ""
}
