package rules

import (
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/antoninalewicka/a2alint/internal/parser"
)

// A2A007 checks for missing authentication on remote agents and weak or insecure auth schemes.
type A2A007 struct{}

// ID returns the rule identifier.
func (A2A007) ID() string { return "A2A007" }

// Description returns a short summary of the rule.
func (A2A007) Description() string {
	return "Remote agents should declare strong authentication over HTTPS"
}

// DefaultSeverity returns the default severity for A2A007.
func (A2A007) DefaultSeverity() Severity { return SeverityWarning }

// Check inspects card-level auth presence and individual securitySchemes for insecure configurations.
func (A2A007) Check(card *parser.AgentCard) []Finding {
	var findings []Finding

	if isRemoteURL(card.URL) && len(card.SecuritySchemes) == 0 && len(card.Security) == 0 {
		findings = append(findings, Finding{
			Message: `remote agent declares no authentication ("securitySchemes" and "security" are empty)`,
			Hint:    `Define at least one scheme in "securitySchemes" (e.g. OAuth 2.0, OIDC, bearer JWT, or mTLS) and reference it in "security"`,
			Field:   "securitySchemes",
			Line:    card.LineOf("url"),
		})
	}

	for _, name := range slices.Sorted(maps.Keys(card.SecuritySchemes)) {
		scheme := card.SecuritySchemes[name]
		findings = append(findings, checkSecurityScheme(name, scheme)...)
	}

	return findings
}

func checkSecurityScheme(name string, scheme parser.SecurityScheme) []Finding {
	var findings []Finding
	schemeType := strings.TrimSpace(scheme.Type)

	switch schemeType {
	case "apiKey":
		if strings.EqualFold(strings.TrimSpace(scheme.In), "query") {
			findings = append(findings, Finding{
				Message: fmt.Sprintf(`securitySchemes.%s passes API key in URL query string ("in": "query")`, name),
				Hint:    `Pass API keys in HTTP headers ("in": "header") so credentials are not leaked in access logs or proxies`,
				Field:   fmt.Sprintf("securitySchemes.%s.in", name),
				Line:    scheme.Line,
			})
		}
	case "http":
		if strings.EqualFold(strings.TrimSpace(scheme.Scheme), "basic") {
			findings = append(findings, Finding{
				Message: fmt.Sprintf(`securitySchemes.%s uses HTTP Basic authentication`, name),
				Hint:    `Prefer short-lived bearer tokens (JWT/OAuth 2.0) or mutualTLS over static HTTP Basic credentials`,
				Field:   fmt.Sprintf("securitySchemes.%s.scheme", name),
				Line:    scheme.Line,
			})
		}
	case "openIdConnect":
		if isRemoteHTTPURL(scheme.OpenIDConnectURL) {
			findings = append(findings, Finding{
				Message: fmt.Sprintf(`securitySchemes.%s.openIdConnectUrl uses unencrypted http:// URL %q`, name, scheme.OpenIDConnectURL),
				Hint:    `Serve OpenID Connect discovery over https://`,
				Field:   fmt.Sprintf("securitySchemes.%s.openIdConnectUrl", name),
				Line:    scheme.Line,
			})
		}
	case "oauth2":
		if scheme.Flows == nil {
			return findings
		}
		if scheme.Flows.Implicit != nil {
			findings = append(findings, Finding{
				Message: fmt.Sprintf(`securitySchemes.%s uses deprecated OAuth 2.0 "implicit" flow`, name),
				Hint:    `Use "authorizationCode" (with PKCE) or "clientCredentials" instead of the deprecated implicit flow`,
				Field:   fmt.Sprintf("securitySchemes.%s.flows.implicit", name),
				Line:    scheme.Line,
			})
		}
		if scheme.Flows.Password != nil {
			findings = append(findings, Finding{
				Message: fmt.Sprintf(`securitySchemes.%s uses deprecated OAuth 2.0 "password" flow`, name),
				Hint:    `Use "authorizationCode" (with PKCE) or "clientCredentials" instead of the legacy password grant`,
				Field:   fmt.Sprintf("securitySchemes.%s.flows.password", name),
				Line:    scheme.Line,
			})
		}
		for _, flow := range namedOAuthFlows(scheme.Flows) {
			if flow.cfg == nil {
				continue
			}
			prefix := fmt.Sprintf("securitySchemes.%s.flows.%s", name, flow.name)
			if isRemoteHTTPURL(flow.cfg.AuthorizationURL) {
				findings = append(findings, insecureOAuthURLFinding(prefix+".authorizationUrl", flow.cfg.AuthorizationURL, scheme.Line))
			}
			if isRemoteHTTPURL(flow.cfg.TokenURL) {
				findings = append(findings, insecureOAuthURLFinding(prefix+".tokenUrl", flow.cfg.TokenURL, scheme.Line))
			}
			if isRemoteHTTPURL(flow.cfg.RefreshURL) {
				findings = append(findings, insecureOAuthURLFinding(prefix+".refreshUrl", flow.cfg.RefreshURL, scheme.Line))
			}
		}
	}

	return findings
}

func insecureOAuthURLFinding(field, rawURL string, line int) Finding {
	return Finding{
		Message: fmt.Sprintf(`%s uses unencrypted http:// URL %q`, field, rawURL),
		Hint:    `OAuth 2.0 endpoints must use https:// to protect authorization codes and tokens in transit`,
		Field:   field,
		Line:    line,
	}
}

func isRemoteURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	host := u.Hostname()
	return host != "" && !isLoopbackHost(host)
}

func isRemoteHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	host := u.Hostname()
	return host != "" && !isLoopbackHost(host)
}
