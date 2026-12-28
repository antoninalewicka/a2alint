// Package fetch retrieves and validates live A2A Agent Cards over HTTP(S).
package fetch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/antoninalewicka/a2alint/internal/parser"
)

const (
	// DefaultTimeout is the default HTTP request timeout for live checks.
	DefaultTimeout = 10 * time.Second
	// MaxBodyBytes caps the response body size read from a remote endpoint (2 MiB).
	MaxBodyBytes = 2 << 20
	// DefaultUserAgent is sent in the User-Agent header when none is provided.
	DefaultUserAgent = "a2alint"
)

// DefaultPaths lists the well-known A2A Agent Card paths tried in order.
var DefaultPaths = []string{
	"/.well-known/agent-card.json",
	"/.well-known/agent.json",
}

// Options configures live Agent Card fetching.
type Options struct {
	// Path overrides the well-known path when fetching a base URL.
	Path string
	// Timeout sets the HTTP client timeout (defaults to DefaultTimeout).
	Timeout time.Duration
	// Client overrides the underlying HTTP client when non-nil.
	Client *http.Client
	// UserAgent sets the HTTP User-Agent header (defaults to DefaultUserAgent).
	UserAgent string
}

// Result contains the fetched HTTP metadata and parsed AgentCard.
type Result struct {
	URL         string
	StatusCode  int
	ContentType string
	Card        *parser.AgentCard
}

// Fetch retrieves an A2A Agent Card from targetURL and parses it.
// If targetURL has no path (or "/") and opts.Path is empty, Fetch tries
// /.well-known/agent-card.json and falls back to /.well-known/agent.json on 404.
func Fetch(ctx context.Context, targetURL string, opts Options) (*Result, error) {
	candidates, err := resolveCandidateURLs(targetURL, opts.Path)
	if err != nil {
		return nil, err
	}

	client := opts.Client
	if client == nil {
		timeout := opts.Timeout
		if timeout <= 0 {
			timeout = DefaultTimeout
		}
		client = &http.Client{Timeout: timeout}
	}

	ua := strings.TrimSpace(opts.UserAgent)
	if ua == "" {
		ua = DefaultUserAgent
	}

	var lastErr error
	for i, candidate := range candidates {
		res, status, fetchErr := fetchOnce(ctx, client, candidate, ua)
		if fetchErr == nil {
			return res, nil
		}
		lastErr = fetchErr
		if status == http.StatusNotFound && i+1 < len(candidates) {
			continue
		}
		return nil, fetchErr
	}

	return nil, lastErr
}

func resolveCandidateURLs(rawURL, customPath string) ([]string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, errors.New("target URL is required")
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid target URL %q: %w", rawURL, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid target URL %q: expected absolute http(s) URL with host", rawURL)
	}

	if p := strings.TrimSpace(customPath); p != "" {
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		clone := *u
		clone.Path = p
		clone.RawQuery = ""
		clone.Fragment = ""
		return []string{clone.String()}, nil
	}

	if u.Path != "" && u.Path != "/" {
		return []string{u.String()}, nil
	}

	urls := make([]string, 0, len(DefaultPaths))
	for _, p := range DefaultPaths {
		clone := *u
		clone.Path = p
		clone.RawQuery = ""
		clone.Fragment = ""
		urls = append(urls, clone.String())
	}
	return urls, nil
}

func fetchOnce(ctx context.Context, client *http.Client, targetURL, userAgent string) (*Result, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("build request for %s: %w", targetURL, err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("fetch %s: %w", targetURL, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("fetch %s: unexpected HTTP status %d", targetURL, resp.StatusCode)
	}

	ct := resp.Header.Get("Content-Type")
	if !isJSONContentType(ct) {
		return nil, resp.StatusCode, fmt.Errorf("fetch %s: expected JSON Content-Type, got %q", targetURL, ct)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes+1))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("read %s: %w", targetURL, err)
	}
	if len(body) > MaxBodyBytes {
		return nil, resp.StatusCode, fmt.Errorf("fetch %s: response exceeds maximum size of %d bytes", targetURL, MaxBodyBytes)
	}

	finalURL := targetURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	card, err := parser.Parse(finalURL, body)
	if err != nil {
		return nil, resp.StatusCode, err
	}

	return &Result{
		URL:         finalURL,
		StatusCode:  resp.StatusCode,
		ContentType: ct,
		Card:        card,
	}, resp.StatusCode, nil
}

func isJSONContentType(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(trimmed)
	if err != nil {
		return false
	}
	return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
}
