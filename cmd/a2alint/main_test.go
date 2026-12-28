package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/antoninalewicka/a2alint/internal/rules"
)

const validCardJSON = `{
  "name": "Weather Agent",
  "description": "Provides multi-day weather forecasts and severe weather alerts.",
  "url": "https://weather.example.com/a2a",
  "version": "1.0.0",
  "provider": {
    "organization": "Example Corp",
    "url": "https://example.com"
  },
  "securitySchemes": {
    "bearerAuth": {
      "type": "http",
      "scheme": "bearer"
    }
  },
  "security": [{"bearerAuth": []}],
  "defaultInputModes": ["text/plain"],
  "defaultOutputModes": ["application/json"],
  "skills": [
    {
      "id": "forecast",
      "name": "Get Forecast",
      "description": "Returns a 5-day forecast for the requested city.",
      "tags": ["weather"],
      "examples": ["What is the weather in Warsaw?"]
    }
  ]
}`

const insecureCardJSON = `{
  "name": "Insecure Agent",
  "description": "Uses plaintext HTTP without authentication.",
  "url": "http://agent.example.com/a2a",
  "version": "1.0.0",
  "provider": {
    "organization": "Example Corp"
  },
  "skills": [
    {
      "id": "ping",
      "name": "Ping",
      "description": "Responds to health check pings.",
      "tags": ["health"],
      "examples": ["ping"]
    }
  ]
}`

func TestRunVersionAndHelp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--version"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("--version exit code = %d, want %d", code, exitOK)
	}
	if !strings.HasPrefix(stdout.String(), "a2alint ") {
		t.Errorf("unexpected version output: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--help"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("--help exit code = %d, want %d", code, exitOK)
	}
	if !strings.Contains(stderr.String(), "a2alint check") {
		t.Errorf("expected check subcommand in usage:\n%s", stderr.String())
	}
}

func TestRunStaticCleanAndFindings(t *testing.T) {
	dir := t.TempDir()
	cleanPath := filepath.Join(dir, "agent-card.json")
	if err := os.WriteFile(cleanPath, []byte(validCardJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{cleanPath}, &stdout, &stderr); code != exitOK {
		t.Fatalf("clean card exit code = %d, want %d (stderr=%q stdout=%q)", code, exitOK, stderr.String(), stdout.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("expected empty text output for clean card, got %q", stdout.String())
	}

	badPath := filepath.Join(dir, "bad.agent-card.json")
	if err := os.WriteFile(badPath, []byte(insecureCardJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--format", "json", badPath}, &stdout, &stderr); code != exitFindings {
		t.Fatalf("insecure card exit code = %d, want %d", code, exitFindings)
	}

	var findings []rules.Finding
	if err := json.Unmarshal(stdout.Bytes(), &findings); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, stdout.String())
	}
	if len(findings) == 0 {
		t.Fatal("expected findings for insecure card")
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--fail-on", "never", "--format", "sarif", badPath}, &stdout, &stderr); code != exitOK {
		t.Fatalf("--fail-on never exit code = %d, want %d", code, exitOK)
	}
	if !strings.Contains(stdout.String(), `"version": "2.1.0"`) {
		t.Errorf("expected SARIF 2.1.0 output:\n%s", stdout.String())
	}
}

func TestRunStaticWithConfig(t *testing.T) {
	dir := t.TempDir()
	cardPath := filepath.Join(dir, "agent-card.json")
	cfgPath := filepath.Join(dir, ".a2alint.yaml")
	if err := os.WriteFile(cardPath, []byte(insecureCardJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte("ignore:\n  - A2A004\n  - A2A007\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"--config", cfgPath, cardPath}, &stdout, &stderr); code != exitOK {
		t.Fatalf("suppressed card exit code = %d, want %d (stdout=%q stderr=%q)", code, exitOK, stdout.String(), stderr.String())
	}
}

func TestRunCheckSubcommand(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/agent-card.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(validCardJSON))
		case "/insecure.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(insecureCardJSON))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	if code := run([]string{"check", srv.URL}, &stdout, &stderr); code != exitOK {
		t.Fatalf("clean live check exit code = %d, want %d (stderr=%q stdout=%q)", code, exitOK, stderr.String(), stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"check", "--path", "/insecure.json", "--format", "json", srv.URL}, &stdout, &stderr); code != exitFindings {
		t.Fatalf("insecure live check exit code = %d, want %d (stderr=%q)", code, exitFindings, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"ruleId": "A2A004"`) {
		t.Errorf("expected A2A004 in live check JSON output:\n%s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"check"}, &stdout, &stderr); code != exitError {
		t.Fatalf("check without URL exit code = %d, want %d", code, exitError)
	}
}

func TestRunInvalidFlags(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--format", "xml"}, &stdout, &stderr); code != exitError {
		t.Fatalf("invalid format exit code = %d, want %d", code, exitError)
	}

	stderr.Reset()
	if code := run([]string{"--fail-on", "critical"}, &stdout, &stderr); code != exitError {
		t.Fatalf("invalid fail-on exit code = %d, want %d", code, exitError)
	}
}
