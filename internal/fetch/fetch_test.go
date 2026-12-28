package fetch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const sampleCardJSON = `{
  "name": "Live Agent",
  "description": "Serves live agent card responses.",
  "url": "https://agent.example.com/a2a",
  "version": "1.0.0",
  "skills": [{"id": "ping", "name": "Ping"}]
}`

func TestFetchWellKnownAgentCard(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/agent-card.json" {
			http.NotFound(w, r)
			return
		}
		if got := r.Header.Get("Accept"); got != "application/json" {
			t.Errorf("Accept header = %q, want application/json", got)
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(sampleCardJSON))
	}))
	defer srv.Close()

	res, err := Fetch(context.Background(), srv.URL, Options{Client: srv.Client()})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want 200", res.StatusCode)
	}
	if !strings.HasSuffix(res.URL, "/.well-known/agent-card.json") {
		t.Errorf("unexpected resolved URL: %q", res.URL)
	}
	if res.Card == nil || res.Card.Name != "Live Agent" || res.Card.Path != res.URL {
		t.Fatalf("unexpected parsed card: %+v", res.Card)
	}
}

func TestFetchFallbackToLegacyAgentJSON(t *testing.T) {
	var requested []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested = append(requested, r.URL.Path)
		if r.URL.Path == "/.well-known/agent.json" {
			w.Header().Set("Content-Type", "application/a2a+json")
			_, _ = w.Write([]byte(sampleCardJSON))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	res, err := Fetch(context.Background(), srv.URL+"/", Options{Client: srv.Client()})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(requested) != 2 || requested[0] != "/.well-known/agent-card.json" || requested[1] != "/.well-known/agent.json" {
		t.Fatalf("unexpected request sequence: %v", requested)
	}
	if !strings.HasSuffix(res.URL, "/.well-known/agent.json") {
		t.Errorf("unexpected resolved URL: %q", res.URL)
	}
}

func TestFetchCustomPathAndExplicitURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/custom-card.json" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(sampleCardJSON))
	}))
	defer srv.Close()

	res, err := Fetch(context.Background(), srv.URL, Options{
		Path:   "v1/custom-card.json",
		Client: srv.Client(),
	})
	if err != nil {
		t.Fatalf("custom path fetch failed: %v", err)
	}
	if res.Card.Name != "Live Agent" {
		t.Errorf("unexpected card name: %q", res.Card.Name)
	}

	res2, err := Fetch(context.Background(), srv.URL+"/v1/custom-card.json", Options{Client: srv.Client()})
	if err != nil {
		t.Fatalf("explicit URL fetch failed: %v", err)
	}
	if res2.Card.Name != "Live Agent" {
		t.Errorf("unexpected card name: %q", res2.Card.Name)
	}
}

func TestFetchErrors(t *testing.T) {
	t.Run("invalid URLs", func(t *testing.T) {
		for _, raw := range []string{"", "ftp://example.com", "not-a-url", "https:///no-host"} {
			if _, err := Fetch(context.Background(), raw, Options{}); err == nil {
				t.Errorf("expected error for %q, got nil", raw)
			}
		}
	})

	t.Run("non-JSON Content-Type rejected", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html>not json</html>"))
		}))
		defer srv.Close()

		if _, err := Fetch(context.Background(), srv.URL, Options{Client: srv.Client()}); err == nil {
			t.Fatal("expected error for text/html Content-Type")
		}
	})

	t.Run("HTTP 500 does not fall back", func(t *testing.T) {
		calls := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls++
			http.Error(w, "boom", http.StatusInternalServerError)
		}))
		defer srv.Close()

		if _, err := Fetch(context.Background(), srv.URL, Options{Client: srv.Client()}); err == nil {
			t.Fatal("expected error for HTTP 500")
		}
		if calls != 1 {
			t.Errorf("got %d requests, want 1", calls)
		}
	})

	t.Run("timeout enforced", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(150 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(sampleCardJSON))
		}))
		defer srv.Close()

		if _, err := Fetch(context.Background(), srv.URL, Options{Timeout: 20 * time.Millisecond}); err == nil {
			t.Fatal("expected timeout error, got nil")
		}
	})
}
