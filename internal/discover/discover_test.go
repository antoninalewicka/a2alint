package discover

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestIsAgentCard(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{path: ".well-known/agent-card.json", want: true},
		{path: ".well-known/agent.json", want: true},
		{path: "agent-card.json", want: true},
		{path: "agent.json", want: true},
		{path: "services/weather/weather.agent-card.json", want: true},
		{path: "AGENT-CARD.JSON", want: true},
		{path: "package.json", want: false},
		{path: "agent-card.yaml", want: false},
		{path: "my-agent.json", want: false},
	}

	for _, tc := range tests {
		if got := IsAgentCard(tc.path); got != tc.want {
			t.Errorf("IsAgentCard(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestFindDirectoryWalkAndSkippedDirs(t *testing.T) {
	root := t.TempDir()

	files := []string{
		".well-known/agent-card.json",
		"services/billing/.well-known/agent.json",
		"services/weather/agent-card.json",
		"services/search/search.agent-card.json",
		"services/search/package.json",
		"node_modules/pkg/agent-card.json",
		".git/agent.json",
		"vendor/lib/agent-card.json",
	}
	for _, rel := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	got, err := Find([]string{root})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	want := []string{
		filepath.Join(root, ".well-known", "agent-card.json"),
		filepath.Join(root, "services", "billing", ".well-known", "agent.json"),
		filepath.Join(root, "services", "search", "search.agent-card.json"),
		filepath.Join(root, "services", "weather", "agent-card.json"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("Find(%q) =\n  %v\nwant:\n  %v", root, got, want)
	}
}

func TestFindExplicitFileAndDeduplication(t *testing.T) {
	root := t.TempDir()
	custom := filepath.Join(root, "custom-card.json")
	if err := os.WriteFile(custom, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := Find([]string{custom, custom})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 || got[0] != custom {
		t.Fatalf("got %v, want [%s]", got, custom)
	}
}

func TestFindMissingPathReturnsError(t *testing.T) {
	if _, err := Find([]string{filepath.Join(t.TempDir(), "does-not-exist")}); err == nil {
		t.Fatal("expected error for missing path, got nil")
	}
}
