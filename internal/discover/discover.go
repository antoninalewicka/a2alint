// Package discover locates A2A Agent Card files in files and directories.
package discover

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

var skippedDirs = map[string]struct{}{
	".git":         {},
	"node_modules": {},
	"vendor":       {},
	".venv":        {},
	"venv":         {},
	"dist":         {},
	"build":        {},
	"target":       {},
	".next":        {},
	".cache":       {},
}

// Find resolves explicit file paths and walks directories for A2A Agent Card files.
// When targets is empty, it defaults to scanning the current directory.
func Find(targets []string) ([]string, error) {
	if len(targets) == 0 {
		targets = []string{"."}
	}

	seen := make(map[string]struct{})
	var files []string
	add := func(path string) {
		clean := filepath.Clean(path)
		if _, ok := seen[clean]; ok {
			return
		}
		seen[clean] = struct{}{}
		files = append(files, clean)
	}

	for _, target := range targets {
		info, err := os.Stat(target)
		if err != nil {
			return nil, fmt.Errorf("stat %s: %w", target, err)
		}
		if !info.IsDir() {
			add(target)
			continue
		}

		root := filepath.Clean(target)
		err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if path != root {
					if _, skip := skippedDirs[d.Name()]; skip {
						return filepath.SkipDir
					}
				}
				return nil
			}
			if IsAgentCard(path) {
				add(path)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("walk %s: %w", target, err)
		}
	}

	slices.Sort(files)
	return files, nil
}

// IsAgentCard reports whether path matches a known A2A Agent Card filename.
func IsAgentCard(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	switch base {
	case "agent-card.json", "agent.json":
		return true
	default:
		return strings.HasSuffix(base, ".agent-card.json")
	}
}
