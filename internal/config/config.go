// Package config loads and evaluates .a2alint.yaml configuration files.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// DefaultFileName is the default configuration file name in a repository root.
const DefaultFileName = ".a2alint.yaml"

// Config represents the .a2alint.yaml configuration.
type Config struct {
	Ignore       []string                `yaml:"ignore"`
	Severity     map[string]string       `yaml:"severity"`
	AllowedHosts []string                `yaml:"allowed_hosts"`
	Files        map[string]RuleOverride `yaml:"files"`
}

// RuleOverride configures rule suppressions for a specific file pattern.
type RuleOverride struct {
	Ignore []string `yaml:"ignore"`
}

// LoadFile reads and parses a YAML configuration file from disk.
func LoadFile(filePath string) (*Config, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", filePath, err)
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("parse config %s: %w", filePath, err)
	}
	return cfg, nil
}

// Parse decodes YAML bytes into a Config, rejecting unknown fields and invalid severity values.
func Parse(data []byte) (*Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if err := validateSeverities(cfg.Severity); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// IsIgnored reports whether ruleID is suppressed globally or for file.
func (c *Config) IsIgnored(ruleID, file string) bool {
	if c == nil {
		return false
	}
	if containsRule(c.Ignore, ruleID) {
		return true
	}
	normFile := filepath.ToSlash(filepath.Clean(file))
	for pattern, override := range c.Files {
		if matchFile(pattern, normFile) && containsRule(override.Ignore, ruleID) {
			return true
		}
	}
	return false
}

// SeverityOverride returns a configured severity override for ruleID, if any.
func (c *Config) SeverityOverride(ruleID string) (string, bool) {
	if c == nil || len(c.Severity) == 0 {
		return "", false
	}
	for id, sev := range c.Severity {
		if strings.EqualFold(strings.TrimSpace(id), ruleID) {
			return strings.ToLower(strings.TrimSpace(sev)), true
		}
	}
	return "", false
}

// IsHostAllowed reports whether host matches any configured allowed_hosts entry.
func (c *Config) IsHostAllowed(host string) bool {
	if c == nil || host == "" {
		return false
	}
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, entry := range c.AllowedHosts {
		p := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(entry), "."))
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:] // keeps leading dot, e.g. ".corp.internal"
			if strings.HasSuffix(h, suffix) && len(h) > len(suffix) {
				return true
			}
			continue
		}
		if h == p {
			return true
		}
	}
	return false
}

func validateSeverities(severities map[string]string) error {
	for ruleID, raw := range severities {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "error", "warning", "info":
		default:
			return fmt.Errorf("invalid severity %q for rule %q (expected error, warning, or info)", raw, ruleID)
		}
	}
	return nil
}

func containsRule(list []string, ruleID string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), ruleID) {
			return true
		}
	}
	return false
}

func matchFile(pattern, normFile string) bool {
	normPattern := filepath.ToSlash(filepath.Clean(pattern))
	if normPattern == normFile {
		return true
	}
	if ok, _ := path.Match(normPattern, normFile); ok {
		return true
	}
	if !strings.Contains(normPattern, "/") {
		if ok, _ := path.Match(normPattern, path.Base(normFile)); ok {
			return true
		}
	}
	return false
}
