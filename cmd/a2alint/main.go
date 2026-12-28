// Command a2alint lints and validates A2A Agent Card files and live endpoints.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/antoninalewicka/a2alint/internal/config"
	"github.com/antoninalewicka/a2alint/internal/discover"
	"github.com/antoninalewicka/a2alint/internal/fetch"
	"github.com/antoninalewicka/a2alint/internal/format"
	"github.com/antoninalewicka/a2alint/internal/parser"
	"github.com/antoninalewicka/a2alint/internal/rules"
)

const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2
)

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "check" {
		return runCheck(args[1:], stdout, stderr)
	}
	return runLint(args, stdout, stderr)
}

func runLint(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("a2alint", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		formatFlag  = fs.String("format", "text", "output format: text, json, sarif")
		configFlag  = fs.String("config", "", "path to .a2alint.yaml configuration file")
		failOnFlag  = fs.String("fail-on", "error", "minimum severity that causes exit code 1: error, warning, info, never")
		noColorFlag = fs.Bool("no-color", false, "disable ANSI colors in text output")
		versionFlag = fs.Bool("version", false, "print version and exit")
	)

	fs.Usage = func() {
		_, _ = fmt.Fprintln(stderr, "Usage:")
		_, _ = fmt.Fprintln(stderr, "  a2alint [flags] [file|dir ...]")
		_, _ = fmt.Fprintln(stderr, "  a2alint check [flags] <url ...>")
		_, _ = fmt.Fprintln(stderr, "\nFlags:")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}

	if *versionFlag {
		_, _ = fmt.Fprintf(stdout, "a2alint %s\n", version)
		return exitOK
	}

	outFormat, threshold, neverFail, cfg, ok := validateCommonFlags(*formatFlag, *failOnFlag, *configFlag, stderr)
	if !ok {
		return exitError
	}

	files, err := discover.Find(fs.Args())
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "a2alint: %v\n", err)
		return exitError
	}

	runner := rules.NewRunner(rules.All()...).WithConfig(cfg)
	var findings []rules.Finding
	for _, path := range files {
		card, err := parser.ParseFile(path)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "a2alint: %v\n", err)
			return exitError
		}
		findings = append(findings, runner.Run(card)...)
	}

	return finishRun(stdout, stderr, outFormat, findings, runner.Rules(), *noColorFlag, threshold, neverFail)
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("a2alint check", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		formatFlag  = fs.String("format", "text", "output format: text, json, sarif")
		configFlag  = fs.String("config", "", "path to .a2alint.yaml configuration file")
		failOnFlag  = fs.String("fail-on", "error", "minimum severity that causes exit code 1: error, warning, info, never")
		noColorFlag = fs.Bool("no-color", false, "disable ANSI colors in text output")
		pathFlag    = fs.String("path", "", "override well-known Agent Card path (default /.well-known/agent-card.json)")
		timeoutFlag = fs.Duration("timeout", fetch.DefaultTimeout, "HTTP request timeout")
	)

	fs.Usage = func() {
		_, _ = fmt.Fprintln(stderr, "Usage: a2alint check [flags] <url ...>")
		_, _ = fmt.Fprintln(stderr, "\nFlags:")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}

	targets := fs.Args()
	if len(targets) == 0 {
		_, _ = fmt.Fprintln(stderr, "a2alint check: at least one target URL is required")
		return exitError
	}

	outFormat, threshold, neverFail, cfg, ok := validateCommonFlags(*formatFlag, *failOnFlag, *configFlag, stderr)
	if !ok {
		return exitError
	}

	runner := rules.NewRunner(rules.All()...).WithConfig(cfg)
	opts := fetch.Options{
		Path:      *pathFlag,
		Timeout:   *timeoutFlag,
		UserAgent: "a2alint/" + version,
	}

	var findings []rules.Finding
	for _, target := range targets {
		res, err := fetch.Fetch(context.Background(), target, opts)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "a2alint check: %v\n", err)
			return exitError
		}
		findings = append(findings, runner.Run(res.Card)...)
	}

	return finishRun(stdout, stderr, outFormat, findings, runner.Rules(), *noColorFlag, threshold, neverFail)
}

func validateCommonFlags(
	rawFormat, rawFailOn, configPath string,
	stderr io.Writer,
) (string, rules.Severity, bool, *config.Config, bool) {
	outFormat := strings.ToLower(strings.TrimSpace(rawFormat))
	switch outFormat {
	case "text", "json", "sarif":
	default:
		_, _ = fmt.Fprintf(stderr, "a2alint: invalid --format %q (expected text, json, or sarif)\n", rawFormat)
		return "", "", false, nil, false
	}

	threshold, neverFail, err := parseFailOn(rawFailOn)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "a2alint: %v\n", err)
		return "", "", false, nil, false
	}

	cfg, err := loadConfig(configPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "a2alint: %v\n", err)
		return "", "", false, nil, false
	}

	return outFormat, threshold, neverFail, cfg, true
}

func finishRun(
	stdout, stderr io.Writer,
	outFormat string,
	findings []rules.Finding,
	allRules []rules.Rule,
	noColor bool,
	threshold rules.Severity,
	neverFail bool,
) int {
	if err := writeOutput(stdout, outFormat, findings, allRules, noColor); err != nil {
		_, _ = fmt.Fprintf(stderr, "a2alint: write output: %v\n", err)
		return exitError
	}
	if !neverFail && rules.HasFindingsAtOrAbove(findings, threshold) {
		return exitFindings
	}
	return exitOK
}

func loadConfig(path string) (*config.Config, error) {
	if path != "" {
		return config.LoadFile(path)
	}
	cfg, err := config.LoadFile(config.DefaultFileName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &config.Config{}, nil
		}
		return nil, err
	}
	return cfg, nil
}

func parseFailOn(raw string) (rules.Severity, bool, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "never" {
		return "", true, nil
	}
	sev, err := rules.ParseSeverity(v)
	if err != nil {
		return "", false, fmt.Errorf("invalid --fail-on %q (expected error, warning, info, or never)", raw)
	}
	return sev, false, nil
}

func writeOutput(w io.Writer, outFormat string, findings []rules.Finding, allRules []rules.Rule, noColor bool) error {
	switch outFormat {
	case "text":
		return format.WriteText(w, findings, useColor(w, noColor))
	case "json":
		return format.WriteJSON(w, findings)
	case "sarif":
		return format.WriteSARIF(w, findings, allRules, version)
	default:
		return fmt.Errorf("unsupported format %q", outFormat)
	}
}

func useColor(w io.Writer, noColor bool) bool {
	if noColor || os.Getenv("NO_COLOR") != "" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
