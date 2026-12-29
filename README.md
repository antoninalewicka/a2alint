# a2alint

[![CI](https://github.com/antoninalewicka/a2alint/actions/workflows/ci.yml/badge.svg)](https://github.com/antoninalewicka/a2alint/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/antoninalewicka/a2alint.svg)](https://pkg.go.dev/github.com/antoninalewicka/a2alint)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Linter and `pre-commit` hook for [Agent2Agent (A2A)](https://github.com/a2aproject/A2A) Agent Cards (`/.well-known/agent-card.json`, `agent-card.json`, `agent.json`, `*.agent-card.json`).

Checks local files offline or live URLs with `a2alint check`. Supports JSON and JSONC, and outputs text, JSON, or SARIF 2.1.0.

## Install

Go:

```bash
go install github.com/antoninalewicka/a2alint/cmd/a2alint@latest
```

Or build from source:

```bash
git clone https://github.com/antoninalewicka/a2alint.git
cd a2alint
make build
```

## Quick Start

Scan the current repository automatically:

```bash
a2alint
```

Or lint specific files:

```bash
a2alint examples/insecure.agent-card.json
```

Check a live deployed endpoint (fetches `/.well-known/agent-card.json` and falls back to `/.well-known/agent.json` on 404):

```bash
a2alint check https://agent.example.com
```

Example output:

```text
examples/insecure.agent-card.json:4  error    A2A004  [url] url uses unencrypted http:// URL "http://ops.example.com/a2a"
  hint: Use https:// for remote endpoints to protect agent traffic and credentials in transit
examples/insecure.agent-card.json:5  error    A2A001  [version] invalid semantic version "v1" in "version"
  hint: Use semantic versioning in MAJOR.MINOR.PATCH format (e.g. "1.0.0")
examples/insecure.agent-card.json:7  error    A2A005  [additionalInterfaces[0].url] additionalInterfaces[0].url references cloud metadata endpoint "169.254.169.254"
  hint: Remove cloud metadata addresses to prevent SSRF and cloud credential exposure
examples/insecure.agent-card.json:12  error    A2A006  [documentationUrl] documentationUrl contains embedded credentials in URL
  hint: Remove username/password or token from the URL and declare authentication via "securitySchemes"
examples/insecure.agent-card.json:28  error    A2A006  [skills[0].description] possible hardcoded secret detected in skills[0].description
  hint: Agent Cards are public discovery documents; remove literal secrets and rotate any exposed credentials
examples/insecure.agent-card.json:33  error    A2A002  [skills[1].id] duplicate skill ID "deploy" (first defined at skills[0])
  hint: Give every skill a distinct "id" so callers can address skills unambiguously

Found 17 issues (7 errors, 10 warnings)
```

## Rules

See [docs/rules.md](docs/rules.md) for details and examples.

| Rule | Severity | Description |
| --- | --- | --- |
| [`A2A001`](docs/rules.md#a2a001) | `error` | Missing required fields, invalid URLs, or bad semver version |
| [`A2A002`](docs/rules.md#a2a002) | `error` | Duplicate, empty, or invalid skill IDs |
| [`A2A003`](docs/rules.md#a2a003) | `warning` | `security` refers to an undefined scheme, or scheme has an unknown `type` |
| [`A2A004`](docs/rules.md#a2a004) | `error` | Remote agent uses `http://` instead of `https://` (localhost is allowed) |
| [`A2A005`](docs/rules.md#a2a005) | `error` | URL points to a cloud metadata endpoint or private/link-local IP |
| [`A2A006`](docs/rules.md#a2a006) | `error` | Hardcoded secret, token, private key, JWT, or credentials in a URL |
| [`A2A007`](docs/rules.md#a2a007) | `warning` | Remote agent without auth, query API key, HTTP Basic, weak OAuth2 flow, or `http://` auth URL |
| [`A2A008`](docs/rules.md#a2a008) | `warning` | Short description, missing `provider.organization`, or incomplete skill metadata |
| [`A2A009`](docs/rules.md#a2a009) | `warning` | Invalid MIME type in input or output modes |

## CLI Usage

```text
a2alint [flags] [file|dir ...]
a2alint check [flags] <url ...>
```

| Flag | Default | Description |
| --- | --- | --- |
| `--format` | `text` | Output format: `text`, `json`, or `sarif` |
| `--config` | `.a2alint.yaml` | Path to config file (auto-loaded from working directory if present) |
| `--fail-on` | `error` | Minimum severity that triggers exit code `1`: `error`, `warning`, `info`, `never` |
| `--no-color` | `false` | Disable ANSI colors in `text` output (also respects `NO_COLOR`) |
| `--version` | `false` | Print version and exit |
| `--path` | `/.well-known/agent-card.json` | Custom Agent Card path (`check` only) |
| `--timeout` | `10s` | HTTP request timeout (`check` only) |

Exit codes:

- `0` - no findings at or above `--fail-on`
- `1` - one or more findings at or above `--fail-on`
- `2` - invalid flags, unreadable config, HTTP fetch error, or invalid JSON/JSONC input

## pre-commit

Add `a2alint` to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/antoninalewicka/a2alint
    rev: v1.0.0
    hooks:
      - id: a2alint
```

Pass extra flags via `args` (for example `args: ["--fail-on=warning"]`).

## GitHub Actions (SARIF)

Lint Agent Cards in CI and upload SARIF results to GitHub Code Scanning:

```yaml
name: A2A Agent Card Lint

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  a2alint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: "1.24"
      - run: go install github.com/antoninalewicka/a2alint/cmd/a2alint@latest
      - run: a2alint --format sarif --fail-on never > a2alint.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: a2alint.sarif
```

## Configuration (`.a2alint.yaml`)

Create `.a2alint.yaml` in the repository root (or pass `--config <path>`) to ignore rules, override severities, or allow trusted internal hosts:

```yaml
# Ignore rules globally
ignore:
  - A2A008

# Override default severity per rule (error, warning, info)
severity:
  A2A009: error

# Allow internal hosts for A2A004 (http) and A2A007 (missing/http auth).
# Cloud metadata and SSRF targets (A2A005) are never bypassed by allowed_hosts.
allowed_hosts:
  - internal.corp.example
  - "*.staging.example.com"

# Per-file or glob rule overrides
files:
  "fixtures/**":
    ignore:
      - A2A004
      - A2A007
```

## License

[MIT](LICENSE)
