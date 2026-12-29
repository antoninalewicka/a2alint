# Rules

## Severity

- **`error`** - fails with exit code `1` by default (`--fail-on error`).
- **`warning`** - shown in output; fails only with `--fail-on warning` or `--fail-on info`.
- **`info`** - shown in output; fails only with `--fail-on info`.

You can change any rule's severity in `.a2alint.yaml`.

---

## A2A001

**Required fields and core schema** (`error`)

Every Agent Card must have `name`, `description`, `url`, `version`, and `skills`.

URL fields (`url`, `documentationUrl`, `iconUrl`, `provider.url`, `additionalInterfaces[].url`) must be valid `http://` or `https://` URLs with a host. `version` and `protocolVersion` must use `MAJOR.MINOR.PATCH` semver.

Bad:

```json
{
  "name": "Ops Agent",
  "description": "Internal operations assistant.",
  "url": "not-a-url",
  "version": "v1",
  "skills": []
}
```

Good:

```json
{
  "name": "Ops Agent",
  "description": "Internal operations assistant.",
  "url": "https://ops.example.com/a2a",
  "version": "1.0.0",
  "protocolVersion": "0.3.0",
  "skills": [
    {
      "id": "status",
      "name": "Check Service Status",
      "description": "Returns health status for production services.",
      "tags": ["ops", "health"],
      "examples": ["Check the status of payments-api"]
    }
  ]
}
```

---

## A2A002

**Unique and valid skill IDs** (`error`)

Each skill needs a non-empty, unique `id` matching `[A-Za-z0-9][A-Za-z0-9._:-]*`. Duplicate IDs or IDs with spaces/special characters make skill lookup ambiguous for callers.

Bad:

```json
{
  "skills": [
    { "id": "deploy", "name": "Deploy" },
    { "id": "deploy", "name": "Rollback" },
    { "id": "check status!", "name": "Check Status" }
  ]
}
```

Good:

```json
{
  "skills": [
    { "id": "deploy", "name": "Deploy" },
    { "id": "rollback", "name": "Rollback" },
    { "id": "check-status", "name": "Check Status" }
  ]
}
```

---

## A2A003

**Consistent security requirements and securitySchemes** (`warning`)

Every scheme name used in `security` or `skills[].security` must exist in `securitySchemes`, and every scheme in `securitySchemes` must have a valid `type` (`apiKey`, `http`, `oauth2`, `openIdConnect`, or `mutualTLS`).

Bad:

```json
{
  "securitySchemes": {
    "bearerAuth": {
      "type": "customToken"
    }
  },
  "security": [
    { "missingScheme": [] }
  ]
}
```

Good:

```json
{
  "securitySchemes": {
    "bearerAuth": {
      "type": "http",
      "scheme": "bearer",
      "bearerFormat": "JWT"
    }
  },
  "security": [
    { "bearerAuth": [] }
  ]
}
```

---

## A2A004

**HTTPS required for remote agent URLs** (`error`)

Remote URLs (`url`, `additionalInterfaces[].url`, `documentationUrl`, `iconUrl`, `provider.url`) should use `https://`. Plain `http://` is allowed for `localhost`, `127.0.0.1`, `::1`, `*.localhost`, or hosts listed in `allowed_hosts` in `.a2alint.yaml`.

Bad:

```json
{
  "url": "http://agent.example.com/a2a",
  "documentationUrl": "http://agent.example.com/docs"
}
```

Good:

```json
{
  "url": "https://agent.example.com/a2a",
  "documentationUrl": "https://agent.example.com/docs"
}
```

---

## A2A005

**Cloud metadata and private network URLs** (`error`)

Blocks URLs pointing to cloud metadata endpoints (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`, `metadata.google.internal`, `metadata.goog`, `metadata.azure.internal`, `metadata.aws.internal`), link-local addresses, `0.0.0.0` / `::`, or private IPs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`).

`allowed_hosts` does not skip `A2A005`.

Bad:

```json
{
  "url": "https://agent.example.com/a2a",
  "additionalInterfaces": [
    {
      "url": "http://169.254.169.254/latest/meta-data/",
      "transport": "JSONRPC"
    }
  ]
}
```

Good:

```json
{
  "url": "https://agent.example.com/a2a",
  "additionalInterfaces": [
    {
      "url": "https://grpc.agent.example.com/a2a",
      "transport": "GRPC"
    }
  ]
}
```

---

## A2A006

**Hardcoded secrets and URL credentials** (`error`)

Agent Cards are public files, usually served without auth at `/.well-known/agent-card.json`. Any secret placed in them is public too.

Flags credentials in URLs (`https://user:pass@host`, `?api_key=...`, `?token=...`), known API tokens (OpenAI, Anthropic, GitHub, GitLab, AWS, Slack, Stripe, Google), PEM private keys, JWTs, and literal secrets in `capabilities.extensions[].params`.

Bad:

```json
{
  "documentationUrl": "https://admin:supersecret@agent.example.com/docs",
  "skills": [
    {
      "id": "deploy",
      "name": "Deploy",
      "description": "Uses token ghp_1234567890abcdef1234567890abcdef1234"
    }
  ]
}
```

Good:

```json
{
  "documentationUrl": "https://agent.example.com/docs",
  "skills": [
    {
      "id": "deploy",
      "name": "Deploy",
      "description": "Deploys services using OAuth 2.0 credentials."
    }
  ]
}
```

---

## A2A007

**Missing or weak auth on remote agents** (`warning`)

Flags weak auth settings on remote agents:
- No `securitySchemes` and no `security` on a remote URL (localhost and `allowed_hosts` are skipped).
- `apiKey` in the URL query string (`"in": "query"`), which leaks into access logs.
- HTTP Basic auth (`"type": "http"`, `"scheme": "basic"`).
- Old OAuth 2.0 flows (`implicit`, `password`).
- `http://` URLs in OAuth 2.0 (`authorizationUrl`, `tokenUrl`, `refreshUrl`) or OpenID Connect (`openIdConnectUrl`).

Bad:

```json
{
  "url": "https://agent.example.com/a2a",
  "securitySchemes": {
    "apiKey": {
      "type": "apiKey",
      "in": "query",
      "name": "api_key"
    }
  }
}
```

Good:

```json
{
  "url": "https://agent.example.com/a2a",
  "securitySchemes": {
    "oauth2": {
      "type": "oauth2",
      "flows": {
        "clientCredentials": {
          "tokenUrl": "https://auth.example.com/oauth/token",
          "scopes": {
            "agent:invoke": "Invoke agent skills"
          }
        }
      }
    }
  },
  "security": [{ "oauth2": ["agent:invoke"] }]
}
```

---

## A2A008

**Missing discovery metadata** (`warning`)

Checks fields that help clients find and call the right skill:
- `description` (when set) should be at least 10 characters long. Empty descriptions are reported by `A2A001`.
- `provider.organization` should be set.
- Each skill should have a `description`, at least one tag in `tags`, and at least one example in `examples`.

Bad:

```json
{
  "name": "Weather Bot",
  "description": "Weather",
  "skills": [
    { "id": "forecast", "name": "Forecast" }
  ]
}
```

Good:

```json
{
  "name": "Weather Bot",
  "description": "Returns weather forecasts and severe weather alerts.",
  "provider": {
    "organization": "Example Weather Corp",
    "url": "https://weather.example.com"
  },
  "skills": [
    {
      "id": "forecast",
      "name": "Forecast",
      "description": "Returns a multi-day forecast for a city or coordinates.",
      "tags": ["weather", "forecast"],
      "examples": ["What is the 5-day weather forecast for Warsaw?"]
    }
  ]
}
```

---

## A2A009

**Invalid MIME types** (`warning`)

Values in `defaultInputModes`, `defaultOutputModes`, `skills[].inputModes`, and `skills[].outputModes` must use valid `type/subtype` MIME types with a known top-level type (`text`, `application`, `image`, `audio`, `video`, `multipart`, `font`, `model`, `message`, or `example`).

Bad:

```json
{
  "defaultInputModes": ["text", "json"],
  "defaultOutputModes": ["invalid/"]
}
```

Good:

```json
{
  "defaultInputModes": ["text/plain", "application/json"],
  "defaultOutputModes": ["application/json"]
}
```
