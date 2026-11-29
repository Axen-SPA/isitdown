# IsItDown

[![CI](https://github.com/Axen-SPA/isitdown/actions/workflows/ci.yml/badge.svg)](https://github.com/Axen-SPA/isitdown/actions/workflows/ci.yml)

**English** · [日本語](README.ja.md)

Live site: [isitdown.axen.jp](https://isitdown.axen.jp/)

Check any website. Know what's wrong.

IsItDown is a free, account-free, on-demand website diagnostic service. It checks DNS, HTTP, TLS certificates and redirects, then returns a clear result in seconds. The diagnostic engine and API are open source under Apache License 2.0.

No account, no database, no stored URLs. Every check runs on demand.

## Features

- DNS A / AAAA records
- HTTP status code, connect time and response time
- TLS certificate expiry, issuer, hostname validation and days remaining
- Redirect chain, hop count and loop detection
- Overall statuses: `HEALTHY`, `DEGRADED`, `DOWN`, `UNKNOWN`
- JSON API documented with OpenAPI 3.x

## API

```http
POST /api/v1/check
Content-Type: application/json

{"url": "https://example.com"}
```

A bare hostname such as `example.com` is also accepted and defaults to HTTPS.

Example response:

```json
{
  "id": "chk_9889db822bb9f7bb",
  "url": "https://example.com",
  "status": "HEALTHY",
  "checked_at": "2026-11-29T08:08:40Z",
  "duration_ms": 148,
  "checks": {
    "dns": {
      "status": "success",
      "records": { "A": ["172.66.147.243", "104.20.23.154"], "AAAA": [] },
      "duration_ms": 25
    },
    "http": {
      "status": "success",
      "status_code": 200,
      "response_time_ms": 102,
      "connect_ms": 6
    },
    "ssl": {
      "status": "valid",
      "valid": true,
      "expires_at": "2027-02-22T23:53:08Z",
      "days_remaining": 85,
      "hostname_valid": true
    },
    "redirect": {
      "status": "success",
      "count": 0,
      "final_url": "https://example.com"
    }
  }
}
```

`GET /api/v1/health` returns the service version.

Full specification: [`docs/openapi.yaml`](docs/openapi.yaml).

## Security

IsItDown connects to user-supplied URLs, so SSRF protection is a core design requirement.

- Only `http` and `https`, ports 80 and 443
- URLs containing user credentials are rejected
- Hostnames are resolved and every resolved IP is validated
- Private, loopback, link-local, multicast, CGNAT, documentation and cloud metadata ranges are blocked
- Connections go to the validated IP instead of re-resolving the hostname
- TLS keeps the original hostname as `ServerName`; certificate verification is not disabled
- Redirects are revalidated at every hop, up to 5 hops
- Response bodies are limited to 1 MB
- Each check has a timeout and the total request budget is 15 seconds

Shared address validation lives in [`engine/security`](engine/security/security.go).

## Development

Requires Go 1.23 or newer.

```powershell
go vet ./...
go test ./...
go run ./cmd/server
```

The API listens on `:8080` by default. Set `PORT` to change it.

```powershell
curl.exe http://127.0.0.1:8080/api/v1/health
```

Browser clients on other origins must be listed in the CORS allowlist in `api/handler.go`. The official Web UI serves the API under the same origin.

## Docker

```powershell
docker build -f api/Dockerfile -t isitdown-api .
docker run --rm -p 8080:8080 isitdown-api
```

## Deployment

The API is a single Go binary or container image. Run it on any platform that supports either, then serve a frontend separately and point it at the API endpoint. No managed database or storage is required. Add your frontend's origin to the CORS allowlist when it is served from a different domain.

## Repository layout

```text
api/                 Shared HTTP handler and CORS rules
cmd/server/          Standalone API server
cmd/netlify-adapter/ Serverless adapter for the official Web UI
engine/dns/          DNS resolution and address validation
engine/http/         HTTP checking with pinned IP
engine/ssl/          TLS certificate inspection
engine/redirect/     Redirect chain checking
engine/security/     Shared SSRF address rules
docs/                OpenAPI specification
```

## Rate limiting

The hosted API allows 10 requests per minute per IP address. Self-hosted deployments can add a limit at the reverse proxy or serverless platform.

## Contributing and security reports

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for development guidelines and [`SECURITY.md`](SECURITY.md) for private vulnerability reporting.

## License

Apache License 2.0. See [`LICENSE`](LICENSE).
