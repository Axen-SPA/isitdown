# IsItDown

Check any website. Know what's wrong.

IsItDown is a free, account-free, on-demand website diagnostic service. It shows DNS, HTTP, TLS certificate, redirect and response-time results in one place. The diagnostic engine and API are open source under Apache License 2.0.

## What it checks

- DNS A / AAAA records
- HTTP status code, connect time and response time
- TLS certificate expiry, issuer, hostname validity and days remaining
- Redirect chain, hop count and loop detection
- Four overall statuses: `HEALTHY`, `DEGRADED`, `DOWN`, `UNKNOWN`

There is no database, no account and no long-term URL storage.

## Current status

- [x] DNS Checker
- [x] HTTP Checker with IP pinning
- [x] SSL Checker with explicit `x509` verification
- [x] Redirect Checker with per-hop revalidation
- [x] REST API `/api/v1/health` and `/api/v1/check`
- [x] OpenAPI 3.x specification
- [x] Docker image build
- [x] GitHub Actions CI
- [ ] IP rate limiting (10 requests/minute per IP)
- [ ] Next.js Web UI in a separate private repo
- [ ] Public deployment on `isitdown.axen.jp`

## Architecture

```text
isitdown.axen.jp     -> static Web UI (private repo)
api.isitdown.axen.jp -> Go API (this repo)
Cloudflare DNS       -> CNAME records only, proxy off
```

Cloudflare Workers, Pages Functions, R2 and D1 are not used.

## API

```http
POST /api/v1/check
Content-Type: application/json

{"url": "https://example.com"}
```

Example response shape:

```json
{
  "id": "chk_01JXYZ",
  "url": "https://example.com",
  "status": "HEALTHY",
  "checked_at": "2026-11-29T07:00:00Z",
  "duration_ms": 342,
  "checks": {
    "dns": { "status": "success", "records": { "A": [], "AAAA": [] } },
    "http": { "status": "success", "status_code": 200, "response_time_ms": 142 },
    "ssl": { "status": "valid", "expires_at": "2027-05-01T00:00:00Z", "days_remaining": 153 },
    "redirect": { "status": "success", "count": 0, "final_url": "https://example.com" }
  }
}
```

Full specification: [`docs/openapi.yaml`](docs/openapi.yaml).

## Security

IsItDown connects to user-supplied URLs, so SSRF protection is a core design requirement.

- Only `http` and `https`, ports 80 and 443
- URLs with user credentials are rejected
- Hostnames are resolved, and every resolved IP is validated
- Private, loopback, link-local, multicast, CGNAT, documentation and cloud metadata ranges are blocked
- Connections are made to the validated IP, not by re-resolving the hostname
- TLS uses the original hostname as `ServerName`; certificate verification is not disabled
- Redirects are revalidated at every hop, up to 5 hops
- Response bodies are limited to 1 MB
- Each check has a timeout; the total request budget is 15 seconds

See [`engine/security`](engine/security/security.go) for shared address validation.

## Local development

Requires Go 1.23 or newer.

```powershell
go vet ./...
go test ./...
go run ./api
```

The API listens on `:8080` by default. Set `PORT` to override it.

```powershell
curl.exe http://127.0.0.1:8080/api/v1/health
```

A minimal static UI skeleton is in `web/`. It will be moved to a separate private repository for the Next.js version.

## Docker

```powershell
docker build -f api/Dockerfile -t isitdown-api .
docker run --rm -p 8080:8080 isitdown-api
```

## Deploying the free stack

1. Add two Cloudflare DNS records, both **DNS only** (grey cloud):

   ```text
   CNAME  isitdown.axen.jp     -> <netlify-site>.netlify.app
   CNAME  api.isitdown.axen.jp -> <render-service>.onrender.com
   ```

2. Deploy the Web UI to Netlify Free.
3. Deploy `api/` to Render Free as a Go/Web service.
4. Ping `/api/v1/health` every 10 minutes with a free external monitor to keep the Render Free instance warm.

Netlify Free allows commercial projects. Render Free provides 750 instance-hours per month, which covers one always-on service.

## Repository layout

```text
api/                 REST API entrypoint
engine/dns/          DNS resolution and address validation
engine/http/         HTTP checking with pinned IP
engine/ssl/          TLS certificate inspection
engine/redirect/     Redirect chain checking
engine/security/     Shared SSRF address rules
docs/                OpenAPI specification
web/                 Temporary static UI skeleton
```

## License

Apache License 2.0. See [`LICENSE`](LICENSE).

Contributions: see [`CONTRIBUTING.md`](CONTRIBUTING.md). Security reports: see [`SECURITY.md`](SECURITY.md).
