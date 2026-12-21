# MCP OAuth 2.1 Security Gateway

A clean-room, production-grade Go security gateway for Model Context Protocol (MCP) servers. It provides OAuth 2.1 authorization with mandatory PKCE `S256`, rotating refresh-token families, bound agent identities, declarative per-tool RBAC/ABAC policy, argument redaction, and per-tool rate limits.

> **Status:** Contract-first scaffold in PR #1. The runnable HTTP skeleton exposes `/healthz` and `/readyz`; OAuth and MCP proxy handlers are implemented against the checked-in contracts in subsequent changes.

## Security Model

- OAuth 2.1 authorization-code flow with mandatory PKCE `S256`; implicit and resource-owner-password grants are prohibited.
- Public agent clients identify with `client_id` and prove possession with PKCE; refresh tokens are single-use, rotated, stored only as SHA-256 hashes, and revoked as a family on replay.
- Access tokens are short-lived bearer JWTs bound to one declared agent identity (`agent:<id>`), scopes, roles, and ABAC attributes.
- Tool authorization is deny-by-default through [`schemas/mcp-tool-policy.schema.json`](schemas/mcp-tool-policy.schema.json): required scopes, ordered allow/deny RBAC+ABAC rules, redaction rules, and rate limits.
- HTTP failures use RFC 9457 Problem Details (`application/problem+json`) and never echo tokens, codes, or unredacted arguments.
- The runtime container uses a static, non-root distroless image (`65532:65532`) with no shell.

See [`docs/adr/ADR-001-oauth21-pkce-and-bound-agent-identity.md`](docs/adr/ADR-001-oauth21-pkce-and-bound-agent-identity.md) for the full decision record and threat model. Report vulnerabilities privately per [`SECURITY.md`](SECURITY.md).

## API Contract

[`api/openapi.yaml`](api/openapi.yaml) (OpenAPI 3.1.0) defines:

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/.well-known/oauth-authorization-server` | OAuth authorization server metadata |
| `GET` | `/oauth/authorize` | Authorization-code flow with required PKCE `S256` |
| `POST` | `/oauth/token` | Authorization-code and rotating refresh-token grants |
| `POST` | `/oauth/revoke` | Token and refresh-token family revocation |
| `POST` | `/mcp` | Bearer-authenticated MCP JSON-RPC 2.0 proxy |
| `GET` | `/healthz` | Liveness probe |
| `GET` | `/readyz` | Readiness probe |
| `GET` | `/metrics` | Prometheus text metrics |

An executable example policy lives in [`configs/policy.example.json`](configs/policy.example.json). Contract tests validate the OpenAPI structure, local references, and policy schema behavior.

## Requirements

- Go `1.27.5` (see `go.mod`)
- Docker with Compose v2 for container builds and local PostgreSQL
- GNU Make (optional convenience targets)
- A C compiler for `go test -race` on Linux/macOS; on Windows without `gcc`, run the race suite in the Go container as shown below

## Local Development

Run the unit and contract tests with the race detector:

```sh
go test -race -cover ./...
```

If your host lacks a C compiler for the race detector (for example on Windows):

```sh
docker run --rm -v "$PWD:/src" -w /src golang:1.27.5-bookworm go test -race -cover ./...
```

Build and run the HTTP skeleton locally:

```sh
go build -trimpath -o bin/gateway ./cmd/gateway
GATEWAY_HTTP_ADDR=127.0.0.1:8080 ./bin/gateway
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8080/readyz
```

Build the minimal non-root container image:

```sh
docker build -t mcp-gateway:local .
docker image inspect mcp-gateway:local --format '{{.Config.User}}'
```

### Local PostgreSQL

[`docker-compose.yml`](docker-compose.yml) provides a development/test-only PostgreSQL 16 instance:

```sh
docker compose up -d postgres
docker compose ps
docker compose down
```

- Postgres binds only to `127.0.0.1:5432`.
- The default credentials (`mcp_gateway_dev` / `localdevpassword`) are clearly non-secret local-development placeholders. Never reuse them in a deployed environment.
- Configuration for deployed environments must come from a secret manager or workload identity mechanism.

## Configuration

| Environment variable | Default | Description |
| --- | --- | --- |
| `GATEWAY_HTTP_ADDR` | `:8080` | HTTP listen address in `host:port` form with port `1`-`65535` |
| `GATEWAY_ENV` | `development` | One of `development`, `test`, `staging`, `production` |
| `GATEWAY_SHUTDOWN_TIMEOUT` | `10s` | Graceful shutdown deadline |
| `GATEWAY_HTTP_READ_HEADER_TIMEOUT` | `5s` | Maximum time to read request headers |
| `GATEWAY_HTTP_READ_TIMEOUT` | `15s` | Maximum time to read the full request |
| `GATEWAY_HTTP_WRITE_TIMEOUT` | `15s` | Maximum time to write the response |
| `GATEWAY_HTTP_IDLE_TIMEOUT` | `60s` | Maximum idle time for keep-alive connections |

All durations use Go duration syntax (`250ms`, `15s`, `5m`). Invalid or non-positive timeout values fail startup.

## Make Targets

| Target | Command |
| --- | --- |
| `make fmt` | `gofmt -s -w .` |
| `make vet` | `go vet ./...` |
| `make lint` | `golangci-lint run ./...` |
| `make vuln` | `govulncheck ./...` |
| `make test` | `go test -cover ./...` |
| `make test-race` | `go test -race -cover ./...` |
| `make build` | Build stripped binary at `bin/gateway` |
| `make docker-build` | Build `mcp-gateway:local` |
| `make validate-contracts` | Run contract tests verbosely |

## Continuous Integration

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs a single required `ci` check pinned to full-length action commit SHAs with read-only token permissions: Gitleaks secret scan, `gofmt -s` verification, `go vet`, `go test -race -cover`, `golangci-lint` (security-focused configuration in `.golangci.yml`), `govulncheck`, and a container build that verifies the non-root user.

## Repository Layout

```text
api/openapi.yaml                 OpenAPI 3.1.0 contract
cmd/gateway/                     Gateway binary entrypoint
configs/policy.example.json      Valid example policy document
docs/adr/                        Architecture Decision Records
internal/config/                 Environment configuration and validation
internal/contract/               OpenAPI and policy schema contract tests
internal/server/                 HTTP server, graceful shutdown, probes
schemas/                         JSON Schema Draft 2020-12 policy schema
```

## License

Licensed under the [Apache License 2.0](LICENSE).
