# MCP OAuth 2.1 Security Gateway

A clean-room Go security gateway for Model Context Protocol (MCP) servers: OAuth 2.1 with mandatory PKCE, bound agent identities, declarative per-tool policy, and OpenTelemetry-ready operations.

> **Status:** Phase 0 repository baseline. The contract-first scaffold, runnable HTTP skeleton, container build, and CI pipeline are being delivered in PR #1.

## What This Project Targets

- OAuth 2.1 authorization-code flow with mandatory PKCE `S256` and rotating refresh-token families.
- Explicitly bound bot/agent identities with scoped access to MCP tools.
- Declarative per-tool RBAC/ABAC allow/deny rules, argument redaction, and rate limits.
- Contract-first API design: OpenAPI 3.1.0, JSON Schema Draft 2020-12, and executable contract tests.
- Minimal Go containers running as non-root on a distroless runtime image.

## Security

Report suspected vulnerabilities privately as described in [`SECURITY.md`](SECURITY.md). Do not open public issues for security reports. This repository contains no real credentials or secrets; local development placeholders are clearly marked.

## License

Licensed under the [Apache License 2.0](LICENSE).
