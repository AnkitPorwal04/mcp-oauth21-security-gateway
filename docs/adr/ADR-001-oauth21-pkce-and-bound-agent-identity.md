# ADR-001: OAuth 2.1 with PKCE and Bound Agent Identities

- **Status:** Proposed
- **Date:** 2026-12-21
- **Deciders:** @kpdagrt22
- **Technical story:** Contract-first baseline for the MCP OAuth 2.1 Security Gateway (PR #1)
- **Supersedes:** N/A

## Context

The gateway sits between autonomous agents and Model Context Protocol (MCP) servers that expose tools with real side effects. Agents are often long-running, may run on untrusted infrastructure, and may act on behalf of users or tenants. A leaked bearer token, a stolen authorization code, or a loosely bound client identity must not translate into unrestricted tool execution.

MCP clients and servers are still evolving, so the gateway must publish a strict, machine-checkable contract for OAuth discovery, authorization, token issuance, revocation, MCP JSON-RPC proxying, and declarative tool policy. The gateway also needs to remain small, auditable, and easy to operate in containers before the deployment platform is expanded in Project 3.

The key risks are:

- **Authorization-code interception and replay** on public or native agent clients that cannot keep a client secret.
- **Refresh-token theft and replay**, including undetected reuse of a token that was already rotated.
- **Confused deputy and cross-tenant access**, where a valid agent token is used to invoke tools on behalf of the wrong tenant or with excessive scope.
- **Credential and argument leakage** through logs, metrics, traces, or error messages.
- **Policy drift**, where tool permissions live in scattered code paths instead of a reviewed, testable policy document.

## Decision Drivers

- OAuth 2.1 security best current practice for public clients with mandatory Proof Key for Code Exchange (PKCE).
- Explicit, cryptographically bound bot/agent identity instead of shared static API keys.
- Least-privilege OAuth scopes plus per-tool RBAC/ABAC rules evaluated deny-by-default.
- Short-lived access tokens and single-use, rotating refresh tokens stored only as hashes.
- Privacy-preserving observability: redact sensitive MCP arguments before forwarding to telemetry or logs.
- Portability from local Docker Compose to Kubernetes/EKS without changing the API contract.
- Contract-first delivery: OpenAPI 3.1, JSON Schema Draft 2020-12, and automated tests gate implementation.

## Considered Options

1. **API keys or static client secrets per agent.** Simple to implement, but long-lived credentials leak easily, are hard to rotate, and do not bind an agent to a user, tenant, or scope set.
2. **OAuth 2.0 implicit flow or resource-owner-password grant.** Avoids redirect handling complexity, but exposes tokens in browser URLs or teaches agents to handle user passwords. Both flows are prohibited by OAuth 2.1.
3. **OAuth 2.1 authorization-code flow with mandatory PKCE `S256`, rotating refresh-token families, bound agent identity, and declarative tool policy.** Requires more up-front protocol and storage design, but provides scope, audience, rotation, replay detection, and per-tool authorization controls with public-client safety.
4. **Opaque API gateway tokens with external OPA/Rego policy.** Viable for coarse access control, but adds a separate policy runtime and does not by itself solve public-client authorization-code security or MCP tool-call semantics.

## Decision

Chosen option: **Option 3 — OAuth 2.1 authorization code with mandatory PKCE `S256`, rotating SHA-256 refresh-token families, bound agent identities, and declarative per-tool policy.**

### Protocol and Token Rules

- Only the `authorization_code` and `refresh_token` grants are supported. Implicit and resource-owner-password flows are not implemented, not documented as supported, and receive `unsupported_grant_type` if attempted.
- Every authorization request must include `code_challenge` and `code_challenge_method=S256`. The `plain` challenge method is rejected. `code_challenge` is a 43-character base64url SHA-256 digest; the token endpoint requires the matching `code_verifier` with 43 to 128 unreserved characters.
- Authorization codes are single-use, short-lived, and bound to the client, redirect URI, resource indicator, and PKCE challenge. A verifier mismatch or replay invalidates the code.
- Access tokens are short-lived bearer tokens with an explicit issuer, audience/resource indicator, subject, client, scope, and agent ID. Bearer tokens are sent only in the `Authorization` header to `/mcp`.
- Refresh tokens are high-entropy opaque values. The gateway stores only their SHA-256 hashes, never the raw token. Every refresh rotates the token within a token family; reuse of an already-rotated token invalidates the whole family and its associated access tokens. Revoking a refresh token revokes the family.
- Token, revocation, and authorization responses set `Cache-Control: no-store`; token responses also set `Pragma: no-cache`.

### Bound Agent Identity

- An OAuth access token is bound to a single gateway agent identity. The policy document declares each agent with `id`, `subject` in `agent:<id>` form, allowed OAuth scopes, RBAC roles, and ABAC attributes such as tenant, region, or clearance.
- The gateway reconciles token `sub` and client binding with the declared agent identity before policy evaluation. Tokens that do not map to exactly one declared agent are denied.
- Tool access is deny-by-default. The tool policy lists required OAuth scopes and ordered allow/deny rules. The first matching rule wins; missing scopes, unknown tools, or no matching allow rule result in HTTP 403 RFC 9457 Problem Details.
- Rules combine RBAC role matching with ABAC conditions over `agent.attributes.*` and `arguments.*`. Comparisons support equality, inequality, and set membership, including comparing an agent attribute to a request argument to prevent cross-tenant access.
- Per-tool rate limits use explicit request and time-window limits scoped either per agent or per tool.
- Argument redaction rules run before logging, telemetry export, and forwarding. Strategies are `mask`, `hash`, and `remove`.

### Error and Contract Rules

- HTTP-level failures use RFC 9457 `application/problem+json` with `type`, `title`, `status`, `detail`, and `instance`. Error bodies never echo tokens, authorization codes, client secrets, or unredacted arguments.
- `/mcp` uses JSON-RPC 2.0. Authenticated request/response traffic returns a JSON-RPC success or error object with HTTP 200; notifications without an `id` receive HTTP 202. HTTP transport and authorization failures use Problem Details before JSON-RPC forwarding.
- `api/openapi.yaml` is the source of truth for HTTP endpoints and schemas. `schemas/mcp-tool-policy.schema.json` is the source of truth for policy documents. Contract tests parse both and validate the example policy against the schema.

## Consequences

### Positive

- No static API keys or client secrets are needed for agent clients; a stolen authorization code is unusable without the PKCE verifier.
- Leaked access tokens have a short lifetime, and refresh-token replay is detectable and revokes the token family.
- Authorization is centralized, reviewed as JSON policy, and testable with JSON Schema before deployment.
- Per-tool scopes, role rules, ABAC conditions, redaction, and rate limits reduce confused-deputy and data-exfiltration risk.
- JSON-RPC remains proxied without terminating MCP semantics, so existing MCP servers can stay behind the gateway.

### Negative / Trade-offs

- PKCE, token-family rotation, and policy evaluation add protocol and storage complexity compared with static API keys.
- Deny-by-default policy requires operators to declare new tools explicitly; policy authors must keep agent IDs and subjects consistent.
- In-memory rate limiting or replay tracking does not survive multiple replicas; production deployment must share state in PostgreSQL or another low-latency store.
- The gateway becomes a critical enforcement point whose availability and latency affect every MCP tool call.

### Security and Cost Impact

- **Security posture:** Strongly improved for public agent clients: no implicit/ROPC flows, no plain PKCE, hashed refresh tokens, family-wide revocation on replay, deny-by-default tool rules, and redaction before telemetry. Residual risks include compromise of a live access token before expiry, misconfigured policy rules, and compromise of the upstream MCP server.
- **Operational cost:** Modest additional compute and storage for token-family state and policy loading. Observability must avoid logging raw credentials or unredacted arguments.
- **Operational ownership:** Repository maintainers own the contract, policy schema, and gateway enforcement. Deployment operators own client registration, token-signing keys, database availability, and secret delivery.

## Upgrade Path

The contract is intentionally deployment-agnostic. To harden and scale in Project 3 (Kubernetes/EKS):

1. **Secrets and signing keys:** Move token-signing keys, database credentials, and client-service credentials into AWS Secrets Manager or an external secret operator. Never mount static `.env` files in pods. Use short-lived workload identity (EKS Pod Identity or IRSA) for AWS access.
2. **Managed PostgreSQL and KMS:** Replace the local PostgreSQL 16 container with encrypted, Multi-AZ Amazon RDS/Aurora PostgreSQL in private subnets. Use KMS-backed encryption at rest for refresh-token hashes, token-family state, and audit records. Keep only SHA-256 refresh-token hashes in the database.
3. **Network isolation:** Run the gateway behind an ingress/load balancer with TLS termination, enforce Kubernetes NetworkPolicies that limit egress to approved MCP servers and data stores, and restrict `/metrics` to internal scrape networks.
4. **Policy delivery and versioning:** Package the JSON Schema and policy documents as versioned configuration, validate them in CI before deployment, and roll out policy changes with audit logging. Fail closed if the policy cannot be loaded or validated.
5. **Observability:** Export OpenTelemetry traces and metrics to a collector with processor-side redaction as defense in depth. Propagate correlation IDs, never tokens. Apply the same per-tool argument redaction rules before span attributes or logs are emitted.
6. **Rollout and rollback:** Keep the `/healthz`, `/readyz`, and `/mcp` contracts stable; run token-signing key rotation with overlapping key IDs; deploy gateway replicas ahead of traffic cutover and roll back via image/policy version pins.

## Links

- RFC 6749 (OAuth 2.0) and RFC 6750 (Bearer Token Usage)
- RFC 7636 (Proof Key for Code Exchange)
- RFC 7009 (OAuth 2.0 Token Revocation)
- RFC 8414 (OAuth 2.0 Authorization Server Metadata)
- RFC 8707 (Resource Indicators for OAuth 2.0)
- RFC 9457 (Problem Details for HTTP APIs)
- OAuth 2.1 draft specification (mandatory PKCE, prohibited implicit and ROPC grants)
- Model Context Protocol specification (JSON-RPC 2.0 transport and tool calling)
- Repository contract: `api/openapi.yaml`
- Repository policy schema: `schemas/mcp-tool-policy.schema.json`
- Example policy: `configs/policy.example.json`
