# MCP OAuth 2.1 Security Gateway

**Decide which agent may call which MCP tool, with which arguments, and keep an encrypted audit trail.**

A Go gateway that sits between AI agents and an MCP server. Agents get short-lived tokens instead of a shared API key, each tool call is checked against a policy file, and one stolen refresh token shuts down the whole session.

[![CI](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

> **Status: a tested lab project, not ready for production.** It has no single sign-on or MFA, and most MCP clients cannot connect to it yet. Read [the limitations](#limitations) before you expose it to a network.

## Try it

You need Docker with Compose v2, nothing else. No ports are opened and nothing is stored.

```bash
git clone https://github.com/kpdagrt22/mcp-oauth21-security-gateway.git
cd mcp-oauth21-security-gateway
docker compose -f demo/compose.yaml up --build --exit-code-from demo
```

```text
MCP OAuth 2.1 gateway demo: agent "support-triage", tenant "acme-dev"
  Someone asks for a token without signing in  403 DENIED
  An approver signs in and approves the agent  tokens issued
  Reads a ticket of its own tenant             200 ALLOWED
  Reads a ticket of another tenant             403 DENIED
  Issues a refund it has no permission for     403 DENIED
  Refreshes its session                        refresh token rotated
  A thief replays the old refresh token        400 REJECTED
  The whole session is now revoked             401 for every token in it
```

The client and the MCP server in the demo are small stand-ins. The gateway, its policy engine and its database are the real thing.

Clean up with `docker compose -f demo/compose.yaml down`.

## The policy behind it

Tools are denied unless a rule allows them, and a matching deny always wins. This rule from [`configs/policy.example.json`](configs/policy.example.json) lets an agent read tickets only for its own tenant:

```json
{
  "id": "allow-same-tenant-support",
  "effect": "allow",
  "roles": ["support-agent"],
  "when": {
    "attribute": "agent.attributes.tenant",
    "operator": "equals",
    "valueFrom": "arguments.tenant"
  }
}
```

(Shortened: the full rule also checks the agent's clearance.)

## What it does

- **A person approves each agent.** Nobody gets a token until a listed approver signs in and approves that agent.
- **Tokens bound to one agent and one server.** OAuth 2.1 with PKCE `S256`, RFC 8707 audience checks and Ed25519-signed JWTs that expire after 15 minutes.
- **Stolen refresh tokens stop working.** Every refresh rotates the token. Reusing an old one revokes the whole session, including access tokens already issued.
- **Policy per tool.** Scopes, roles, conditions on the arguments, and rate limits.
- **An audit trail you can keep.** Calls are redacted, encrypted with AES-256-GCM and written to PostgreSQL, where triggers block updates and deletes.
- **Observable.** OpenTelemetry traces and a separate Prometheus listener, with no tokens or arguments in labels.

## Limitations

- **Password sign-in only.** Approvers are listed in an environment variable. There is no single sign-on or MFA yet.
- **Most off-the-shelf MCP clients cannot connect yet.** The gateway has no protected-resource metadata (RFC 9728) and no dynamic client registration, so clients cannot discover it.
- **JSON responses only.** Upstream servers that answer with an event stream or need an MCP session ID are not supported.
- **Only five MCP methods pass:** `initialize`, `notifications/initialized`, `ping`, `tools/list` and `tools/call`. `tools/list` is not filtered by policy.
- **Clients are registered by hand** in the `oauth_clients` table.
- **Rate limits are held in memory,** so each replica counts separately.
- **Audit keys come from an environment variable.** There is no KMS key wrapper yet.

## Documentation

- [Architecture and threat model](docs/architecture.md), with the decision records
- [API, configuration and observability reference](docs/reference.md)
- [Development: step-by-step `curl` flow, tests and CI](docs/development.md)
- [Deploying on AWS with Terraform](docs/deploy-aws.md)
- [Contributing](CONTRIBUTING.md)
- [Reporting a vulnerability](SECURITY.md)

## License

[Apache License 2.0](LICENSE)
