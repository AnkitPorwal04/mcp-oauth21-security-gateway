# Changelog

## 0.1.1

A security fix. Everyone should upgrade from 0.1.0.

- **Policy bypass (high).** An approved agent could run a tool that its policy denies, by sending a request that the gateway and the MCP server read differently, for example with both `"method"` and `"Method"`. It worked only against MCP servers that ignore unknown fields. The gateway now refuses such requests with `400`.
- **Large numbers in policy conditions.** Whole numbers above 2^53 could count as equal when they differ in the last digits. They are now compared exactly.

If you ran 0.1.0, look in the audit trail for `mcp.lifecycle.completed` events whose parameters contain a tool name. That finds the simplest form of the bypass, not every form.

## 0.1.0

The first release: a gateway between AI agents and an MCP server. It decides which agent may call which tool, with which arguments, and records every call in an encrypted audit trail.

**This is a tested lab project, not ready for production.** Read the [limitations](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.1.0/README.md#limitations) before you expose it to a network.

### What it does

- **A person approves each agent.** Nobody gets a token until a listed approver signs in.
- **Short-lived tokens bound to one agent and one server.** Reusing an old refresh token shuts down the whole session.
- **A policy per tool.** Scopes, roles, conditions on the arguments and rate limits. Tools are denied unless a rule allows them.
- **Works with existing MCP clients.** Tested with Claude Code and the official TypeScript SDK, up to MCP version 2026-07-28.
- **An encrypted audit trail** in PostgreSQL, where triggers block updates and deletes.
- **OpenTelemetry traces and Prometheus metrics,** without tokens or arguments in them.

### Main limitations

- Approvers sign in with a password. There is no single sign-on or MFA.
- Clients are registered by hand in the database.
- Only tools pass through, not resources or prompts.

### Get it

- **See it work:** run the [one-command demo](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.1.0/README.md#try-it).
- **Container image** for amd64 and arm64: `docker pull ghcr.io/kpdagrt22/mcp-oauth21-security-gateway:0.1.0`
- **Binaries** for Linux, macOS and Windows are attached below.
- **Set it up:** [configuration](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.1.0/docs/reference.md#configuration), then [connect a client](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.1.0/docs/connect-a-client.md).

To check that a download was built from this repository:

```bash
gh attestation verify <file> --repo kpdagrt22/mcp-oauth21-security-gateway
```
