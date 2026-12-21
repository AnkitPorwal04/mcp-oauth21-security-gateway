## Summary

<!-- Describe what changed and why. Keep it focused on one logical change. -->

## Linked Issue

<!-- Use a closing keyword where applicable, for example: Closes #123 -->

Closes #

## Security & Operational Impact

<!-- Explain how this change affects OAuth/PKCE flows, token handling, policy enforcement, attack surface, observability, or deployment safety. State "None" only when genuinely not applicable. -->

- **Security impact:**
- **Token / identity impact:**
- **Operational and observability impact:**

- [ ] No secrets, OAuth tokens, client secrets, signing keys, real credentials, personal data, or employer-confidential data are included.
- [ ] Inputs are validated and errors do not leak token values, authorization codes, or secrets.
- [ ] Tests cover the changed behavior, including negative/security cases where applicable.

## Verification Output

<!-- Paste relevant command output or link to the passing workflow run. -->

```text
# Example:
# go vet ./...
# go test -race -cover ./...
# golangci-lint run ./...
# govulncheck ./...
```

## Checklist

- [ ] The pull request targets `main` and links the relevant issue.
- [ ] The required `ci` check passes.
- [ ] Documentation and an ADR are updated when an architectural decision changes.
- [ ] Commits contain no personal/employer emails, internal URLs, or environment-specific files.
- [ ] Container changes preserve non-root execution and a minimal runtime image.
