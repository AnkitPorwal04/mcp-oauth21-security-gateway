# Contributing

Bug reports, questions and pull requests are welcome. For anything larger than a small fix, open an issue first so we can agree on the approach before you write code.

Report security problems privately, as described in [SECURITY.md](SECURITY.md), never in a public issue.

## Set up

You need Go (the version in [`go.mod`](go.mod)) and Docker with Compose v2.

```bash
docker compose up -d --wait postgres
export GATEWAY_TEST_DATABASE_URL='postgres://mcp_gateway_dev:localdevpassword@127.0.0.1:5432/mcp_gateway_dev?sslmode=disable'
go test ./...
```

Without `GATEWAY_TEST_DATABASE_URL`, the PostgreSQL tests are skipped.

## Before you open a pull request

```bash
gofmt -s -l .          # prints nothing when the code is formatted
go vet ./...
golangci-lint run ./...
go test -race ./...    # needs a C compiler
docker compose -f demo/compose.yaml up --build --exit-code-from demo
```

CI runs these checks too, along with a secret scan, `govulncheck` and the Terraform checks.

- Keep each pull request to one change, and add a test that fails without it.
- If you change a policy rule or an endpoint, update `schemas/` or `api/` and the matching page in `docs/`.
- Never commit real tokens, keys or customer data, including in tests.

The [development guide](docs/development.md) has the step-by-step `curl` flow and the repository layout.
