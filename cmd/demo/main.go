// Command demo registers a demo OAuth client and walks a running gateway
// through a sign-in, one allowed tool call, one denied tool call, and a stolen refresh
// token. It exits non-zero if any step does not behave as described. It is a
// local demo, not intended for production use.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store/postgres"
)

const (
	clientID     = "support-triage-client"
	agentID      = "support-triage"
	demoTimeout  = 60 * time.Second
	readyPoll    = 500 * time.Millisecond
	maxBodyBytes = 1 << 20
)

type demo struct {
	http        *http.Client
	baseURL     string
	audience    string
	redirectURI string
	username    string
	password    string
}

type tokens struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "demo failed:", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), demoTimeout)
	defer cancel()

	baseURL := strings.TrimRight(os.Getenv("DEMO_GATEWAY_URL"), "/")
	databaseURL := os.Getenv("DEMO_DATABASE_URL")
	if baseURL == "" || databaseURL == "" {
		return errors.New("DEMO_GATEWAY_URL and DEMO_DATABASE_URL are required")
	}
	d := &demo{
		http: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		baseURL:     baseURL,
		audience:    baseURL + "/mcp",
		redirectURI: baseURL + "/callback",
		username:    os.Getenv("DEMO_USERNAME"),
		password:    os.Getenv("DEMO_PASSWORD"),
	}

	// The gateway applies the database migrations before it reports ready.
	if err := d.waitReady(ctx); err != nil {
		return err
	}
	if err := d.registerClient(ctx, databaseURL); err != nil {
		return err
	}
	return d.walkthrough(ctx)
}

func (d *demo) walkthrough(ctx context.Context) error {
	fmt.Println("\nMCP OAuth 2.1 gateway demo: agent \"support-triage\", tenant \"acme-dev\"")

	_, status, err := d.login(ctx, "")
	if err != nil {
		return err
	}
	if status != http.StatusForbidden {
		return fmt.Errorf("authorize without a password returned HTTP %d, want 403", status)
	}
	step("Someone asks for a token without signing in", "403 DENIED")

	issued, status, err := d.login(ctx, d.password)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("sign-in returned HTTP %d, want 200", status)
	}
	step("An approver signs in and approves the agent", "tokens issued")

	const ownTenant = `{"tenant":"acme-dev"}`
	if err := d.expectTool(ctx, issued.Access, "tickets.read", ownTenant, http.StatusOK); err != nil {
		return err
	}
	step("Reads a ticket of its own tenant", "200 ALLOWED")

	if err := d.expectTool(ctx, issued.Access, "tickets.read", `{"tenant":"other-corp"}`, http.StatusForbidden); err != nil {
		return err
	}
	step("Reads a ticket of another tenant", "403 DENIED")

	if err := d.expectTool(ctx, issued.Access, "billing.refund", ownTenant, http.StatusForbidden); err != nil {
		return err
	}
	step("Issues a refund it has no permission for", "403 DENIED")

	rotated, status, err := d.refresh(ctx, issued.Refresh)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("refresh returned HTTP %d, want 200", status)
	}
	step("Refreshes its session", "refresh token rotated")

	_, status, err = d.refresh(ctx, issued.Refresh)
	if err != nil {
		return err
	}
	if status != http.StatusBadRequest {
		return fmt.Errorf("replayed refresh token returned HTTP %d, want 400", status)
	}
	step("A thief replays the old refresh token", "400 REJECTED")

	if err := d.expectTool(ctx, rotated.Access, "tickets.read", ownTenant, http.StatusUnauthorized); err != nil {
		return err
	}
	step("The whole session is now revoked", "401 for every token in it")

	fmt.Println("\nDemo passed. The policy behind it: configs/policy.example.json")
	return nil
}

func step(what, outcome string) {
	fmt.Printf("  %-44s %s\n", what, outcome)
}

func (d *demo) waitReady(ctx context.Context) error {
	for {
		status, _, err := d.do(ctx, http.MethodGet, "/readyz", "", "", nil)
		if err == nil && status == http.StatusOK {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("gateway did not become ready (last error: %v)", err)
		case <-time.After(readyPoll):
		}
	}
}

func (d *demo) registerClient(ctx context.Context, databaseURL string) error {
	db, err := postgres.Open(ctx, databaseURL)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()
	err = db.CreateClient(ctx, store.Client{
		ID:               clientID,
		Name:             "Demo client",
		AgentID:          agentID,
		RedirectURIs:     []string{d.redirectURI},
		AllowedAudiences: []string{d.audience},
		AllowedScopes:    []string{"mcp:tools:read", "mcp:tools:call"},
		Enabled:          true,
	})
	if err != nil && !errors.Is(err, store.ErrAlreadyExists) {
		return fmt.Errorf("register demo client: %w", err)
	}
	return nil
}

// login approves the demo client with the given password and exchanges the code
// for tokens. It returns the status of the first request that did not succeed.
func (d *demo) login(ctx context.Context, password string) (tokens, int, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return tokens{}, 0, fmt.Errorf("generate PKCE verifier: %w", err)
	}
	verifier := base64.RawURLEncoding.EncodeToString(raw[:])
	challenge := sha256.Sum256([]byte(verifier))

	form := url.Values{
		"username":              {d.username},
		"password":              {password},
		"decision":              {"approve"},
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {d.redirectURI},
		"scope":                 {"mcp:tools:read mcp:tools:call"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
		"resource":              {d.audience},
	}
	status, header, err := d.do(ctx, http.MethodPost, "/oauth/authorize", "application/x-www-form-urlencoded", "", []byte(form.Encode()))
	if err != nil || status != http.StatusSeeOther {
		return tokens{}, status, err
	}
	location, err := url.Parse(header.Get("Location"))
	if err != nil {
		return tokens{}, 0, fmt.Errorf("parse authorize redirect: %w", err)
	}

	return d.token(ctx, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {location.Query().Get("code")},
		"redirect_uri":  {d.redirectURI},
		"client_id":     {clientID},
		"code_verifier": {verifier},
		"resource":      {d.audience},
	})
}

func (d *demo) refresh(ctx context.Context, refreshToken string) (tokens, int, error) {
	return d.token(ctx, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {clientID},
	})
}

func (d *demo) token(ctx context.Context, form url.Values) (tokens, int, error) {
	var result tokens
	status, _, err := d.do(ctx, http.MethodPost, "/oauth/token", "application/x-www-form-urlencoded", "", []byte(form.Encode()), &result)
	return result, status, err
}

func (d *demo) expectTool(ctx context.Context, accessToken, tool, arguments string, want int) error {
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, tool, arguments)
	status, _, err := d.do(ctx, http.MethodPost, "/mcp", "application/json", accessToken, []byte(body))
	if err != nil {
		return err
	}
	if status != want {
		return fmt.Errorf("tool %s with %s returned HTTP %d, want %d", tool, arguments, status, want)
	}
	return nil
}

// do sends one request and, on a 200, decodes the JSON body into the optional
// result.
func (d *demo) do(ctx context.Context, method, path, contentType, bearer string, body []byte, result ...any) (int, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, method, d.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := d.http.Do(req) //nolint:gosec // The URL is the operator-supplied demo gateway address.
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return 0, nil, err
	}
	if resp.StatusCode == http.StatusOK && len(result) > 0 {
		if err := json.Unmarshal(data, result[0]); err != nil {
			return 0, nil, fmt.Errorf("decode %s response: %w", path, err)
		}
	}
	return resp.StatusCode, resp.Header, nil
}
