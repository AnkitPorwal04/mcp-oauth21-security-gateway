package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/observability"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/problem"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

type loggingFailureStore struct {
	store.OAuthStore
	clientErr  error
	codeErr    error
	refreshErr error
}

func (s loggingFailureStore) GetClient(ctx context.Context, id string) (store.Client, error) {
	if s.clientErr != nil {
		return store.Client{}, s.clientErr
	}
	return s.OAuthStore.GetClient(ctx, id)
}

func (s loggingFailureStore) GetAuthCode(ctx context.Context, hash []byte) (store.AuthCode, error) {
	if s.codeErr != nil {
		return store.AuthCode{}, s.codeErr
	}
	return s.OAuthStore.GetAuthCode(ctx, hash)
}

func (s loggingFailureStore) GetRefreshToken(ctx context.Context, hash []byte) (store.RefreshToken, error) {
	if s.refreshErr != nil {
		return store.RefreshToken{}, s.refreshErr
	}
	return s.OAuthStore.GetRefreshToken(ctx, hash)
}

func TestHTTPInternalErrorLogsSafeCause(t *testing.T) {
	t.Parallel()
	const (
		code    = "synthetic-code-sentinel"
		refresh = "synthetic-refresh-sentinel"
		traceID = "1234567890abcdef1234567890abcdef"
	)
	// A driver error can contain credentials in message/detail fields. Even
	// strings originating in a dependency must not be included in the log.
	driverErr := &pgconn.PgError{
		Code: "08006", Message: "connection failed: " + testApproverPassword,
		Detail: code + " " + refresh,
	}
	deadlineErr := fmt.Errorf("private error %s: %w", code, context.DeadlineExceeded)
	for _, tc := range []struct {
		name                           string
		req                            func() *http.Request
		clientErr, codeErr, refreshErr error
		status                         int
		problemCode                    string
		localTrace                     bool
		operation, cause               string
	}{
		{
			name: "authorize database error",
			req: func() *http.Request {
				return formRequest(http.MethodPost, "/oauth/authorize", approvalForm(validAuthorizeRequest()))
			},
			clientErr: driverErr, status: http.StatusInternalServerError, operation: "load client", cause: "database error",
		},
		{
			name: "authorize connection refused",
			req: func() *http.Request {
				return formRequest(http.MethodPost, "/oauth/authorize", approvalForm(validAuthorizeRequest()))
			},
			clientErr: fmt.Errorf("private host: %w", syscall.ECONNREFUSED), status: http.StatusInternalServerError, operation: "load client", cause: "connection refused",
			localTrace: true,
		},
		{
			name: "token deadline",
			req: func() *http.Request {
				return formRequest(http.MethodPost, "/oauth/token", tokenForm(exchangeRequest(code)))
			},
			codeErr: deadlineErr, status: http.StatusInternalServerError, operation: "load authorization code", cause: "context deadline exceeded",
		},
		{
			name: "refresh unknown internal error",
			req: func() *http.Request {
				return formRequest(http.MethodPost, "/oauth/token", tokenForm(refreshRequest(refresh)))
			},
			refreshErr: errors.New("private dependency message: " + refresh), status: http.StatusInternalServerError, operation: "load refresh token", cause: "unexpected error",
		},
		{
			name: "wrong code",
			req: func() *http.Request {
				return formRequest(http.MethodPost, "/oauth/token", tokenForm(exchangeRequest(code)))
			},
			status: http.StatusBadRequest, problemCode: "invalid_grant",
		},
		{
			name: "wrong refresh token",
			req: func() *http.Request {
				return formRequest(http.MethodPost, "/oauth/token", tokenForm(refreshRequest(refresh)))
			},
			status: http.StatusBadRequest, problemCode: "invalid_grant",
		},
		{
			name: "wrong password",
			req: func() *http.Request {
				req := validAuthorizeRequest()
				req.Password = "synthetic-wrong-password"
				return formRequest(http.MethodPost, "/oauth/authorize", approvalForm(req))
			},
			status: http.StatusForbidden,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			env.svc.store = loggingFailureStore{OAuthStore: env.store, clientErr: tc.clientErr, codeErr: tc.codeErr, refreshErr: tc.refreshErr}
			var logs bytes.Buffer
			logger := slog.New(observability.NewContextHandler(slog.NewJSONHandler(&logs, nil)))
			env.svc.logger = logger
			env.svc.telemetry.Logger = logger
			handler := env.svc.telemetry.HTTPMiddleware(newTestMux(t, env))
			req := tc.req()
			if !tc.localTrace {
				req.Header.Set("traceparent", "00-"+traceID+"-0123456789abcdef-01")
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.status, rec.Body)
			}
			if tc.status == http.StatusInternalServerError {
				want := httptest.NewRecorder()
				problem.WriteStatus(want, http.StatusInternalServerError, "server_error", "Internal Server Error", "The authorization server encountered an unexpected error.")
				if rec.Body.String() != want.Body.String() || rec.Header().Get("Content-Type") != want.Header().Get("Content-Type") || rec.Header().Get("Cache-Control") != want.Header().Get("Cache-Control") || rec.Header().Get("X-Content-Type-Options") != want.Header().Get("X-Content-Type-Options") {
					t.Fatalf("public problem changed: %v %s", rec.Header(), rec.Body)
				}
			} else if tc.problemCode != "" && decodeProblem(t, rec)["error"] != tc.problemCode {
				t.Fatalf("expected %s", tc.problemCode)
			}
			for _, secret := range []string{testApproverPassword, code, refresh, testVerifier, "synthetic-wrong-password", "private host", "private dependency message"} {
				if strings.Contains(logs.String(), secret) || strings.Contains(rec.Body.String(), secret) {
					t.Errorf("secret leaked in response or logs: %q", secret)
				}
			}
			var errorsLogged, accessLogged int
			var errorTrace, accessTrace, errorSpan, accessSpan any
			for line := range strings.SplitSeq(strings.TrimSpace(logs.String()), "\n") {
				var entry map[string]any
				if err := json.Unmarshal([]byte(line), &entry); err != nil {
					t.Fatalf("invalid log record: %v", err)
				}
				if entry["level"] == "ERROR" {
					errorsLogged++
					errorTrace, errorSpan = entry["trace_id"], entry["span_id"]
					if entry["msg"] != "oauth request failed" || entry["operation"] != tc.operation || entry["cause"] != tc.cause {
						t.Errorf("error record = %v, want operation %q, cause %q", entry, tc.operation, tc.cause)
					}
				}
				if entry["msg"] == "http request completed" {
					accessLogged++
					accessTrace, accessSpan = entry["trace_id"], entry["span_id"]
					if entry["status"] != float64(tc.status) {
						t.Errorf("access record = %v", entry)
					}
				}
			}
			gotTrace, ok := accessTrace.(string)
			if !ok || len(gotTrace) != 32 || (!tc.localTrace && gotTrace != traceID) {
				t.Errorf("unexpected access trace %v", accessTrace)
			}
			wantErrors := 0
			if tc.status == http.StatusInternalServerError {
				wantErrors = 1
				if errorTrace != accessTrace || errorSpan != accessSpan || errorSpan == nil {
					t.Errorf("error trace/span %v/%v does not match access %v/%v", errorTrace, errorSpan, accessTrace, accessSpan)
				}
			}
			if errorsLogged != wantErrors || accessLogged != 1 {
				t.Errorf("ERROR logs = %d, want %d; access logs = %d, want 1; logs:\n%s", errorsLogged, wantErrors, accessLogged, logs.String())
			}
		})
	}
}
