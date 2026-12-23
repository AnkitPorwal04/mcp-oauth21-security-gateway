package oauth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	testApprover         = "alice"
	testApproverPassword = "correct horse battery staple"
)

func testHash(t *testing.T, password string) string {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("GenerateFromPassword() error = %v", err)
	}
	return string(hash)
}

func newTestApprovers(t *testing.T) *Approvers {
	t.Helper()
	approvers, err := newApprovers([]Approver{
		{Username: testApprover, PasswordHash: testHash(t, testApproverPassword), Agents: []string{testAgentID}},
		{Username: "bob", PasswordHash: testHash(t, "bob-password"), Agents: []string{"other-agent"}},
	}, bcrypt.MinCost)
	if err != nil {
		t.Fatalf("newApprovers() error = %v", err)
	}
	return approvers
}

func TestApproversVerify(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, username, password string
		want                     error
	}{
		{name: "correct", username: testApprover, password: testApproverPassword},
		{name: "wrong password", username: testApprover, password: "nope", want: errSignInFailed},
		{name: "empty password", username: testApprover, want: errSignInFailed},
		{name: "unknown user", username: "mallory", password: testApproverPassword, want: errSignInFailed},
		{name: "empty user", password: testApproverPassword, want: errSignInFailed},
		{name: "approver of another agent", username: "bob", password: "bob-password", want: errSignInFailed},
	}
	approvers := newTestApprovers(t)
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			err := approvers.verify(context.Background(), time.Now(), test.username, test.password, testAgentID)
			if !errors.Is(err, test.want) {
				t.Fatalf("verify() error = %v, want %v", err, test.want)
			}
		})
	}
}

func TestApproversLimitAttemptsPerUsername(t *testing.T) {
	t.Parallel()
	approvers := newTestApprovers(t)
	now := time.Now()
	for range signInBurst {
		if err := approvers.verify(context.Background(), now, testApprover, "nope", testAgentID); !errors.Is(err, errSignInFailed) {
			t.Fatalf("verify() error = %v, want sign-in failure", err)
		}
	}
	if err := approvers.verify(context.Background(), now, testApprover, testApproverPassword, testAgentID); !errors.Is(err, errTooManyAttempts) {
		t.Fatalf("verify() after the burst error = %v, want too many attempts", err)
	}
	if err := approvers.verify(context.Background(), now.Add(signInRefill), testApprover, testApproverPassword, testAgentID); err != nil {
		t.Fatalf("verify() after the refill error = %v", err)
	}
}

func TestApproversVerifyStopsWaitingWhenCanceled(t *testing.T) {
	t.Parallel()
	approvers := newTestApprovers(t)
	for range signInMaxConcurrency {
		approvers.slots <- struct{}{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := approvers.verify(ctx, time.Now(), testApprover, testApproverPassword, testAgentID); !errors.Is(err, context.Canceled) {
		t.Fatalf("verify() error = %v, want context.Canceled", err)
	}
}

func TestParseApprovers(t *testing.T) {
	t.Parallel()
	hash, err := bcrypt.GenerateFromPassword([]byte("pw"), minApproverHashCost)
	if err != nil {
		t.Fatal(err)
	}
	// htpasswd writes the $2y$ prefix for the same algorithm.
	good := strings.Replace(string(hash), "$2a$", "$2y$", 1)
	entry := func(user, hash, agents string) string {
		return `{"username":"` + user + `","password_hash":"` + hash + `","agents":` + agents + `}`
	}

	approvers, err := ParseApprovers("[" + entry("alice", good, `["a","b"]`) + "," + entry("bob", good, `["b"]`) + "]")
	if err != nil {
		t.Fatalf("ParseApprovers() error = %v", err)
	}
	if got := strings.Join(approvers.Agents(), ","); got != "a,b" {
		t.Errorf("Agents() = %q, want a,b", got)
	}
	if err := approvers.verify(context.Background(), time.Now(), "alice", "pw", "a"); err != nil {
		t.Errorf("verify() with a $2y$ hash error = %v", err)
	}

	empty, err := ParseApprovers("  ")
	if err != nil {
		t.Fatalf("ParseApprovers(empty) error = %v", err)
	}
	if err := empty.verify(context.Background(), time.Now(), "", "", "a"); !errors.Is(err, errSignInFailed) {
		t.Errorf("empty set verify() error = %v, want sign-in failure", err)
	}

	for name, raw := range map[string]string{
		"not JSON":        "alice",
		"trailing data":   "[] []",
		"unknown field":   `[{"username":"alice","password":"pw","agents":["a"]}]`,
		"plain password":  "[" + entry("alice", "pw", `["a"]`) + "]",
		"weak hash":       "[" + entry("alice", testHash(t, "pw"), `["a"]`) + "]",
		"very slow hash":  "[" + entry("alice", strings.Replace(good, "$10$", "$31$", 1), `["a"]`) + "]",
		"no agents":       "[" + entry("alice", good, `[]`) + "]",
		"no username":     "[" + entry("", good, `["a"]`) + "]",
		"padded username": "[" + entry(" alice", good, `["a"]`) + "]",
		"duplicate":       "[" + entry("alice", good, `["a"]`) + "," + entry("alice", good, `["a"]`) + "]",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := ParseApprovers(raw)
			if err == nil {
				t.Fatal("ParseApprovers() error = nil, want an error")
			}
			if strings.Contains(err.Error(), "$2") {
				t.Errorf("error leaks a password hash: %v", err)
			}
		})
	}
}
