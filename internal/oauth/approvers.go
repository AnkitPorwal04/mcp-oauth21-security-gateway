package oauth

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/time/rate"
)

const (
	minApproverHashCost = 10
	// A higher cost would let a few sign-in attempts occupy the CPU for seconds.
	maxApproverHashCost = 14

	maxApproverUsernameLen = 128

	signInBurst          = 10
	signInRefill         = 10 * time.Second
	signInBuckets        = 1024
	signInMaxConcurrency = 4
)

var (
	errSignInFailed    = &OAuthError{Code: "access_denied", Description: "sign-in failed or the account may not approve this agent"}
	errTooManyAttempts = &OAuthError{Code: "access_denied", Description: "too many sign-in attempts"}
)

// Approver is a person who may let a client act as one of the listed agents.
type Approver struct {
	Username     string   `json:"username"`
	PasswordHash string   `json:"password_hash"`
	Agents       []string `json:"agents"`
}

// Approvers verifies the sign-in on the authorization page.
type Approvers struct {
	byUsername map[string]Approver
	// unknownHash is compared for unknown usernames, so that they take as long
	// to reject as known ones.
	unknownHash []byte

	// Attempts are limited per username. Hashing usernames into a fixed number
	// of buckets bounds memory and treats known and unknown names alike.
	seed    maphash.Seed
	buckets [signInBuckets]*rate.Limiter
	slots   chan struct{}
}

// ParseApprovers reads a JSON array of approvers. An empty string yields a set
// that rejects every sign-in.
func ParseApprovers(raw string) (*Approvers, error) {
	var list []Approver
	if strings.TrimSpace(raw) != "" {
		decoder := json.NewDecoder(strings.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&list); err != nil {
			return nil, fmt.Errorf("oauth: approvers must be a JSON array of username, password_hash and agents: %w", err)
		}
		if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
			return nil, errors.New("oauth: approvers must be a single JSON array")
		}
	}
	return newApprovers(list, minApproverHashCost)
}

func newApprovers(list []Approver, minCost int) (*Approvers, error) {
	a := &Approvers{
		byUsername: make(map[string]Approver, len(list)),
		seed:       maphash.MakeSeed(),
		slots:      make(chan struct{}, signInMaxConcurrency),
	}
	for i := range a.buckets {
		a.buckets[i] = rate.NewLimiter(rate.Every(signInRefill), signInBurst)
	}

	highestCost := minCost
	for i, approver := range list {
		if approver.Username == "" || len(approver.Username) > maxApproverUsernameLen ||
			strings.TrimSpace(approver.Username) != approver.Username {
			return nil, fmt.Errorf("oauth: approver %d: username must be 1 to %d characters without surrounding spaces", i, maxApproverUsernameLen)
		}
		if _, exists := a.byUsername[approver.Username]; exists {
			return nil, fmt.Errorf("oauth: approver %q is listed twice", approver.Username)
		}
		cost, err := bcrypt.Cost([]byte(approver.PasswordHash))
		if err != nil {
			return nil, fmt.Errorf("oauth: approver %q: password_hash must be a bcrypt hash", approver.Username)
		}
		if cost < minCost || cost > maxApproverHashCost {
			return nil, fmt.Errorf("oauth: approver %q: bcrypt cost must be between %d and %d", approver.Username, minCost, maxApproverHashCost)
		}
		if len(approver.Agents) == 0 {
			return nil, fmt.Errorf("oauth: approver %q: agents must list at least one agent ID", approver.Username)
		}
		highestCost = max(highestCost, cost)
		a.byUsername[approver.Username] = approver
	}

	unknown := make([]byte, 32)
	if _, err := rand.Read(unknown); err != nil {
		return nil, fmt.Errorf("oauth: generate placeholder password: %w", err)
	}
	hash, err := bcrypt.GenerateFromPassword(unknown, highestCost)
	if err != nil {
		return nil, fmt.Errorf("oauth: hash placeholder password: %w", err)
	}
	a.unknownHash = hash
	return a, nil
}

// Agents returns every agent ID that at least one approver may approve.
func (a *Approvers) Agents() []string {
	var agents []string
	for _, approver := range a.byUsername {
		agents = append(agents, approver.Agents...)
	}
	slices.Sort(agents)
	return slices.Compact(agents)
}

// known reports whether username belongs to a configured approver.
func (a *Approvers) known(username string) bool {
	_, ok := a.byUsername[username]
	return ok
}

// verify returns nil only when the password is correct and the approver may
// approve agentID. Every rejection looks the same to the caller.
func (a *Approvers) verify(ctx context.Context, now time.Time, username, password, agentID string) error {
	if !a.buckets[maphash.String(a.seed, username)%signInBuckets].AllowN(now, 1) {
		return errTooManyAttempts
	}
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	case <-ctx.Done():
		return ctx.Err()
	}

	approver, found := a.byUsername[username]
	hash := a.unknownHash
	if found {
		hash = []byte(approver.PasswordHash)
	}
	passwordOK := bcrypt.CompareHashAndPassword(hash, []byte(password)) == nil
	if !found || !passwordOK || !slices.Contains(approver.Agents, agentID) {
		return errSignInFailed
	}
	return nil
}
