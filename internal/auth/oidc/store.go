package oidc

import (
	"context"
	"errors"
	"sync"
	"time"

	"golang.org/x/oauth2"
)

// Tokens are the delegated tokens held for one app session.
type Tokens struct {
	AccessToken    string
	RefreshToken   string
	Expires        time.Time
	SessionExpires time.Time
	// Groups, when not nil, are the group IDs the ID token listed at sign-in,
	// for providers that put them there.
	Groups []string
}

// RefreshFunc redeems a refresh token at the provider's token endpoint.
type RefreshFunc func(ctx context.Context, refreshToken string) (*oauth2.Token, error)

// TokenStore keeps delegated tokens in memory, keyed by app session ID.
// Tokens are never persisted, so sessions do not survive a restart and are
// not shared between replicas.
type TokenStore struct {
	mu     sync.Mutex
	tokens map[string]Tokens
}

// NewTokenStore returns an empty store.
func NewTokenStore() *TokenStore {
	return &TokenStore{tokens: make(map[string]Tokens)}
}

// Put stores tokens for a session and drops any sessions that have ended.
func (s *TokenStore) Put(sessionID string, tokens Tokens) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for id, existing := range s.tokens {
		if !existing.SessionExpires.IsZero() && existing.SessionExpires.Before(now) {
			delete(s.tokens, id)
		}
	}
	s.tokens[sessionID] = tokens
}

// Get returns the stored tokens for a session.
func (s *TokenStore) Get(sessionID string) (Tokens, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tokens, ok := s.tokens[sessionID]
	return tokens, ok
}

// Delete forgets a session's tokens.
func (s *TokenStore) Delete(sessionID string) {
	s.mu.Lock()
	delete(s.tokens, sessionID)
	s.mu.Unlock()
}

// Active reports whether the session still has usable delegated access: the
// session has not ended, and there is either a refresh token or an unexpired
// access token. Sessions that fail the check are removed.
func (s *TokenStore) Active(sessionID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	token, ok := s.tokens[sessionID]
	if !ok {
		return false
	}
	now := time.Now()
	if (!token.SessionExpires.IsZero() && !now.Before(token.SessionExpires)) ||
		(token.RefreshToken == "" && (token.AccessToken == "" || !now.Before(token.Expires))) {
		delete(s.tokens, sessionID)
		return false
	}
	return true
}

// AccessToken returns a usable access token for the session, refreshing it
// when it is about to expire or when forceRefresh is set. If another request
// refreshed the same session concurrently, its result wins.
func (s *TokenStore) AccessToken(ctx context.Context, sessionID string, forceRefresh bool, refresh RefreshFunc) (string, error) {
	s.mu.Lock()
	token, ok := s.tokens[sessionID]
	if ok && !token.SessionExpires.IsZero() && token.SessionExpires.Before(time.Now()) {
		delete(s.tokens, sessionID)
		ok = false
	}
	s.mu.Unlock()
	if !ok {
		return "", errors.New("delegated session has expired; sign in again")
	}
	if !forceRefresh && token.AccessToken != "" && time.Until(token.Expires) > time.Minute {
		return token.AccessToken, nil
	}
	if token.RefreshToken == "" {
		return "", errors.New("delegated access has expired; sign in again")
	}
	originalRefreshToken := token.RefreshToken

	refreshed, err := refresh(ctx, token.RefreshToken)
	if err != nil {
		return "", err
	}
	if refreshed == nil || refreshed.AccessToken == "" || refreshed.Expiry.IsZero() {
		return "", errors.New("invalid token refresh response")
	}
	if refreshed.RefreshToken == "" {
		refreshed.RefreshToken = token.RefreshToken
	}
	token = Tokens{
		AccessToken: refreshed.AccessToken, RefreshToken: refreshed.RefreshToken,
		Expires: refreshed.Expiry, SessionExpires: token.SessionExpires, Groups: token.Groups,
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	current, stillExists := s.tokens[sessionID]
	if !stillExists {
		return "", errors.New("delegated session has expired; sign in again")
	}
	if current.RefreshToken != originalRefreshToken {
		if current.AccessToken != "" && time.Now().Before(current.Expires) {
			return current.AccessToken, nil
		}
		return "", errors.New("delegated session changed; try again")
	}
	s.tokens[sessionID] = token
	return token.AccessToken, nil
}

// TokensFrom converts a successful code exchange into stored tokens.
func TokensFrom(response *oauth2.Token, sessionExpires time.Time) Tokens {
	return Tokens{
		AccessToken: response.AccessToken, RefreshToken: response.RefreshToken,
		Expires:        response.Expiry,
		SessionExpires: sessionExpires,
	}
}
