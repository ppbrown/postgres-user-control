// Package auth is the provider-independent sign-in layer: the OAuth
// authorization-code flow with PKCE, signed session cookies, and the
// middleware that protects app routes. Identity providers plug in through the
// Provider interface.
package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"time"
)

// sessionLifetime is how long an app session lasts after sign-in.
const sessionLifetime = 8 * time.Hour

// Identity is the signed-in operator, as reported by the provider.
type Identity struct {
	Subject string // stable, provider-unique user ID
	Email   string
}

// AuthRequest holds what a provider needs to build its authorization URL.
type AuthRequest struct {
	RedirectURL   string
	State         string
	Nonce         string
	CodeChallenge string // S256 PKCE challenge
	// GroupCheck reports that InGroup will be called for this sign-in, so
	// the provider should ask for any access that needs.
	GroupCheck bool
}

// ExchangeRequest holds what a provider needs to redeem the authorization code.
type ExchangeRequest struct {
	SessionID      string // the app session being created
	SessionExpires time.Time
	Code           string
	Verifier       string // PKCE verifier
	RedirectURL    string
	Nonce          string
}

// Provider is an OpenID Connect identity provider.
type Provider interface {
	// Name is the provider's display name, such as "Microsoft Entra".
	Name() string
	// Binding identifies this provider configuration (for example tenant and
	// client). Sessions created under a different binding are rejected.
	Binding() string
	// AuthCodeURL returns the URL that starts sign-in at the provider.
	AuthCodeURL(AuthRequest) string
	// Exchange redeems the authorization code, validates the ID token, keeps
	// any delegated tokens for the session, and returns the operator.
	Exchange(context.Context, ExchangeRequest) (Identity, error)
	// SessionActive reports whether the provider still holds delegated
	// access for the session.
	SessionActive(sessionID string) bool
	// EndSession forgets the session's delegated tokens.
	EndSession(sessionID string)
	// SignOutURL is the provider's sign-out page, or "" if it has none.
	SignOutURL() string
	// UserExists reports whether the directory has a user with this email,
	// using the session's delegated access.
	UserExists(ctx context.Context, sessionID, email string) (bool, error)
	// InGroup reports whether the operator signed in to the session is a
	// member of group, in the provider's own group naming. It is called right
	// after Exchange.
	InGroup(ctx context.Context, sessionID, email, group string) (bool, error)
}

// Session is the signed content of the session cookie.
type Session struct {
	ID      string `json:"id"`
	Subject string `json:"subject"`
	Email   string `json:"email"`
	Binding string `json:"binding"`
	Expires int64  `json:"expires"`
}

type sessionContextKey struct{}

// SessionFrom returns the session that RequireLogin attached to the context.
func SessionFrom(ctx context.Context) (Session, bool) {
	session, ok := ctx.Value(sessionContextKey{}).(Session)
	return session, ok
}

// Service runs sign-in for one provider and signs app cookies. In proxy mode
// (see NewProxyService) and developer mode (see NewDeveloperService) it has
// no provider.
type Service struct {
	provider       Provider
	proxy          bool
	developerEmail string
	access         Access
	key            []byte
}

// NewService returns a service for the provider. sessionSecret is empty or
// at least 32 random bytes encoded as base64url without padding; see
// sessionKey.
func NewService(provider Provider, sessionSecret string) (*Service, error) {
	if provider == nil {
		return nil, errors.New("an identity provider is required")
	}
	key, err := sessionKey(sessionSecret)
	if err != nil {
		return nil, err
	}
	return &Service{provider: provider, key: key}, nil
}

// sessionKey returns the key that signs app cookies and apply plans. An
// empty secret gets a random key: delegated tokens are held only in memory,
// so sessions cannot outlive the process anyway.
func sessionKey(secret string) ([]byte, error) {
	if secret == "" {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		return key, nil
	}
	return ParseSessionSecret(secret)
}

// ParseSessionSecret decodes and checks a session secret.
func ParseSessionSecret(secret string) ([]byte, error) {
	key, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil || len(key) < 32 {
		return nil, errors.New("session_secret must be at least 32 random bytes encoded as base64url without padding")
	}
	return key, nil
}

// ProviderName is the provider's display name.
func (s *Service) ProviderName() string {
	switch {
	case s.proxy:
		return "reverse proxy"
	case s.developerEmail != "":
		return "developer mode"
	}
	return s.provider.Name()
}

// HasProviderSignOut reports whether the provider offers a sign-out page.
func (s *Service) HasProviderSignOut() bool {
	return s.provider != nil && s.provider.SignOutURL() != ""
}

// UserExists checks the provider's directory using the delegated access of
// the session in ctx. In proxy and developer modes there is no directory, so
// every user is reported as existing.
func (s *Service) UserExists(ctx context.Context, email string) (bool, error) {
	if s.provider == nil {
		return true, nil
	}
	session, ok := SessionFrom(ctx)
	if !ok || session.ID == "" {
		return false, errors.New("delegated session is unavailable")
	}
	return s.provider.UserExists(ctx, session.ID, email)
}
