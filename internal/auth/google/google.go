// Package google is the Google Workspace identity provider. Sign-in is
// limited to one Workspace domain (the "hd" claim). With directory_lookup
// enabled, Add User checks users through the Admin SDK Directory API with the
// operator's delegated access.
package google

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"bolthole.com/postgres-user-control/internal/auth"
	"bolthole.com/postgres-user-control/internal/auth/oidc"
)

const directoryScope = "https://www.googleapis.com/auth/admin.directory.user.readonly"

// Config is the "google" block of the configuration file.
type Config struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	// HostedDomain is the Workspace domain allowed to sign in. The config
	// loader defaults it to user_domain.
	HostedDomain string `json:"hosted_domain"`
	// DirectoryLookup makes Add User check the Admin SDK Directory API for the
	// new user. It adds an Admin SDK scope to sign-in, which Workspace accepts
	// only after an admin trusts the app, so it is off by default.
	DirectoryLookup bool `json:"directory_lookup"`
}

// Validate checks that all fields are present.
func (c Config) Validate() error {
	if c.ClientID == "" || c.ClientSecret == "" {
		return errors.New("google.client_id and client_secret are required")
	}
	if c.HostedDomain == "" {
		return errors.New("google.hosted_domain is required")
	}
	return nil
}

// Provider implements auth.Provider for Google Workspace.
type Provider struct {
	config       Config
	authURL      string
	tokenURL     string
	jwksURL      string
	directoryURL string
	http         *http.Client
	tokens       *oidc.TokenStore
}

var _ auth.Provider = (*Provider)(nil)

// New returns a Google provider for the configuration.
func New(config Config) (*Provider, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	config.HostedDomain = strings.ToLower(config.HostedDomain)
	return &Provider{
		config:       config,
		authURL:      "https://accounts.google.com/o/oauth2/v2/auth",
		tokenURL:     "https://oauth2.googleapis.com/token",
		jwksURL:      "https://www.googleapis.com/oauth2/v3/certs",
		directoryURL: "https://admin.googleapis.com",
		http:         oidc.NewHTTPClient(),
		tokens:       oidc.NewTokenStore(),
	}, nil
}

func (p *Provider) Name() string { return "Google Workspace" }

func (p *Provider) Binding() string {
	return "google:" + p.config.HostedDomain + ":" + p.config.ClientID
}

// SignOutURL is empty: Google offers no OpenID Connect sign-out endpoint.
func (p *Provider) SignOutURL() string { return "" }

func (p *Provider) SessionActive(sessionID string) bool { return p.tokens.Active(sessionID) }

func (p *Provider) EndSession(sessionID string) { p.tokens.Delete(sessionID) }

// AuthCodeURL asks for offline access with a consent prompt, so Google always
// returns a refresh token and the session can outlive the one-hour access token.
func (p *Provider) AuthCodeURL(request auth.AuthRequest) string {
	scope := "openid email profile"
	if p.config.DirectoryLookup {
		scope += " " + directoryScope
	}
	params := url.Values{
		"client_id": {p.config.ClientID}, "response_type": {"code"}, "redirect_uri": {request.RedirectURL},
		"scope": {scope}, "state": {request.State}, "nonce": {request.Nonce},
		"code_challenge": {request.CodeChallenge}, "code_challenge_method": {"S256"},
		"access_type": {"offline"}, "prompt": {"consent"}, "hd": {p.config.HostedDomain},
	}
	return p.authURL + "?" + params.Encode()
}

func (p *Provider) tokenClient() oidc.Client {
	return oidc.Client{TokenURL: p.tokenURL, ClientID: p.config.ClientID, ClientSecret: p.config.ClientSecret, HTTP: p.http}
}

func (p *Provider) Exchange(ctx context.Context, request auth.ExchangeRequest) (auth.Identity, error) {
	token, err := p.tokenClient().Exchange(ctx, request.Code, request.Verifier, request.RedirectURL)
	if err != nil {
		return auth.Identity{}, err
	}
	if token.AccessToken == "" || token.ExpiresIn <= 0 {
		return auth.Identity{}, errors.New("token response did not include an access token")
	}
	claims, err := p.validateIDToken(ctx, token.IDToken, request.Nonce)
	if err != nil {
		return auth.Identity{}, fmt.Errorf("identity token validation failed: %w", err)
	}
	p.tokens.Put(request.SessionID, oidc.TokensFrom(token, request.SessionExpires))
	return auth.Identity{Subject: claims.Subject, Email: claims.Email}, nil
}

type idClaims struct {
	Issuer        string   `json:"iss"`
	Audience      string   `json:"aud"`
	Subject       string   `json:"sub"`
	Email         string   `json:"email"`
	EmailVerified flexBool `json:"email_verified"`
	HostedDomain  string   `json:"hd"`
	Nonce         string   `json:"nonce"`
	Expires       int64    `json:"exp"`
	NotBefore     int64    `json:"nbf"`
	IssuedAt      int64    `json:"iat"`
}

// flexBool accepts both true and "true"; Google has used both forms for
// email_verified.
type flexBool bool

func (b *flexBool) UnmarshalJSON(data []byte) error {
	switch string(data) {
	case "true", `"true"`:
		*b = true
	case "false", `"false"`, "null":
		*b = false
	default:
		return fmt.Errorf("invalid boolean %s", data)
	}
	return nil
}

func (p *Provider) validateIDToken(ctx context.Context, token, nonce string) (idClaims, error) {
	payload, err := oidc.VerifyRS256(ctx, p.http, p.jwksURL, token)
	if err != nil {
		return idClaims{}, err
	}
	var claims idClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return idClaims{}, err
	}
	switch {
	case claims.Issuer != "https://accounts.google.com" && claims.Issuer != "accounts.google.com":
		return idClaims{}, errors.New("issuer mismatch")
	case claims.Audience != p.config.ClientID:
		return idClaims{}, errors.New("audience mismatch")
	case !strings.EqualFold(claims.HostedDomain, p.config.HostedDomain):
		// Without this check any Google account, including personal Gmail, could sign in.
		return idClaims{}, fmt.Errorf("hosted domain %q is not %q", claims.HostedDomain, p.config.HostedDomain)
	case claims.Subject == "" || claims.Email == "":
		return idClaims{}, errors.New("required claims missing")
	case !bool(claims.EmailVerified):
		return idClaims{}, errors.New("email address is not verified")
	case claims.Nonce != nonce:
		return idClaims{}, errors.New("nonce mismatch")
	}
	if err := oidc.CheckLifetime(claims.Expires, claims.IssuedAt, claims.NotBefore); err != nil {
		return idClaims{}, err
	}
	return claims, nil
}
