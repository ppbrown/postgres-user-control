// Package google is the Google Workspace identity provider. Sign-in is
// limited to one Workspace domain (the "hd" claim), and Add User checks users
// through the Admin SDK Directory API with the operator's delegated access.
package google

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"bolthole.com/postgres-user-control/internal/auth"
	"bolthole.com/postgres-user-control/internal/auth/oidc"
)

const directoryScope = "https://www.googleapis.com/auth/admin.directory.user.readonly"

// Config is the "google" block of the configuration file.
type Config struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	// HostedDomain is the Workspace domain allowed to sign in. It is not read
	// from the file: the config loader sets it to user_domain.
	HostedDomain string `json:"-"`
}

// Validate checks that all fields are present.
func (c Config) Validate() error {
	if c.ClientID == "" || c.ClientSecret == "" {
		return errors.New("google.client_id and client_secret are required")
	}
	if c.HostedDomain == "" {
		return errors.New("google hosted domain is not set")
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
	groupsURL    string
	http         *http.Client
	tokens       *oidc.TokenStore

	verifierOnce sync.Once
	verifier     *gooidc.IDTokenVerifier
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
		groupsURL:    "https://cloudidentity.googleapis.com",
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
	config := p.oauthConfig(request.RedirectURL)
	if request.GroupCheck {
		config.Scopes = append(config.Scopes, groupsScope)
	}
	return config.AuthCodeURL(request.State, oauth2.AccessTypeOffline, oauth2.ApprovalForce,
		oauth2.SetAuthURLParam("nonce", request.Nonce), oauth2.SetAuthURLParam("hd", p.config.HostedDomain),
		oauth2.SetAuthURLParam("code_challenge", request.CodeChallenge), oauth2.SetAuthURLParam("code_challenge_method", "S256"))
}

// oauthConfig is built per call, so its endpoints follow the current URLs.
// redirectURL may be empty for a token refresh.
func (p *Provider) oauthConfig(redirectURL string) *oauth2.Config {
	return oidc.OAuthConfig(p.config.ClientID, p.config.ClientSecret, p.authURL, p.tokenURL, redirectURL,
		"openid", "email", "profile", directoryScope)
}

func (p *Provider) refresh(ctx context.Context, refreshToken string) (*oauth2.Token, error) {
	token, err := oidc.Refresh(ctx, p.http, p.oauthConfig(""), refreshToken)
	if err != nil {
		return nil, fmt.Errorf("Google token refresh failed: %w", err)
	}
	return token, nil
}

func (p *Provider) Exchange(ctx context.Context, request auth.ExchangeRequest) (auth.Identity, error) {
	token, err := oidc.Exchange(ctx, p.http, p.oauthConfig(request.RedirectURL), request.Code, request.Verifier)
	if err != nil {
		return auth.Identity{}, err
	}
	if token.Expiry.IsZero() {
		return auth.Identity{}, errors.New("token response did not include an access token expiry")
	}
	claims, err := p.validateIDToken(ctx, oidc.IDToken(token), request.Nonce)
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
	verified, err := p.idTokenVerifier().Verify(ctx, token)
	if err != nil {
		return idClaims{}, err
	}
	var claims idClaims
	if err := verified.Claims(&claims); err != nil {
		return idClaims{}, err
	}
	switch {
	case claims.Issuer != "https://accounts.google.com" && claims.Issuer != "accounts.google.com":
		return idClaims{}, errors.New("issuer mismatch")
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
	return claims, nil
}

// idTokenVerifier is built on first use, so its key set URL follows the
// final jwksURL.
func (p *Provider) idTokenVerifier() *gooidc.IDTokenVerifier {
	p.verifierOnce.Do(func() {
		p.verifier = oidc.NewIDTokenVerifier(p.http, p.jwksURL, p.config.ClientID)
	})
	return p.verifier
}
