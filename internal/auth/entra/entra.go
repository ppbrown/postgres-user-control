// Package entra is the Microsoft Entra ID identity provider. Sign-in is
// limited to one tenant, and Add User checks users through Microsoft Graph
// with the operator's delegated User.ReadBasic.All permission.
package entra

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"bolthole.com/postgres-user-control/internal/auth"
	"bolthole.com/postgres-user-control/internal/auth/oidc"
)

const graphScope = "https://graph.microsoft.com/User.ReadBasic.All"

// Config is the "entra" block of the configuration file.
type Config struct {
	TenantID     string `json:"tenant_id"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	// AuditBlobContainer, when set, turns on audit logging to this Azure blob
	// container, such as https://account.blob.core.windows.net/audit.
	AuditBlobContainer string `json:"audit_blob_container"`
}

// Validate checks that the required fields are present, the tenant ID is a
// GUID, and any audit container URL is an https URL naming a container.
func (c Config) Validate() error {
	if !validTenantID(c.TenantID) || c.ClientID == "" || c.ClientSecret == "" {
		return errors.New("entra.tenant_id, client_id, and client_secret are required")
	}
	if c.AuditBlobContainer != "" {
		u, err := url.Parse(c.AuditBlobContainer)
		if err != nil || u.Scheme != "https" || u.Host == "" || strings.Trim(u.Path, "/") == "" ||
			strings.Contains(strings.Trim(u.Path, "/"), "/") || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("entra.audit_blob_container must be https://<account>.blob.core.windows.net/<container>")
		}
	}
	return nil
}

// Provider implements auth.Provider for Microsoft Entra ID.
type Provider struct {
	config    Config
	authority string // https://login.microsoftonline.com/<tenant>; tests point it at a fake server
	graphURL  string
	http      *http.Client
	tokens    *oidc.TokenStore

	verifierOnce sync.Once
	verifier     *gooidc.IDTokenVerifier
}

var _ auth.Provider = (*Provider)(nil)

// New returns an Entra provider for the configuration.
func New(config Config) (*Provider, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	config.TenantID = strings.ToLower(config.TenantID)
	return &Provider{
		config:    config,
		authority: "https://login.microsoftonline.com/" + config.TenantID,
		graphURL:  "https://graph.microsoft.com",
		http:      oidc.NewHTTPClient(),
		tokens:    oidc.NewTokenStore(),
	}, nil
}

func (p *Provider) Name() string { return "Microsoft Entra" }

func (p *Provider) Binding() string { return "entra:" + p.config.TenantID + ":" + p.config.ClientID }

func (p *Provider) SignOutURL() string { return p.authority + "/oauth2/v2.0/logout" }

func (p *Provider) SessionActive(sessionID string) bool { return p.tokens.Active(sessionID) }

func (p *Provider) EndSession(sessionID string) { p.tokens.Delete(sessionID) }

func (p *Provider) AuthCodeURL(request auth.AuthRequest) string {
	return p.oauthConfig(request.RedirectURL).AuthCodeURL(request.State,
		oauth2.SetAuthURLParam("response_mode", "query"), oauth2.SetAuthURLParam("nonce", request.Nonce),
		oauth2.SetAuthURLParam("code_challenge", request.CodeChallenge), oauth2.SetAuthURLParam("code_challenge_method", "S256"))
}

// oauthConfig is built per call, so its endpoints follow the current
// authority. redirectURL may be empty for a token refresh.
func (p *Provider) oauthConfig(redirectURL string) *oauth2.Config {
	return oidc.OAuthConfig(p.config.ClientID, p.config.ClientSecret,
		p.authority+"/oauth2/v2.0/authorize", p.authority+"/oauth2/v2.0/token", redirectURL,
		"openid", "profile", "email", "offline_access", graphScope)
}

// refresh sends no scope, so the new tokens carry the scopes consented at
// sign-in; scope is optional on Entra's refresh_token grant.
func (p *Provider) refresh(ctx context.Context, refreshToken string) (*oauth2.Token, error) {
	token, err := oidc.Refresh(ctx, p.http, p.oauthConfig(""), refreshToken)
	if err != nil {
		return nil, fmt.Errorf("Microsoft Graph token refresh failed: %w", err)
	}
	return token, nil
}

func (p *Provider) Exchange(ctx context.Context, request auth.ExchangeRequest) (auth.Identity, error) {
	token, err := oidc.Exchange(ctx, p.http, p.oauthConfig(request.RedirectURL), request.Code, request.Verifier)
	if err != nil {
		return auth.Identity{}, err
	}
	if token.Expiry.IsZero() {
		return auth.Identity{}, errors.New("token response did not include Microsoft Graph access")
	}
	claims, err := p.validateIDToken(ctx, oidc.IDToken(token), request.Nonce)
	if err != nil {
		return auth.Identity{}, fmt.Errorf("identity token validation failed: %w", err)
	}
	tokens := oidc.TokensFrom(token, request.SessionExpires)
	if _, overage := claims.ClaimNames["groups"]; !overage {
		tokens.Groups = claims.Groups
	}
	p.tokens.Put(request.SessionID, tokens)
	email := claims.Email
	if email == "" {
		email = claims.PreferredUsername
	}
	return auth.Identity{Subject: claims.ObjectID, Email: email}, nil
}

type idClaims struct {
	Issuer            string `json:"iss"`
	Audience          string `json:"aud"`
	TenantID          string `json:"tid"`
	Subject           string `json:"sub"`
	ObjectID          string `json:"oid"`
	Email             string `json:"email"`
	PreferredUsername string `json:"preferred_username"`
	Nonce             string `json:"nonce"`
	Version           string `json:"ver"`
	Expires           int64  `json:"exp"`
	NotBefore         int64  `json:"nbf"`
	IssuedAt          int64  `json:"iat"`
	// Groups holds group object IDs when the app registration adds a groups
	// claim. ClaimNames lists claims Entra left out because they were too large.
	Groups     []string          `json:"groups"`
	ClaimNames map[string]string `json:"_claim_names"`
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
	case claims.Issuer != p.authority+"/v2.0":
		return idClaims{}, errors.New("issuer mismatch")
	case claims.TenantID != p.config.TenantID:
		return idClaims{}, errors.New("tenant mismatch")
	case claims.Version != "2.0" || claims.Subject == "" || claims.ObjectID == "" ||
		(claims.Email == "" && claims.PreferredUsername == ""):
		return idClaims{}, errors.New("required claims missing")
	case claims.Nonce != nonce:
		return idClaims{}, errors.New("nonce mismatch")
	}
	return claims, nil
}

// idTokenVerifier is built on first use, so its key set URL follows the
// final authority.
func (p *Provider) idTokenVerifier() *gooidc.IDTokenVerifier {
	p.verifierOnce.Do(func() {
		p.verifier = oidc.NewIDTokenVerifier(p.http, p.authority+"/discovery/v2.0/keys", p.config.ClientID)
	})
	return p.verifier
}

func validTenantID(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i, c := range id {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
