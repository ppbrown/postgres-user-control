// Package entra is the Microsoft Entra ID identity provider. Sign-in is
// limited to one tenant, and Add User checks users through Microsoft Graph
// with the operator's delegated User.ReadBasic.All permission.
package entra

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
	params := url.Values{
		"client_id": {p.config.ClientID}, "response_type": {"code"}, "redirect_uri": {request.RedirectURL},
		"response_mode": {"query"}, "scope": {"openid profile email offline_access " + graphScope},
		"state": {request.State}, "nonce": {request.Nonce},
		"code_challenge": {request.CodeChallenge}, "code_challenge_method": {"S256"},
	}
	return p.authority + "/oauth2/v2.0/authorize?" + params.Encode()
}

func (p *Provider) tokenClient() oidc.Client {
	return oidc.Client{
		TokenURL: p.authority + "/oauth2/v2.0/token", ClientID: p.config.ClientID,
		ClientSecret: p.config.ClientSecret, HTTP: p.http,
	}
}

func (p *Provider) Exchange(ctx context.Context, request auth.ExchangeRequest) (auth.Identity, error) {
	token, err := p.tokenClient().Exchange(ctx, request.Code, request.Verifier, request.RedirectURL)
	if err != nil {
		return auth.Identity{}, err
	}
	if token.AccessToken == "" || token.ExpiresIn <= 0 {
		return auth.Identity{}, errors.New("token response did not include Microsoft Graph access")
	}
	claims, err := p.validateIDToken(ctx, token.IDToken, request.Nonce)
	if err != nil {
		return auth.Identity{}, fmt.Errorf("identity token validation failed: %w", err)
	}
	p.tokens.Put(request.SessionID, oidc.TokensFrom(token, request.SessionExpires))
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
}

func (p *Provider) validateIDToken(ctx context.Context, token, nonce string) (idClaims, error) {
	payload, err := oidc.VerifyRS256(ctx, p.http, p.authority+"/discovery/v2.0/keys", token)
	if err != nil {
		return idClaims{}, err
	}
	var claims idClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return idClaims{}, err
	}
	switch {
	case claims.Issuer != p.authority+"/v2.0":
		return idClaims{}, errors.New("issuer mismatch")
	case claims.Audience != p.config.ClientID:
		return idClaims{}, errors.New("audience mismatch")
	case claims.TenantID != p.config.TenantID:
		return idClaims{}, errors.New("tenant mismatch")
	case claims.Version != "2.0" || claims.Subject == "" || claims.ObjectID == "" ||
		(claims.Email == "" && claims.PreferredUsername == ""):
		return idClaims{}, errors.New("required claims missing")
	case claims.Nonce != nonce:
		return idClaims{}, errors.New("nonce mismatch")
	}
	if err := oidc.CheckLifetime(claims.Expires, claims.IssuedAt, claims.NotBefore); err != nil {
		return idClaims{}, err
	}
	return claims, nil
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
