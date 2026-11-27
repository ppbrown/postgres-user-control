package google

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"bolthole.com/postgres-user-control/internal/auth"
	"bolthole.com/postgres-user-control/internal/auth/oidc"
	"bolthole.com/postgres-user-control/internal/auth/oidc/oidctest"
)

func testProvider(t *testing.T) *Provider {
	t.Helper()
	provider, err := New(Config{ClientID: "client-id", ClientSecret: "client-secret", HostedDomain: "Your.Org", DirectoryLookup: true})
	if err != nil {
		t.Fatal(err)
	}
	return provider
}

func validClaims() map[string]any {
	return map[string]any{
		"iss": "https://accounts.google.com", "aud": "client-id", "sub": "google-subject",
		"email": "operator@your.org", "email_verified": true, "hd": "your.org", "nonce": "nonce",
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
	}
}

// fakeGoogle serves the token endpoint and JWKS. claims is read at request time.
func fakeGoogle(t *testing.T, provider *Provider, claims *map[string]any) {
	t.Helper()
	signer := oidctest.NewSigner(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			if err := r.ParseForm(); err != nil {
				t.Error(err)
			}
			if r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("client_secret") != "client-secret" || r.PostForm.Get("code") != "code" {
				t.Errorf("bad token exchange fields: %v", r.PostForm)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id_token": signer.Sign(t, *claims), "access_token": "access", "refresh_token": "refresh", "expires_in": 3599,
			})
		case "/certs":
			signer.ServeJWKS(w)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	provider.tokenURL = server.URL + "/token"
	provider.jwksURL = server.URL + "/certs"
}

func exchange(provider *Provider) (auth.Identity, error) {
	return provider.Exchange(context.Background(), auth.ExchangeRequest{
		SessionID: "session", SessionExpires: time.Now().Add(time.Hour), Code: "code", Verifier: "v", RedirectURL: "https://app/auth/callback", Nonce: "nonce",
	})
}

func TestConfigValidation(t *testing.T) {
	for _, config := range []Config{
		{ClientSecret: "s", HostedDomain: "your.org"},
		{ClientID: "id", HostedDomain: "your.org"},
		{ClientID: "id", ClientSecret: "s"},
	} {
		if _, err := New(config); err == nil {
			t.Errorf("config %+v was accepted", config)
		}
	}
}

func TestAuthCodeURL(t *testing.T) {
	provider := testProvider(t)
	location, err := url.Parse(provider.AuthCodeURL(auth.AuthRequest{RedirectURL: "https://app/auth/callback", State: "st", Nonce: "no", CodeChallenge: "ch"}))
	if err != nil {
		t.Fatal(err)
	}
	query := location.Query()
	if location.Host != "accounts.google.com" || query.Get("client_id") != "client-id" || query.Get("scope") != "openid email profile "+directoryScope ||
		query.Get("hd") != "your.org" || query.Get("access_type") != "offline" || query.Get("prompt") != "consent" ||
		query.Get("code_challenge") != "ch" || query.Get("code_challenge_method") != "S256" || query.Get("state") != "st" || query.Get("nonce") != "no" {
		t.Errorf("authorization URL = %v", location)
	}
	if provider.SignOutURL() != "" {
		t.Error("Google has no sign-out page, but SignOutURL is set")
	}
}

// TestWithoutDirectoryLookup checks that the default config asks only for
// basic sign-in scopes and does not call the Directory API.
func TestWithoutDirectoryLookup(t *testing.T) {
	provider, err := New(Config{ClientID: "client-id", ClientSecret: "client-secret", HostedDomain: "your.org"})
	if err != nil {
		t.Fatal(err)
	}
	location, err := url.Parse(provider.AuthCodeURL(auth.AuthRequest{RedirectURL: "https://app/auth/callback", State: "st", Nonce: "no", CodeChallenge: "ch"}))
	if err != nil {
		t.Fatal(err)
	}
	if scope := location.Query().Get("scope"); scope != "openid email profile" {
		t.Errorf("scope = %q", scope)
	}
	provider.directoryURL = "http://127.0.0.1:0"
	if exists, err := provider.UserExists(context.Background(), "no-session", "anyone@your.org"); err != nil || !exists {
		t.Errorf("UserExists = %t, %v; want true without a lookup", exists, err)
	}
}

func TestExchange(t *testing.T) {
	provider := testProvider(t)
	claims := validClaims()
	fakeGoogle(t, provider, &claims)

	identity, err := exchange(provider)
	if err != nil || identity.Subject != "google-subject" || identity.Email != "operator@your.org" {
		t.Fatalf("identity = %+v, error = %v", identity, err)
	}
	if cached, _ := provider.tokens.Get("session"); cached.AccessToken != "access" || cached.RefreshToken != "refresh" {
		t.Errorf("tokens were not cached: %+v", cached)
	}

	claims["iss"] = "accounts.google.com"
	claims["email_verified"] = "true"
	if _, err := exchange(provider); err != nil {
		t.Errorf("bare issuer and string email_verified were rejected: %v", err)
	}

	for _, test := range []struct {
		name  string
		claim string
		value any
	}{
		{"other hosted domain", "hd", "other.org"},
		{"personal account", "hd", nil},
		{"unverified email", "email_verified", false},
		{"wrong issuer", "iss", "https://evil.example"},
		{"wrong audience", "aud", "other-client"},
		{"wrong nonce", "nonce", "other"},
		{"expired", "exp", time.Now().Add(-time.Minute).Unix()},
		{"no email", "email", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			claims = validClaims()
			if test.value == nil {
				delete(claims, test.claim)
			} else {
				claims[test.claim] = test.value
			}
			if identity, err := exchange(provider); err == nil {
				t.Errorf("invalid token was accepted: %+v", identity)
			}
		})
	}
}

func TestDirectoryLookup(t *testing.T) {
	provider := testProvider(t)
	refreshed := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			if err := r.ParseForm(); err != nil {
				t.Error(err)
			}
			if r.PostForm.Get("grant_type") != "refresh_token" || r.PostForm.Get("refresh_token") != "refresh" || r.PostForm.Has("scope") {
				t.Errorf("bad refresh request: %v", r.PostForm)
			}
			refreshed = true
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "new-access", "expires_in": 3599})
			return
		}
		query := r.URL.Query()
		if query.Get("viewType") != "domain_public" || query.Get("fields") != "id,primaryEmail" {
			t.Errorf("lookup URL = %v", r.URL)
		}
		email := strings.TrimPrefix(r.URL.Path, "/admin/directory/v1/users/")
		switch {
		case email == "stale@your.org" && r.Header.Get("Authorization") == "Bearer access":
			w.WriteHeader(http.StatusUnauthorized)
		case email == "missing@your.org":
			http.NotFound(w, r)
		case email == "forbidden@your.org":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":403,"message":"Not Authorized to access this resource/api","status":"PERMISSION_DENIED"}}`))
		default:
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "id", "primaryEmail": email})
		}
	}))
	defer server.Close()
	provider.directoryURL = server.URL
	provider.tokenURL = server.URL + "/token"
	provider.tokens.Put("session", oidc.Tokens{AccessToken: "access", RefreshToken: "refresh", Expires: time.Now().Add(time.Hour), SessionExpires: time.Now().Add(time.Hour)})
	ctx := context.Background()

	if exists, err := provider.UserExists(ctx, "session", "existing@your.org"); err != nil || !exists {
		t.Errorf("existing user = %t, %v", exists, err)
	}
	if exists, err := provider.UserExists(ctx, "session", "missing@your.org"); err != nil || exists {
		t.Errorf("missing user = %t, %v", exists, err)
	}
	if _, err := provider.UserExists(ctx, "session", "forbidden@your.org"); err == nil || !strings.Contains(err.Error(), "Admin SDK API") ||
		!strings.Contains(err.Error(), "HTTP 403 PERMISSION_DENIED: Not Authorized to access this resource/api") {
		t.Errorf("403 error = %v", err)
	}
	if exists, err := provider.UserExists(ctx, "session", "stale@your.org"); err != nil || !exists || !refreshed {
		t.Errorf("401 retry = %t, %v, refreshed=%t", exists, err, refreshed)
	}
	if exists, err := provider.UserExists(ctx, "unknown-session", "existing@your.org"); err == nil || exists {
		t.Errorf("unknown session = %t, %v", exists, err)
	}
}
