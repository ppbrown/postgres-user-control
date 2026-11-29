package entra

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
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

var testSecret = base64.RawURLEncoding.EncodeToString([]byte("01234567890123456789012345678901"))

func testProvider(t *testing.T) *Provider {
	t.Helper()
	provider, err := New(Config{TenantID: "11111111-1111-1111-1111-111111111111", ClientID: "client-id", ClientSecret: "client-secret"})
	if err != nil {
		t.Fatal(err)
	}
	return provider
}

func quietly(action func()) {
	previous := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(previous)
	action()
}

func TestConfigValidation(t *testing.T) {
	for _, config := range []Config{
		{TenantID: "bad", ClientID: "id", ClientSecret: "secret"},
		{TenantID: "11111111-1111-1111-1111-111111111111", ClientSecret: "secret"},
		{TenantID: "11111111-1111-1111-1111-111111111111", ClientID: "id"},
	} {
		if _, err := New(config); err == nil {
			t.Errorf("config %+v was accepted", config)
		}
	}
}

// TestLoginAndCallback runs the full sign-in flow through auth.Service
// against a fake Entra authority.
func TestLoginAndCallback(t *testing.T) {
	provider := testProvider(t)
	service, err := auth.NewService(provider, testSecret)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	service.Register(mux)
	mux.Handle("GET /", service.RequireLogin(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})))

	const redirectURL = "https://postgres-user-control.example.com/auth/callback"
	signer := oidctest.NewSigner(t)
	var tokenClaims idClaims
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/v2.0/token":
			if err := r.ParseForm(); err != nil {
				t.Error(err)
			}
			if r.PostForm.Get("client_secret") != "client-secret" || r.PostForm.Get("code_verifier") == "" || r.PostForm.Get("code") != "test-code" || r.PostForm.Get("redirect_uri") != redirectURL {
				t.Errorf("bad token exchange fields: %v", r.PostForm)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id_token": signer.Sign(t, tokenClaims), "access_token": "graph-access-token", "refresh_token": "graph-refresh-token", "expires_in": 3600,
			})
		case "/discovery/v2.0/keys":
			signer.ServeJWKS(w)
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()
	provider.authority = idp.URL

	login := httptest.NewRecorder()
	loginRequest := httptest.NewRequest(http.MethodGet, "/auth/login?next=%2F%3Fuser%3DBadUser%2540your.org", nil)
	loginRequest.Host = "postgres-user-control.example.com"
	loginRequest.Header.Set("X-Forwarded-Proto", "https")
	mux.ServeHTTP(login, loginRequest)
	if login.Code != http.StatusSeeOther {
		t.Fatalf("login status = %d", login.Code)
	}
	authorizeURL, err := url.Parse(login.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	query := authorizeURL.Query()
	if authorizeURL.Path != "/oauth2/v2.0/authorize" || query.Get("code_challenge_method") != "S256" || query.Get("nonce") == "" || query.Get("state") == "" ||
		query.Get("scope") != "openid profile email offline_access "+graphScope || query.Get("redirect_uri") != redirectURL || query.Get("client_id") != "client-id" {
		t.Errorf("incomplete authorization request: %v", authorizeURL)
	}
	tokenClaims = idClaims{
		Issuer: idp.URL + "/v2.0", Audience: "client-id", TenantID: "11111111-1111-1111-1111-111111111111",
		Subject: "subject", ObjectID: "object-id", Email: "operator@your.org", Nonce: query.Get("nonce"), Version: "2.0",
		Expires: time.Now().Add(time.Hour).Unix(), IssuedAt: time.Now().Unix(),
	}
	callback := httptest.NewRequest(http.MethodGet, "/auth/callback?state="+url.QueryEscape(query.Get("state"))+"&code=test-code", nil)
	callback.Host = loginRequest.Host
	callback.Header.Set("X-Forwarded-Proto", "https")
	callback.AddCookie(login.Result().Cookies()[0])
	result := httptest.NewRecorder()
	mux.ServeHTTP(result, callback)
	if result.Code != http.StatusSeeOther || result.Header().Get("Location") != "/?user=BadUser%40your.org" {
		t.Fatalf("callback = %d, location %q", result.Code, result.Header().Get("Location"))
	}
	var session *http.Cookie
	for _, cookie := range result.Result().Cookies() {
		if cookie.Name == "puc_session" {
			session = cookie
		}
	}
	if session == nil || !session.Secure {
		t.Fatal("missing secure session cookie")
	}
	var value auth.Session
	if !service.Verify(session.Value, &value) || value.Email != "operator@your.org" || value.Subject != "object-id" || value.Binding != provider.Binding() {
		t.Fatalf("session = %+v", value)
	}
	if cached, _ := provider.tokens.Get(value.ID); cached.AccessToken != "graph-access-token" || cached.RefreshToken != "graph-refresh-token" {
		t.Fatalf("Graph tokens were not cached for the session: %+v", cached)
	}
	page := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(session)
	mux.ServeHTTP(page, request)
	if page.Code != http.StatusOK {
		t.Errorf("authenticated page status = %d", page.Code)
	}

	for _, test := range []struct {
		name   string
		change func()
	}{
		{"wrong nonce", func() { tokenClaims.Nonce = "wrong-nonce" }},
		{"wrong audience", func() { tokenClaims.Audience = "other-client" }},
		{"wrong issuer", func() { tokenClaims.Issuer = idp.URL + "/another-tenant/v2.0" }},
		{"wrong tenant", func() { tokenClaims.TenantID = "22222222-2222-2222-2222-222222222222" }},
		{"expired", func() { tokenClaims.Expires = time.Now().Add(-time.Minute).Unix() }},
		{"no email", func() { tokenClaims.Email = "" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			original := tokenClaims
			defer func() { tokenClaims = original }()
			test.change()
			bad := httptest.NewRecorder()
			quietly(func() { mux.ServeHTTP(bad, callback) })
			if bad.Code != http.StatusSeeOther || bad.Header().Get("Location") != auth.SignInFailedPath {
				t.Errorf("invalid token response = %d, location %q", bad.Code, bad.Header().Get("Location"))
			}
		})
	}
}

func TestPreferredUsernameIsUsedWithoutEmail(t *testing.T) {
	provider := testProvider(t)
	signer := oidctest.NewSigner(t)
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/discovery/v2.0/keys" {
			signer.ServeJWKS(w)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "a", "expires_in": 3600, "id_token": signer.Sign(t, idClaims{
			Issuer: provider.authority + "/v2.0", Audience: "client-id", TenantID: "11111111-1111-1111-1111-111111111111",
			Subject: "s", ObjectID: "o", PreferredUsername: "upn@your.org", Nonce: "n", Version: "2.0",
			Expires: time.Now().Add(time.Hour).Unix(), IssuedAt: time.Now().Unix(),
		})})
	}))
	defer idp.Close()
	provider.authority = idp.URL
	identity, err := provider.Exchange(context.Background(), auth.ExchangeRequest{SessionID: "s1", Code: "c", Nonce: "n", SessionExpires: time.Now().Add(time.Hour)})
	if err != nil || identity.Email != "upn@your.org" || identity.Subject != "o" {
		t.Fatalf("identity = %+v, error = %v", identity, err)
	}
	if !provider.SessionActive("s1") {
		t.Error("exchange did not store delegated tokens")
	}
}

func TestTokenExchangeFailure(t *testing.T) {
	provider := testProvider(t)
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"invalid_client","error_description":"secret details"}`)
	}))
	defer idp.Close()
	provider.authority = idp.URL
	_, err := provider.Exchange(context.Background(), auth.ExchangeRequest{SessionID: "s", Code: "secret-code"})
	if err == nil || !strings.Contains(err.Error(), "invalid_client") || strings.Contains(err.Error(), "secret") {
		t.Fatalf("exchange error = %v", err)
	}
	if provider.SessionActive("s") {
		t.Error("failed exchange left an active session")
	}
}

func TestDelegatedGraphUserLookup(t *testing.T) {
	provider := testProvider(t)
	graph := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer graph-access-token" {
			t.Errorf("authorization header = %q", r.Header.Get("Authorization"))
		}
		if strings.HasSuffix(r.URL.Path, "/missing@your.org") {
			http.NotFound(w, r)
			return
		}
		if !strings.HasSuffix(r.URL.Path, "/existing@your.org") || r.URL.Query().Get("$select") != "id,userPrincipalName" {
			t.Errorf("Graph lookup URL = %q", r.URL.String())
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id": "user-id", "userPrincipalName": "existing@your.org"})
	}))
	defer graph.Close()
	provider.graphURL = graph.URL
	provider.tokens.Put("test-session", oidc.Tokens{AccessToken: "graph-access-token", Expires: time.Now().Add(time.Hour)})

	if exists, err := provider.UserExists(context.Background(), "test-session", "existing@your.org"); err != nil || !exists {
		t.Fatalf("existing user = %t, error = %v", exists, err)
	}
	if exists, err := provider.UserExists(context.Background(), "test-session", "missing@your.org"); err != nil || exists {
		t.Fatalf("missing user = %t, error = %v", exists, err)
	}
}

func TestDelegatedGraphTokenRefresh(t *testing.T) {
	provider := testProvider(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/v2.0/token":
			if err := r.ParseForm(); err != nil {
				t.Error(err)
			}
			if r.PostForm.Get("grant_type") != "refresh_token" || r.PostForm.Get("refresh_token") != "old-refresh-token" ||
				r.PostForm.Has("scope") {
				t.Errorf("bad refresh request: %v", r.PostForm)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "new-access-token", "refresh_token": "new-refresh-token", "expires_in": 3600})
		case "/v1.0/users/existing@your.org":
			if r.Header.Get("Authorization") != "Bearer new-access-token" {
				t.Errorf("authorization header = %q", r.Header.Get("Authorization"))
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "user-id", "userPrincipalName": "existing@your.org"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	provider.authority = server.URL
	provider.graphURL = server.URL
	provider.tokens.Put("test-session", oidc.Tokens{
		AccessToken: "old-access-token", RefreshToken: "old-refresh-token",
		Expires: time.Now().Add(-time.Minute), SessionExpires: time.Now().Add(time.Hour),
	})

	if exists, err := provider.UserExists(context.Background(), "test-session", "existing@your.org"); err != nil || !exists {
		t.Fatalf("refreshed lookup = %t, error = %v", exists, err)
	}
	if refreshed, _ := provider.tokens.Get("test-session"); refreshed.AccessToken != "new-access-token" || refreshed.RefreshToken != "new-refresh-token" {
		t.Fatalf("refreshed Graph tokens were not cached: %+v", refreshed)
	}
}

func TestSignOutURL(t *testing.T) {
	provider := testProvider(t)
	if got, want := provider.SignOutURL(), "https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/oauth2/v2.0/logout"; got != want {
		t.Errorf("SignOutURL = %q, want %q", got, want)
	}
}
