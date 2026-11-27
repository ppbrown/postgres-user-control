package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuthenticationRequired(t *testing.T) {
	auth := testAuth(t)
	for _, path := range []string{"/", "/?user=GoodUser%40your.org", "/users/add"} {
		response := httptest.NewRecorder()
		testHandler(auth).ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusSeeOther || !strings.HasPrefix(response.Header().Get("Location"), "/auth/login?next=") {
			t.Errorf("GET %s = %d, location %q", path, response.Code, response.Header().Get("Location"))
		}
	}
	for _, path := range []string{"/users/add/preview", "/users/add/apply", "/users/rescan", "/roles/preview", "/roles/apply", "/delete/confirm", "/delete/preview", "/delete/apply"} {
		response := httptest.NewRecorder()
		testHandler(auth).ServeHTTP(response, httptest.NewRequest(http.MethodPost, path, nil))
		if response.Code != http.StatusUnauthorized {
			t.Errorf("unauthenticated POST %s status = %d", path, response.Code)
		}
	}
	response := httptest.NewRecorder()
	testHandler(auth).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if response.Code != http.StatusOK {
		t.Errorf("health status = %d", response.Code)
	}
}

func TestCombinedJSONConfig(t *testing.T) {
	config := map[string]any{
		"entra": map[string]string{
			"tenant_id": "11111111-1111-1111-1111-111111111111",
			"client_id": "client-id", "client_secret": "client-secret",
			"session_secret": base64.RawURLEncoding.EncodeToString([]byte("01234567890123456789012345678901")),
		},
		"user_domain": "Your.Org",
		"servers":     testServers(),
		"roles":       mockRoles(),
	}
	value, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := loadConfig(writeConfigFile(t, value))
	if err != nil {
		t.Fatalf("combined JSON config: %v", err)
	}
	if len(loaded.Servers) != 2 || loaded.Servers[0].Name != "fakeprod" {
		t.Fatalf("server config was not loaded: %+v", loaded.Servers)
	}
	if len(loaded.Roles) != 3 || loaded.Roles[0] != "admin" {
		t.Fatalf("role config was not loaded: %+v", loaded.Roles)
	}
	if loaded.UserDomain != "your.org" {
		t.Fatalf("user_domain = %q, want lowercased your.org", loaded.UserDomain)
	}
	if _, err := newAuth(loaded.Entra); err != nil {
		t.Fatalf("Entra config was not loaded: %v", err)
	}
	if _, err := loadConfig(writeConfigFile(t, []byte(`{"entra":{"tenant_id":"bad"},"roles":["admin"]}`))); err == nil {
		t.Fatal("missing servers were accepted")
	}
}

func TestRoleConfigRejectsMissingDuplicateAndReservedRoles(t *testing.T) {
	for _, test := range []struct {
		name  string
		roles []string
	}{
		{name: "missing"},
		{name: "duplicate", roles: []string{"admin", "Admin"}},
		{name: "none reserved", roles: []string{"none"}},
		{name: "disabled reserved", roles: []string{"Disabled"}},
		{name: "blank", roles: []string{" "}},
		{name: "padded", roles: []string{" admin"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			value, err := json.Marshal(appConfig{UserDomain: "your.org", Servers: testServers(), Roles: test.roles})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := loadConfig(writeConfigFile(t, value)); err == nil {
				t.Fatal("invalid role configuration was accepted")
			}
		})
	}
}

func writeConfigFile(t *testing.T, value []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, value, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConfigFileMustExistAndContainJSON(t *testing.T) {
	if _, err := loadConfig(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("missing configuration file was accepted")
	}
	if _, err := loadConfig(writeConfigFile(t, []byte("{"))); err == nil {
		t.Fatal("malformed JSON was accepted")
	}
}

func TestServerConfigRejectsIncompleteAndDuplicateEntries(t *testing.T) {
	for _, test := range []struct {
		name    string
		servers []serverConfig
	}{
		{name: "missing hostname", servers: []serverConfig{{Name: "prod", ConnectionUser: "user", Password: "password"}}},
		{name: "missing password", servers: []serverConfig{{Name: "prod", Hostname: "prod.example.com", ConnectionUser: "user"}}},
		{name: "duplicate name", servers: []serverConfig{testServers()[0], testServers()[0]}},
	} {
		t.Run(test.name, func(t *testing.T) {
			value, err := json.Marshal(appConfig{UserDomain: "your.org", Servers: test.servers, Roles: mockRoles()})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := loadConfig(writeConfigFile(t, value)); err == nil {
				t.Fatal("invalid server configuration was accepted")
			}
		})
	}
}

func TestUserDomainConfig(t *testing.T) {
	for _, test := range []struct {
		domain string
		want   bool
	}{
		{"your.org", true},
		{"mail.your-org.example", true},
		{"", false},
		{"localhost", false},
		{"@your.org", false},
		{"your.org.", false},
		{"%.org", false},
		{"your_org.com", false},
		{"-your.org", false},
		{"your .org", false},
	} {
		t.Run(test.domain, func(t *testing.T) {
			for _, dummy := range []bool{false, true} {
				value, err := json.Marshal(appConfig{UserDomain: test.domain, DummyServers: dummy, Servers: testServers(), Roles: mockRoles()})
				if err != nil {
					t.Fatal(err)
				}
				_, err = loadConfig(writeConfigFile(t, value))
				if got := err == nil; got != test.want {
					t.Errorf("user_domain %q (dummy=%t) accepted = %t, want %t", test.domain, dummy, got, test.want)
				}
			}
		})
	}
}

func TestLoginAndCallback(t *testing.T) {
	auth := testAuth(t)
	const redirectURL = "https://postgres-user-control.example.com/auth/callback"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil { t.Fatal(err) }
	var expectedNonce string
	var tokenClaims idClaims
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/v2.0/token":
			if err := r.ParseForm(); err != nil { t.Error(err) }
			if r.PostForm.Get("client_secret") != "client-secret" || r.PostForm.Get("code_verifier") == "" || r.PostForm.Get("code") != "test-code" || r.PostForm.Get("redirect_uri") != redirectURL {
				t.Errorf("bad token exchange fields: %v", r.PostForm)
			}
			if tokenClaims.Nonce == "" { t.Error("missing test nonce") }
			token := signedTestToken(t, key, tokenClaims)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id_token": token, "access_token": "graph-access-token", "refresh_token": "graph-refresh-token", "expires_in": 3600,
			})
		case "/discovery/v2.0/keys":
			e := big.NewInt(int64(key.PublicKey.E)).Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{
				"kid": "test-key", "kty": "RSA", "use": "sig",
				"n": base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(e),
			}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()
	auth.authority = provider.URL

	login := httptest.NewRecorder()
	loginRequest := httptest.NewRequest(http.MethodGet, "/auth/login?next=%2F%3Fuser%3DBadUser%2540your.org", nil)
	loginRequest.Host = "postgres-user-control.example.com"
	loginRequest.Header.Set("X-Forwarded-Proto", "https")
	testHandler(auth).ServeHTTP(login, loginRequest)
	if login.Code != http.StatusSeeOther { t.Fatalf("login status = %d", login.Code) }
	if !login.Result().Cookies()[0].Secure { t.Fatal("login cookie is not secure") }
	authorizeURL, err := url.Parse(login.Header().Get("Location"))
	if err != nil { t.Fatal(err) }
	query := authorizeURL.Query()
	if query.Get("code_challenge_method") != "S256" || query.Get("nonce") == "" || query.Get("state") == "" ||
		query.Get("scope") != "openid profile email offline_access "+graphScope || query.Get("redirect_uri") != redirectURL {
		t.Errorf("incomplete authorization request: %v", query)
	}
	expectedNonce = query.Get("nonce")
	tokenClaims = idClaims{
		Issuer: provider.URL + "/v2.0", Audience: auth.config.ClientID, TenantID: auth.config.TenantID,
		Subject: "subject", ObjectID: "object-id", Email: "operator@your.org", Nonce: expectedNonce, Version: "2.0",
		Expires: time.Now().Add(time.Hour).Unix(), IssuedAt: time.Now().Unix(),
	}
	callback := httptest.NewRequest(http.MethodGet, "/auth/callback?state="+url.QueryEscape(query.Get("state"))+"&code=test-code", nil)
	callback.Host = loginRequest.Host
	callback.Header.Set("X-Forwarded-Proto", "https")
	callback.AddCookie(login.Result().Cookies()[0])
	result := httptest.NewRecorder()
	testHandler(auth).ServeHTTP(result, callback)
	if result.Code != http.StatusSeeOther || result.Header().Get("Location") != "/?user=BadUser%40your.org" {
		t.Fatalf("callback = %d, location %q, body %q", result.Code, result.Header().Get("Location"), result.Body.String())
	}
	var session *http.Cookie
	for _, cookie := range result.Result().Cookies() {
		if cookie.Name == sessionCookie { session = cookie }
	}
	if session == nil || session.Value == "" || !session.Secure { t.Fatal("missing secure session cookie") }
	var sessionValue sessionData
	if !auth.verify(session.Value, &sessionValue) || sessionValue.ID == "" || sessionValue.OperatorEmail != "operator@your.org" {
		t.Fatal("session cookie does not contain a valid session ID")
	}
	cached := auth.graphTokens[sessionValue.ID]
	if cached.AccessToken != "graph-access-token" || cached.RefreshToken != "graph-refresh-token" {
		t.Fatalf("Graph tokens were not cached for the session: %+v", cached)
	}
	page := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(session)
	testHandler(auth).ServeHTTP(page, request)
	if page.Code != http.StatusOK { t.Errorf("authenticated page status = %d", page.Code) }

	for _, test := range []struct {
		name string
		change func()
	}{
		{"wrong nonce", func() { tokenClaims.Nonce = "wrong-nonce" }},
		{"wrong audience", func() { tokenClaims.Audience = "other-client" }},
		{"wrong issuer", func() { tokenClaims.Issuer = provider.URL + "/another-tenant/v2.0" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			original := tokenClaims
			test.change()
			bad := httptest.NewRecorder()
			suppressExpectedLogs(func() {
				testHandler(auth).ServeHTTP(bad, callback)
			})
			if bad.Code != http.StatusSeeOther || bad.Header().Get("Location") != "/auth/sign-in-failed" {
				t.Errorf("invalid token response = %d, location %q", bad.Code, bad.Header().Get("Location"))
			}
			tokenClaims = original
		})
	}
}

func TestTokenExchangeFailureOffersRetry(t *testing.T) {
	auth := testAuth(t)
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer provider.Close()
	auth.authority = provider.URL

	login := httptest.NewRecorder()
	testHandler(auth).ServeHTTP(login, httptest.NewRequest(http.MethodGet, "http://localhost:8000/auth/login", nil))
	if login.Code != http.StatusSeeOther {
		t.Fatalf("login status = %d", login.Code)
	}
	authorizeURL, err := url.Parse(login.Header().Get("Location"))
	if err != nil { t.Fatal(err) }
	callback := httptest.NewRequest(http.MethodGet, "http://localhost:8000/auth/callback?state="+url.QueryEscape(authorizeURL.Query().Get("state"))+"&code=secret-code", nil)
	callback.AddCookie(login.Result().Cookies()[0])
	response := httptest.NewRecorder()
	suppressExpectedLogs(func() {
		testHandler(auth).ServeHTTP(response, callback)
	})
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/auth/sign-in-failed" {
		t.Fatalf("failed callback = %d, location %q", response.Code, response.Header().Get("Location"))
	}
	page := httptest.NewRecorder()
	testHandler(auth).ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/auth/sign-in-failed", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "href=\"/auth/login\"") || !strings.Contains(page.Body.String(), "action=\"/auth/entra-logout\"") || strings.Contains(page.Body.String(), "secret-code") {
		t.Fatalf("retry page = %d, body %q", page.Code, page.Body.String())
	}
}

func TestTokenEndpointFailureOmitsSensitiveResponseFields(t *testing.T) {
	body := `{"error":"invalid_client","error_codes":[7000215],"trace_id":"test-trace","error_description":"secret details","access_token":"secret token"}`
	reason := tokenEndpointFailure(http.StatusUnauthorized, strings.NewReader(body))
	if !strings.Contains(reason, "HTTP 401") || !strings.Contains(reason, "invalid_client") || !strings.Contains(reason, "7000215") ||
		strings.Contains(reason, "secret details") || strings.Contains(reason, "secret token") {
		t.Errorf("token failure log = %q", reason)
	}
}

func TestDelegatedGraphUserLookup(t *testing.T) {
	auth := testAuth(t)
	auth.lookupUser = nil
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
		_ = json.NewEncoder(w).Encode(map[string]string{
			"id": "user-id", "userPrincipalName": "existing@your.org",
		})
	}))
	defer graph.Close()
	auth.graphURL = graph.URL
	auth.graphTokens["test-session"] = graphToken{AccessToken: "graph-access-token", Expires: time.Now().Add(time.Hour)}
	ctx := context.WithValue(context.Background(), sessionContextKey{}, sessionData{ID: "test-session"})

	exists, err := auth.userExists(ctx, "existing@your.org")
	if err != nil || !exists {
		t.Fatalf("existing user = %t, error = %v", exists, err)
	}
	exists, err = auth.userExists(ctx, "missing@your.org")
	if err != nil || exists {
		t.Fatalf("missing user = %t, error = %v", exists, err)
	}
}

func TestDelegatedGraphTokenRefresh(t *testing.T) {
	auth := testAuth(t)
	auth.lookupUser = nil
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/v2.0/token":
			if err := r.ParseForm(); err != nil {
				t.Error(err)
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			if r.PostForm.Get("grant_type") != "refresh_token" || r.PostForm.Get("refresh_token") != "old-refresh-token" ||
				r.PostForm.Get("scope") != graphScope+" offline_access" {
				t.Errorf("bad refresh request: %v", r.PostForm)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "new-access-token", "refresh_token": "new-refresh-token", "expires_in": 3600,
			})
		case "/v1.0/users/existing@your.org":
			if r.Header.Get("Authorization") != "Bearer new-access-token" {
				t.Errorf("authorization header = %q", r.Header.Get("Authorization"))
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"id": "user-id", "userPrincipalName": "existing@your.org",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()
	auth.authority = provider.URL
	auth.graphURL = provider.URL
	auth.graphTokens["test-session"] = graphToken{
		AccessToken: "old-access-token", RefreshToken: "old-refresh-token",
		Expires: time.Now().Add(-time.Minute), SessionExpires: time.Now().Add(time.Hour),
	}
	ctx := context.WithValue(context.Background(), sessionContextKey{}, sessionData{ID: "test-session"})

	exists, err := auth.userExists(ctx, "existing@your.org")
	if err != nil || !exists {
		t.Fatalf("refreshed lookup = %t, error = %v", exists, err)
	}
	refreshed := auth.graphTokens["test-session"]
	if refreshed.AccessToken != "new-access-token" || refreshed.RefreshToken != "new-refresh-token" {
		t.Fatalf("refreshed Graph tokens were not cached: %+v", refreshed)
	}
}

func TestEntraLogoutClearsAppCookies(t *testing.T) {
	auth := testAuth(t)
	request := httptest.NewRequest(http.MethodPost, "/auth/entra-logout", nil)
	request.Header.Set("X-Forwarded-Proto", "https")
	response := httptest.NewRecorder()
	testHandler(auth).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != auth.authority+"/oauth2/v2.0/logout" {
		t.Fatalf("Entra logout = %d, location %q", response.Code, response.Header().Get("Location"))
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 2 || cookies[0].Name != sessionCookie || cookies[0].MaxAge != -1 || !cookies[0].Secure ||
		cookies[1].Name != flowCookie || cookies[1].Path != "/auth/callback" || cookies[1].MaxAge != -1 || !cookies[1].Secure {
		t.Errorf("app cookies were not cleared securely: %+v", cookies)
	}
}

func TestInvalidFlowAndSession(t *testing.T) {
	auth := testAuth(t)
	login := httptest.NewRecorder()
	testHandler(auth).ServeHTTP(login, httptest.NewRequest(http.MethodGet, "http://localhost:8000/auth/login?next=%2F%2Fevil.example", nil))
	var flow flowData
	if !auth.verify(login.Result().Cookies()[0].Value, &flow) || flow.Next != "/" {
		t.Errorf("unsafe redirect was accepted: %+v", flow)
	}
	callback := httptest.NewRequest(http.MethodGet, "/auth/callback?state=wrong&code=test", nil)
	callback.AddCookie(login.Result().Cookies()[0])
	response := httptest.NewRecorder()
	suppressExpectedLogs(func() {
		testHandler(auth).ServeHTTP(response, callback)
	})
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/auth/sign-in-failed" { t.Errorf("invalid state response = %d, location %q", response.Code, response.Header().Get("Location")) }
	value, err := auth.sign(sessionData{
		ID: "expired-session", Subject: "test", TenantID: auth.config.TenantID, ClientID: auth.config.ClientID,
		Expires: time.Now().Add(-time.Minute).Unix(),
	})
	if err != nil { t.Fatal(err) }
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(&http.Cookie{Name: sessionCookie, Value: value})
	response = httptest.NewRecorder()
	testHandler(auth).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther { t.Errorf("expired session status = %d", response.Code) }
}

func TestCallbackURL(t *testing.T) {
	for _, test := range []struct {
		name string
		request *http.Request
		want string
	}{
		{name: "localhost", request: httptest.NewRequest(http.MethodGet, "http://localhost:8000/auth/login", nil), want: "http://localhost:8000/auth/callback"},
		{name: "direct TLS", request: httptest.NewRequest(http.MethodGet, "https://app.example.com/auth/login", nil), want: "https://app.example.com/auth/callback"},
		{name: "insecure external host", request: httptest.NewRequest(http.MethodGet, "http://app.example.com/auth/login", nil)},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := callbackURL(test.request)
			if (err != nil) != (test.want == "") || got != test.want {
				t.Errorf("callback URL = %q, error %v; want %q", got, err, test.want)
			}
		})
	}
}

func signedTestToken(t *testing.T, key *rsa.PrivateKey, claims idClaims) string {
	t.Helper()
	header, err := json.Marshal(map[string]string{"alg": "RS256", "kid": "test-key"})
	if err != nil { t.Fatal(err) }
	payload, err := json.Marshal(claims)
	if err != nil { t.Fatal(err) }
	message := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(message))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil { t.Fatal(err) }
	return message + "." + base64.RawURLEncoding.EncodeToString(signature)
}
