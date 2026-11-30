package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

var testSecret = base64.RawURLEncoding.EncodeToString([]byte("01234567890123456789012345678901"))

// fakeProvider records what the service asks of it.
type fakeProvider struct {
	signOutURL string
	identity   Identity
	err        error
	active     map[string]bool
	lastAuth   AuthRequest
	lastCode   ExchangeRequest
	ended      []string
	inGroup    bool
	groupErr   error
	groupAsked int
}

func (p *fakeProvider) Name() string       { return "Test IdP" }
func (p *fakeProvider) Binding() string    { return "test:binding" }
func (p *fakeProvider) SignOutURL() string { return p.signOutURL }
func (p *fakeProvider) AuthCodeURL(request AuthRequest) string {
	p.lastAuth = request
	return "https://idp.example/authorize?state=" + url.QueryEscape(request.State)
}
func (p *fakeProvider) Exchange(_ context.Context, request ExchangeRequest) (Identity, error) {
	p.lastCode = request
	if p.err == nil {
		p.active[request.SessionID] = true
	}
	return p.identity, p.err
}
func (p *fakeProvider) SessionActive(id string) bool { return p.active[id] }
func (p *fakeProvider) EndSession(id string)         { p.ended = append(p.ended, id); delete(p.active, id) }
func (p *fakeProvider) UserExists(context.Context, string, string) (bool, error) {
	return true, nil
}
func (p *fakeProvider) InGroup(context.Context, string, string, string) (bool, error) {
	p.groupAsked++
	return p.inGroup, p.groupErr
}

func newTestService(t *testing.T) (*Service, *fakeProvider) {
	t.Helper()
	provider := &fakeProvider{identity: Identity{Subject: "subject", Email: "operator@your.org"}, active: map[string]bool{}}
	service, err := NewService(provider, testSecret)
	if err != nil {
		t.Fatal(err)
	}
	return service, provider
}

func handler(service *Service) http.Handler {
	mux := http.NewServeMux()
	service.Register(mux)
	mux.Handle("GET /", service.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, _ := SessionFrom(r.Context())
		_, _ = io.WriteString(w, "hello "+session.Email)
	})))
	mux.Handle("POST /change", service.RequireLogin(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})))
	return mux
}

func quietly(action func()) {
	previous := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(previous)
	action()
}

func cookieNamed(response *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

func TestNewServiceRejectsWeakSecret(t *testing.T) {
	for _, secret := range []string{"not base64!", base64.RawURLEncoding.EncodeToString([]byte("short"))} {
		if _, err := NewService(&fakeProvider{}, secret); err == nil {
			t.Errorf("secret %q was accepted", secret)
		}
	}
}

func TestLoginAndCallback(t *testing.T) {
	service, provider := newTestService(t)
	const redirectURL = "https://postgres-user-control.example.com/auth/callback"

	login := httptest.NewRecorder()
	loginRequest := httptest.NewRequest(http.MethodGet, "/auth/login?next=%2F%3Fuser%3DBadUser%2540your.org", nil)
	loginRequest.Host = "postgres-user-control.example.com"
	loginRequest.Header.Set("X-Forwarded-Proto", "https")
	handler(service).ServeHTTP(login, loginRequest)
	if login.Code != http.StatusSeeOther || !strings.HasPrefix(login.Header().Get("Location"), "https://idp.example/authorize") {
		t.Fatalf("login = %d, location %q", login.Code, login.Header().Get("Location"))
	}
	flowCookieValue := cookieNamed(login, flowCookie)
	if flowCookieValue == nil || !flowCookieValue.Secure || flowCookieValue.Path != "/auth/callback" {
		t.Fatalf("flow cookie = %+v", flowCookieValue)
	}
	var flow flowData
	if !service.Verify(flowCookieValue.Value, &flow) {
		t.Fatal("flow cookie is not signed")
	}
	challenge := sha256.Sum256([]byte(flow.Verifier))
	if provider.lastAuth.RedirectURL != redirectURL || provider.lastAuth.Nonce == "" || provider.lastAuth.State != flow.State ||
		provider.lastAuth.CodeChallenge != base64.RawURLEncoding.EncodeToString(challenge[:]) {
		t.Errorf("authorization request = %+v, flow %+v", provider.lastAuth, flow)
	}

	callback := httptest.NewRequest(http.MethodGet, "/auth/callback?state="+url.QueryEscape(flow.State)+"&code=test-code", nil)
	callback.Host = loginRequest.Host
	callback.Header.Set("X-Forwarded-Proto", "https")
	callback.AddCookie(flowCookieValue)
	result := httptest.NewRecorder()
	handler(service).ServeHTTP(result, callback)
	if result.Code != http.StatusSeeOther || result.Header().Get("Location") != "/?user=BadUser%40your.org" {
		t.Fatalf("callback = %d, location %q", result.Code, result.Header().Get("Location"))
	}
	if provider.lastCode.Code != "test-code" || provider.lastCode.Verifier != flow.Verifier ||
		provider.lastCode.RedirectURL != redirectURL || provider.lastCode.Nonce != flow.Nonce || provider.lastCode.SessionID == "" {
		t.Errorf("exchange request = %+v", provider.lastCode)
	}
	session := cookieNamed(result, sessionCookie)
	if session == nil || session.Value == "" || !session.Secure || !session.HttpOnly {
		t.Fatal("missing secure session cookie")
	}
	var value Session
	if !service.Verify(session.Value, &value) || value.ID != provider.lastCode.SessionID || value.Email != "operator@your.org" ||
		value.Subject != "subject" || value.Binding != "test:binding" {
		t.Fatalf("session = %+v", value)
	}

	page := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(session)
	handler(service).ServeHTTP(page, request)
	if page.Code != http.StatusOK || page.Body.String() != "hello operator@your.org" {
		t.Errorf("authenticated page = %d %q", page.Code, page.Body.String())
	}
}

func TestCallbackFailuresGoToSignInFailed(t *testing.T) {
	for _, test := range []struct {
		name     string
		identity Identity
		err      error
	}{
		{"exchange error", Identity{Subject: "s", Email: "e"}, errors.New("token endpoint returned HTTP 401")},
		{"missing email", Identity{Subject: "s"}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			service, provider := newTestService(t)
			provider.identity, provider.err = test.identity, test.err
			login := httptest.NewRecorder()
			handler(service).ServeHTTP(login, httptest.NewRequest(http.MethodGet, "http://localhost:8000/auth/login", nil))
			callback := httptest.NewRequest(http.MethodGet, "http://localhost:8000/auth/callback?state="+url.QueryEscape(provider.lastAuth.State)+"&code=c", nil)
			callback.AddCookie(cookieNamed(login, flowCookie))
			response := httptest.NewRecorder()
			quietly(func() { handler(service).ServeHTTP(response, callback) })
			if response.Code != http.StatusSeeOther || response.Header().Get("Location") != SignInFailedPath || cookieNamed(response, sessionCookie) != nil {
				t.Fatalf("failed callback = %d, location %q", response.Code, response.Header().Get("Location"))
			}
		})
	}
}

func TestInvalidFlowAndSession(t *testing.T) {
	service, provider := newTestService(t)
	login := httptest.NewRecorder()
	handler(service).ServeHTTP(login, httptest.NewRequest(http.MethodGet, "http://localhost:8000/auth/login?next=%2F%2Fevil.example", nil))
	var flow flowData
	if !service.Verify(cookieNamed(login, flowCookie).Value, &flow) || flow.Next != "/" {
		t.Errorf("unsafe redirect was accepted: %+v", flow)
	}
	callback := httptest.NewRequest(http.MethodGet, "/auth/callback?state=wrong&code=test", nil)
	callback.AddCookie(cookieNamed(login, flowCookie))
	response := httptest.NewRecorder()
	quietly(func() { handler(service).ServeHTTP(response, callback) })
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != SignInFailedPath {
		t.Errorf("invalid state response = %d, location %q", response.Code, response.Header().Get("Location"))
	}

	provider.active["active"] = true
	valid := Session{ID: "active", Subject: "s", Email: "e@your.org", Binding: "test:binding", Expires: time.Now().Add(time.Hour).Unix()}
	for _, test := range []struct {
		name    string
		session Session
		want    int
	}{
		{"valid", valid, http.StatusOK},
		{"expired", Session{ID: "active", Subject: "s", Email: "e", Binding: "test:binding", Expires: time.Now().Add(-time.Minute).Unix()}, http.StatusSeeOther},
		{"other provider", Session{ID: "active", Subject: "s", Email: "e", Binding: "other", Expires: valid.Expires}, http.StatusSeeOther},
		{"no delegated tokens", Session{ID: "gone", Subject: "s", Email: "e", Binding: "test:binding", Expires: valid.Expires}, http.StatusSeeOther},
	} {
		t.Run(test.name, func(t *testing.T) {
			value, err := service.Sign(test.session)
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.AddCookie(&http.Cookie{Name: sessionCookie, Value: value})
			response := httptest.NewRecorder()
			handler(service).ServeHTTP(response, request)
			if response.Code != test.want {
				t.Errorf("status = %d, want %d", response.Code, test.want)
			}
		})
	}

	unauthenticated := httptest.NewRecorder()
	handler(service).ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodPost, "/change", nil))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated POST = %d, want 401", unauthenticated.Code)
	}
}

func TestProviderLogout(t *testing.T) {
	for _, test := range []struct {
		name, signOutURL, want string
	}{
		{"provider page", "https://idp.example/logout", "https://idp.example/logout"},
		{"no provider page", "", SignedOutPath},
	} {
		t.Run(test.name, func(t *testing.T) {
			service, provider := newTestService(t)
			provider.signOutURL = test.signOutURL
			session, _ := service.Sign(Session{ID: "to-end"})
			request := httptest.NewRequest(http.MethodPost, "/auth/provider-logout", nil)
			request.Header.Set("X-Forwarded-Proto", "https")
			request.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
			response := httptest.NewRecorder()
			handler(service).ServeHTTP(response, request)
			if response.Code != http.StatusSeeOther || response.Header().Get("Location") != test.want {
				t.Fatalf("logout = %d, location %q", response.Code, response.Header().Get("Location"))
			}
			cookies := response.Result().Cookies()
			if len(cookies) != 2 || cookies[0].Name != sessionCookie || cookies[0].MaxAge != -1 || !cookies[0].Secure ||
				cookies[1].Name != flowCookie || cookies[1].Path != "/auth/callback" || cookies[1].MaxAge != -1 || !cookies[1].Secure {
				t.Errorf("app cookies were not cleared securely: %+v", cookies)
			}
			if len(provider.ended) != 1 || provider.ended[0] != "to-end" {
				t.Errorf("provider session not ended: %v", provider.ended)
			}
		})
	}
}

func TestLogout(t *testing.T) {
	service, provider := newTestService(t)
	session, _ := service.Sign(Session{ID: "to-end"})
	request := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	request.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	response := httptest.NewRecorder()
	handler(service).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != SignedOutPath ||
		cookieNamed(response, sessionCookie).MaxAge != -1 || len(provider.ended) != 1 {
		t.Errorf("logout = %d, location %q, ended %v", response.Code, response.Header().Get("Location"), provider.ended)
	}
}

func TestCallbackURL(t *testing.T) {
	for _, test := range []struct {
		name    string
		request *http.Request
		want    string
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

func TestSafeNext(t *testing.T) {
	for next, want := range map[string]bool{
		"/": true, "/?user=a%40b.org": true, "//evil.example": false, "https://evil.example/": false,
		"/users/add": false, "/\\evil": false, "": false,
	} {
		if got := SafeNext(next); got != want {
			t.Errorf("SafeNext(%q) = %t, want %t", next, got, want)
		}
	}
}
