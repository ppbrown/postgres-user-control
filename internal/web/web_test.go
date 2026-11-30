package web

import (
	"context"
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

	"bolthole.com/postgres-user-control/internal/auth"
	"bolthole.com/postgres-user-control/internal/postgres"
)

// testProvider is a signed-in-everywhere identity provider: every session is
// active and every user except MissingUser exists.
type testProvider struct{ signOutURL string }

func (testProvider) Name() string                        { return "Test IdP" }
func (testProvider) Binding() string                     { return "test" }
func (p testProvider) SignOutURL() string                { return p.signOutURL }
func (testProvider) AuthCodeURL(auth.AuthRequest) string { return "https://idp.example/authorize" }
func (testProvider) Exchange(context.Context, auth.ExchangeRequest) (auth.Identity, error) {
	return auth.Identity{}, errors.New("not used")
}
func (testProvider) SessionActive(string) bool { return true }
func (testProvider) EndSession(string)         {}
func (testProvider) InGroup(context.Context, string, string, string) (bool, error) {
	return false, errors.New("not used")
}
func (testProvider) UserExists(_ context.Context, _, email string) (bool, error) {
	return !strings.EqualFold(email, "MissingUser@your.org"), nil
}

func testAuth(t *testing.T, provider auth.Provider) *auth.Service {
	t.Helper()
	service, err := auth.NewService(provider, base64.RawURLEncoding.EncodeToString([]byte("01234567890123456789012345678901")))
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func testServer(t *testing.T, s state) (*Server, *auth.Service) {
	t.Helper()
	service := testAuth(t, testProvider{signOutURL: "https://idp.example/logout"})
	if s.userDomain == "" {
		s.userDomain = "your.org"
	}
	a := &app{state: s, auth: service}
	a.healthy.Store(true) // as New does after the initial scan
	return newServer(a), service
}

func dummyState(roles []string) state {
	return state{serverNames: dummyServerNames(), roles: roles, pgUsers: newDummyPGUsers("your.org"), dummyMode: true}
}

func sessionCookie(t *testing.T, service *auth.Service) *http.Cookie {
	t.Helper()
	cookie, err := service.SessionCookie(auth.Session{
		ID: "test-session", Subject: "test-user", Email: "operator@your.org", Binding: "test",
		Expires: time.Now().Add(time.Hour).Unix(),
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	return cookie
}

func request(t *testing.T, server *Server, service *auth.Service, method, path string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	body := ""
	if form != nil {
		body = form.Encode()
	}
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if service != nil {
		r.AddCookie(sessionCookie(t, service))
	}
	response := httptest.NewRecorder()
	server.ServeHTTP(response, r)
	return response
}

// serve sends a signed-in request to a dummy-mode server.
func serve(t *testing.T, method, path string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	server, service := testServer(t, dummyState(dummyRoles()))
	return request(t, server, service, method, path, form)
}

func quietly(action func()) {
	previous := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(previous)
	action()
}

func TestAuthenticationRequired(t *testing.T) {
	server, _ := testServer(t, dummyState(dummyRoles()))
	for _, path := range []string{"/", "/?user=GoodUser%40your.org", "/users/add", "/standard-roles"} {
		response := request(t, server, nil, http.MethodGet, path, nil)
		if response.Code != http.StatusSeeOther || !strings.HasPrefix(response.Header().Get("Location"), "/auth/login?next=") {
			t.Errorf("GET %s = %d, location %q", path, response.Code, response.Header().Get("Location"))
		}
	}
	for _, path := range []string{"/users/add/preview", "/users/add/apply", "/users/rescan", "/roles/preview", "/roles/apply", "/delete/confirm", "/delete/preview", "/delete/apply", "/standard-roles/apply"} {
		if response := request(t, server, nil, http.MethodPost, path, nil); response.Code != http.StatusUnauthorized {
			t.Errorf("unauthenticated POST %s status = %d", path, response.Code)
		}
	}
	for _, path := range []string{"/healthz", "/static/app.css", auth.SignedOutPath, auth.SignInFailedPath} {
		if response := request(t, server, nil, http.MethodGet, path, nil); response.Code != http.StatusOK {
			t.Errorf("public GET %s status = %d", path, response.Code)
		}
	}
}

func TestHealthBeforeInitialScan(t *testing.T) {
	server := newServer(&app{state: dummyState(dummyRoles()), auth: testAuth(t, testProvider{})})
	if response := request(t, server, nil, http.MethodGet, "/healthz", nil); response.Code != http.StatusServiceUnavailable {
		t.Errorf("health before the initial scan = %d, want 503", response.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	server, _ := testServer(t, dummyState(dummyRoles()))
	response := request(t, server, nil, http.MethodGet, auth.SignedOutPath, nil)
	header := response.Header()
	if !strings.Contains(header.Get("Content-Security-Policy"), "frame-ancestors 'none'") ||
		header.Get("X-Content-Type-Options") != "nosniff" || header.Get("X-Frame-Options") != "DENY" {
		t.Errorf("security headers = %v", header)
	}
	if header.Get("Strict-Transport-Security") != "" {
		t.Error("HSTS was sent over plain HTTP")
	}
	secure := httptest.NewRequest(http.MethodGet, auth.SignedOutPath, nil)
	secure.Header.Set("X-Forwarded-Proto", "https")
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, secure)
	if recorder.Header().Get("Strict-Transport-Security") == "" {
		t.Error("HSTS missing over HTTPS")
	}
}

func TestSignInFailedPage(t *testing.T) {
	for _, test := range []struct {
		name       string
		signOutURL string
		wantButton bool
	}{
		{"with provider sign-out", "https://idp.example/logout", true},
		{"without provider sign-out", "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := testAuth(t, testProvider{signOutURL: test.signOutURL})
			server := newServer(&app{state: dummyState(dummyRoles()), auth: service})
			page := request(t, server, nil, http.MethodGet, auth.SignInFailedPath, nil).Body.String()
			if !strings.Contains(page, `href="/auth/login"`) || !strings.Contains(page, "Test IdP") || strings.Contains(page, "operations") {
				t.Errorf("sign-in failed page: %s", page)
			}
			if got := strings.Contains(page, `action="/auth/provider-logout"`); got != test.wantButton {
				t.Errorf("sign-out button shown = %t, want %t", got, test.wantButton)
			}
		})
	}
}

func TestDashboardShowsUsersAndCurrentRoles(t *testing.T) {
	response := serve(t, http.MethodGet, "/", nil)
	if response.Code != http.StatusOK {
		t.Fatalf("dashboard status = %d", response.Code)
	}
	page := response.Body.String()
	for _, expected := range []string{
		"GoodUser@your.org", "BadUser@your.org", "randomuser@your.org", "operator@your.org",
		"fakeprod", "fakeqa", "admin", "readwrite", "readonly",
	} {
		if !strings.Contains(page, expected) {
			t.Errorf("dashboard missing %q", expected)
		}
	}

	detail := serve(t, http.MethodGet, "/?user=BadUser%40your.org", nil)
	if detail.Code != http.StatusOK {
		t.Fatalf("user detail status = %d", detail.Code)
	}
	detailPage := detail.Body.String()
	if !strings.Contains(detailPage, "BadUser@your.org") || !strings.Contains(detailPage, `id="role-form"`) {
		t.Error("user detail does not show the selected user and role form")
	}
}

func TestAddUserValidation(t *testing.T) {
	for _, test := range []struct {
		name  string
		local string
	}{
		{name: "empty", local: ""},
		{name: "punctuation", local: "new.user"},
		{name: "digits", local: "user2"},
		{name: "space", local: "new user"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if response := serve(t, http.MethodPost, "/users/add/preview", url.Values{"local": {test.local}}); response.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want 400", response.Code)
			}
		})
	}

	noRole := serve(t, http.MethodPost, "/users/add/preview", url.Values{
		"local": {"NewUser"}, "role_fakeprod": {"none"}, "role_fakeqa": {"none"},
	})
	if noRole.Code != http.StatusBadRequest {
		t.Errorf("no-role add status = %d, want 400", noRole.Code)
	}

	duplicate := serve(t, http.MethodPost, "/users/add/preview", url.Values{
		"local": {"gooduser"}, "role_fakeprod": {"admin"}, "role_fakeqa": {"none"},
	})
	if duplicate.Code != http.StatusBadRequest || !strings.Contains(duplicate.Body.String(), "That user already exists.") {
		t.Errorf("duplicate add = %d: %s", duplicate.Code, duplicate.Body.String())
	}

	missing := serve(t, http.MethodPost, "/users/add/preview", url.Values{
		"local": {"MissingUser"}, "role_fakeprod": {"admin"}, "role_fakeqa": {"none"},
	})
	if missing.Code != http.StatusBadRequest || !strings.Contains(missing.Body.String(), "No Test IdP user exists with that email address.") {
		t.Errorf("missing directory user = %d: %s", missing.Code, missing.Body.String())
	}

	valid := serve(t, http.MethodPost, "/users/add/preview", url.Values{
		"local": {"NewUser"}, "role_fakeprod": {"admin"}, "role_fakeqa": {"none"},
	})
	if valid.Code != http.StatusOK || !strings.Contains(valid.Body.String(), "NewUser@your.org") {
		t.Errorf("valid add preview = %d: %s", valid.Code, valid.Body.String())
	}

	form := serve(t, http.MethodGet, "/users/add", nil).Body.String()
	if !strings.Contains(form, "@your.org") {
		t.Error("add user form does not show the configured domain")
	}
}

func TestConfiguredRolesAppearAndAreValidated(t *testing.T) {
	server, service := testServer(t, dummyState([]string{"admin", "viewer"}))
	page := request(t, server, service, http.MethodGet, "/?user=GoodUser%40your.org", nil).Body.String()
	if !strings.Contains(page, `value="viewer"`) {
		t.Error("dashboard does not show the configured role")
	}
	if strings.Contains(page, `value="readwrite"`) || strings.Contains(page, `value="readonly"`) {
		t.Error("dashboard contains hardcoded role choices")
	}
	form := url.Values{"user": {"GoodUser@your.org"}, "servers": {"fakeprod"}, "role_fakeprod": {"viewer"}}
	if response := request(t, server, service, http.MethodPost, "/roles/preview", form); response.Code != http.StatusOK {
		t.Errorf("configured role preview status = %d", response.Code)
	}
	form.Set("role_fakeprod", "readwrite")
	if response := request(t, server, service, http.MethodPost, "/roles/preview", form); response.Code != http.StatusBadRequest {
		t.Errorf("unconfigured role preview status = %d", response.Code)
	}
}

func TestDashboardAndPreviewUseConfiguredServers(t *testing.T) {
	server, service := testServer(t, state{
		serverNames: []string{"dev", "stage", "prod"}, roles: dummyRoles(), pgUsers: newDummyPGUsers("your.org"),
	})
	response := request(t, server, service, http.MethodGet, "/", nil)
	if response.Code != http.StatusOK {
		t.Fatalf("dashboard status = %d", response.Code)
	}
	page := response.Body.String()
	for _, expected := range []string{">dev</th>", ">stage</th>", ">prod</th>"} {
		if !strings.Contains(page, expected) {
			t.Errorf("dashboard missing %q", expected)
		}
	}
	if strings.Contains(page, "fakeprod") || strings.Contains(page, "fakeqa") {
		t.Error("dashboard contains hardcoded server names")
	}
	form := url.Values{"user": {"GoodUser@your.org"}, "servers": {"stage"}, "role_stage": {"readonly"}}
	preview := request(t, server, service, http.MethodPost, "/roles/preview", form)
	if preview.Code != http.StatusOK || !strings.Contains(preview.Body.String(), "stage") || !strings.Contains(preview.Body.String(), "readonly") {
		t.Errorf("configured server preview = %d", preview.Code)
	}
	if !strings.Contains(preview.Body.String(), `name="plan"`) {
		t.Error("live-mode preview has no signed apply plan")
	}
	form.Set("servers", "fakeprod")
	if invalid := request(t, server, service, http.MethodPost, "/roles/preview", form); invalid.Code != http.StatusBadRequest {
		t.Errorf("unconfigured server status = %d", invalid.Code)
	}
}

func TestDeleteUserRequiresConfirmation(t *testing.T) {
	form := url.Values{"user": {"BadUser@your.org"}}
	confirmation := serve(t, http.MethodPost, "/delete/confirm", form)
	if confirmation.Code != http.StatusOK {
		t.Fatalf("delete confirmation status = %d: %s", confirmation.Code, confirmation.Body.String())
	}
	if !strings.Contains(confirmation.Body.String(), `action="/delete/preview"`) ||
		!strings.Contains(confirmation.Body.String(), `value="BadUser@your.org"`) {
		t.Error("delete confirmation does not preserve the selected user")
	}
	if preview := serve(t, http.MethodPost, "/delete/preview", form); preview.Code != http.StatusOK {
		t.Errorf("delete preview status = %d: %s", preview.Code, preview.Body.String())
	}
}

func TestInvalidSelectionsAreRejected(t *testing.T) {
	cases := []struct {
		name string
		path string
		form url.Values
	}{
		{"unknown user", "/roles/preview", url.Values{"user": {"Other@your.org"}, "servers": {"fakeqa"}}},
		{"no server", "/roles/preview", url.Values{"user": {"GoodUser@your.org"}}},
		{"unknown server", "/roles/preview", url.Values{"user": {"GoodUser@your.org"}, "servers": {"production"}}},
		{"duplicate server", "/roles/preview", url.Values{"user": {"GoodUser@your.org"}, "servers": {"fakeqa", "fakeqa"}}},
		{"invalid role", "/roles/preview", url.Values{"user": {"GoodUser@your.org"}, "servers": {"fakeprod"}, "role_fakeprod": {"superuser"}}},
		{"missing role", "/roles/preview", url.Values{"user": {"GoodUser@your.org"}, "servers": {"fakeprod"}}},
		{"duplicate role", "/roles/preview", url.Values{"user": {"GoodUser@your.org"}, "servers": {"fakeprod"}, "role_fakeprod": {"admin", "readonly"}}},
		{"unknown delete user", "/delete/confirm", url.Values{"user": {"Other@your.org"}}},
		{"missing delete user", "/delete/preview", url.Values{}},
		{"duplicate delete user", "/delete/preview", url.Values{"user": {"GoodUser@your.org", "BadUser@your.org"}}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if response := serve(t, http.MethodPost, test.path, test.form); response.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want 400", response.Code)
			}
		})
	}
	if response := serve(t, http.MethodGet, "/?user=Other%40your.org", nil); response.Code != http.StatusBadRequest {
		t.Errorf("unknown dashboard user status = %d, want 400", response.Code)
	}
}

type rescanPGUsers struct {
	users []postgres.User
	next  []postgres.User
	err   error
	scans int
}

func (d *rescanPGUsers) ListUsers(context.Context) ([]postgres.User, error) { return d.users, nil }
func (d *rescanPGUsers) MissingRoles() map[string][]string                  { return nil }
func (d *rescanPGUsers) Apply(context.Context, []postgres.Action) (postgres.ApplyResult, error) {
	return postgres.ApplyResult{}, errors.New("not implemented")
}
func (d *rescanPGUsers) Close() {}
func (d *rescanPGUsers) Rescan(context.Context) error {
	d.scans++
	if d.err != nil {
		return d.err
	}
	d.users = d.next
	return nil
}

func TestRescanUsersReplacesPGUsersOnlyOnSuccess(t *testing.T) {
	pgUsers := &rescanPGUsers{
		users: []postgres.User{{Email: "first@your.org", Roles: map[string]string{"prod": "readonly"}}},
		next:  []postgres.User{{Email: "second@your.org", Roles: map[string]string{"prod": "admin"}}},
	}
	server, service := testServer(t, state{serverNames: []string{"prod", "qa"}, roles: dummyRoles(), pgUsers: pgUsers})
	if unauthenticated := request(t, server, nil, http.MethodPost, "/users/rescan", nil); unauthenticated.Code != http.StatusUnauthorized || pgUsers.scans != 0 {
		t.Errorf("unauthenticated rescan status = %d, scans = %d", unauthenticated.Code, pgUsers.scans)
	}
	serve := func(method, path string) *httptest.ResponseRecorder {
		return request(t, server, service, method, path, nil)
	}

	page := serve(http.MethodGet, "/")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "first@your.org") || pgUsers.scans != 0 {
		t.Fatalf("initial dashboard status = %d, scans = %d", page.Code, pgUsers.scans)
	}
	rescan := serve(http.MethodPost, "/users/rescan")
	if rescan.Code != http.StatusSeeOther || rescan.Header().Get("Location") != "/" || pgUsers.scans != 1 {
		t.Fatalf("rescan status = %d, scans = %d", rescan.Code, pgUsers.scans)
	}
	page = serve(http.MethodGet, "/")
	if !strings.Contains(page.Body.String(), "second@your.org") || strings.Contains(page.Body.String(), "first@your.org") {
		t.Error("successful rescan did not replace the PostgreSQL users")
	}
	pgUsers.err = errors.New("database unavailable")
	var failed *httptest.ResponseRecorder
	quietly(func() { failed = serve(http.MethodPost, "/users/rescan") })
	if failed.Code != http.StatusServiceUnavailable {
		t.Errorf("failed rescan status = %d, want 503", failed.Code)
	}
	page = serve(http.MethodGet, "/")
	if !strings.Contains(page.Body.String(), "second@your.org") {
		t.Error("failed rescan discarded the previous PostgreSQL users")
	}
	if health := request(t, server, nil, http.MethodGet, "/healthz", nil); health.Code != http.StatusServiceUnavailable {
		t.Errorf("health after failed rescan = %d, want 503", health.Code)
	}
	pgUsers.err = nil
	pgUsers.next = nil
	if response := serve(http.MethodPost, "/users/rescan"); response.Code != http.StatusSeeOther {
		t.Errorf("empty rescan status = %d", response.Code)
	}
	if health := request(t, server, nil, http.MethodGet, "/healthz", nil); health.Code != http.StatusOK {
		t.Errorf("health after successful rescan = %d, want 200", health.Code)
	}
	page = serve(http.MethodGet, "/")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "0 users") {
		t.Error("empty PostgreSQL users did not render")
	}
}

func TestStandardRolesDummyMode(t *testing.T) {
	dashboard := serve(t, http.MethodGet, "/", nil)
	if !strings.Contains(dashboard.Body.String(), `href="/standard-roles"`) {
		t.Error("dashboard lacks an active Create standard roles button in dummy mode")
	}
	page := serve(t, http.MethodGet, "/standard-roles", nil)
	body := page.Body.String()
	if page.Code != http.StatusOK || !strings.Contains(body, "fakeqa") || !strings.Contains(body, "CREATE ROLE admin NOLOGIN") ||
		!strings.Contains(body, "Ensure hardcoded roles on all servers?") || strings.Contains(body, `action="/standard-roles/apply"`) {
		t.Errorf("GET /standard-roles = %d, body %s", page.Code, body)
	}
	if response := serve(t, http.MethodPost, "/standard-roles/apply", url.Values{"plan": {"x"}}); response.Code != http.StatusNotFound {
		t.Errorf("dummy POST /standard-roles/apply = %d", response.Code)
	}
}
