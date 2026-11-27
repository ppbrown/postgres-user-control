package main

import (
	"context"
	"encoding/base64"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func suppressExpectedLogs(action func()) {
	previous := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(previous)
	action()
}

func serve(t *testing.T, method, path string, form url.Values) *httptest.ResponseRecorder {
	return serveWithConfig(t, method, path, form, mockServers(), mockRoles())
}

func serveWithServers(t *testing.T, method, path string, form url.Values, servers []serverConfig) *httptest.ResponseRecorder {
	return serveWithMode(t, method, path, form, servers, mockRoles(), false)
}

func serveWithConfig(t *testing.T, method, path string, form url.Values, servers []serverConfig, roles []string) *httptest.ResponseRecorder {
	return serveWithMode(t, method, path, form, servers, roles, true)
}

func serveWithMode(t *testing.T, method, path string, form url.Values, servers []serverConfig, roles []string, dummyMode bool) *httptest.ResponseRecorder {
	t.Helper()
	body := ""
	if form != nil {
		body = form.Encode()
	}
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	if form != nil {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	response := httptest.NewRecorder()
	auth := testAuth(t)
	value, err := auth.sign(sessionData{
		ID: "test-session", Subject: "test-user", OperatorEmail: "operator@your.org", TenantID: auth.config.TenantID, ClientID: auth.config.ClientID,
		Expires: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	request.AddCookie(&http.Cookie{Name: sessionCookie, Value: value})
	newHandlerWithDirectory(auth, servers, roles, "your.org", newMockDirectory("your.org"), dummyMode).ServeHTTP(response, request)
	return response
}

func testServers() []serverConfig {
	return []serverConfig{
		{Name: "fakeprod", Hostname: "postgres-prod.example.com", ConnectionUser: "prod-user", Password: "prod-password"},
		{Name: "fakeqa", Hostname: "postgres-qa.example.com", ConnectionUser: "qa-user", Password: "qa-password"},
	}
}

func testHandler(auth *authService) http.Handler {
	return newHandlerWithDirectory(auth, mockServers(), mockRoles(), "your.org", newMockDirectory("your.org"), true)
}

func testAuth(t *testing.T) *authService {
	t.Helper()
	auth, err := newAuth(authConfig{
		TenantID: "11111111-1111-1111-1111-111111111111", ClientID: "client-id",
		ClientSecret: "client-secret",
		SessionSecret: base64.RawURLEncoding.EncodeToString([]byte("01234567890123456789012345678901")),
	})
	if err != nil {
		t.Fatal(err)
	}
	auth.lookupUser = func(_ context.Context, email string) (bool, error) {
		return !strings.EqualFold(email, "MissingUser@your.org"), nil
	}
	return auth
}

func TestDashboardShowsUsersAndCurrentRoles(t *testing.T) {
	response := serve(t, http.MethodGet, "/", nil)
	if response.Code != http.StatusOK {
		t.Fatalf("dashboard status = %d", response.Code)
	}
	page := response.Body.String()
	for _, expected := range []string{
		"GoodUser@your.org", "BadUser@your.org", "randomuser@your.org",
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
		name string
		local string
	}{
		{name: "empty", local: ""},
		{name: "punctuation", local: "new.user"},
		{name: "digits", local: "user2"},
		{name: "space", local: "new user"},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := serve(t, http.MethodPost, "/users/add/preview", url.Values{"local": {test.local}})
			if response.Code != http.StatusBadRequest {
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
	if missing.Code != http.StatusBadRequest || !strings.Contains(missing.Body.String(), "No Microsoft Entra user exists with that email address.") {
		t.Errorf("missing Entra user = %d: %s", missing.Code, missing.Body.String())
	}

	valid := serve(t, http.MethodPost, "/users/add/preview", url.Values{
		"local": {"NewUser"}, "role_fakeprod": {"admin"}, "role_fakeqa": {"none"},
	})
	if valid.Code != http.StatusOK || !strings.Contains(valid.Body.String(), "NewUser@your.org") {
		t.Errorf("valid add preview = %d: %s", valid.Code, valid.Body.String())
	}
}

func TestConfiguredRolesAppearAndAreValidated(t *testing.T) {
	roles := []string{"admin", "viewer"}
	page := serveWithConfig(t, http.MethodGet, "/?user=GoodUser%40your.org", nil, mockServers(), roles).Body.String()
	if !strings.Contains(page, `value="viewer"`) {
		t.Error("dashboard does not show the configured role")
	}
	if strings.Contains(page, `value="readwrite"`) || strings.Contains(page, `value="readonly"`) {
		t.Error("dashboard contains hardcoded role choices")
	}
	form := url.Values{"user": {"GoodUser@your.org"}, "servers": {"fakeprod"}, "role_fakeprod": {"viewer"}}
	if response := serveWithConfig(t, http.MethodPost, "/roles/preview", form, mockServers(), roles); response.Code != http.StatusOK {
		t.Errorf("configured role preview status = %d", response.Code)
	}
	form.Set("role_fakeprod", "readwrite")
	if response := serveWithConfig(t, http.MethodPost, "/roles/preview", form, mockServers(), roles); response.Code != http.StatusBadRequest {
		t.Errorf("unconfigured role preview status = %d", response.Code)
	}
}

func TestDashboardAndPreviewUseConfiguredServers(t *testing.T) {
	servers := []serverConfig{
		{Name: "dev", Hostname: "dev.example.com", ConnectionUser: "dev-user", Password: "dev-password"},
		{Name: "stage", Hostname: "stage.example.com", ConnectionUser: "stage-user", Password: "stage-password"},
		{Name: "prod", Hostname: "prod.example.com", ConnectionUser: "prod-user", Password: "prod-password"},
	}
	response := serveWithServers(t, http.MethodGet, "/", nil, servers)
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
	preview := serveWithServers(t, http.MethodPost, "/roles/preview", form, servers)
	if preview.Code != http.StatusOK || !strings.Contains(preview.Body.String(), "stage") || !strings.Contains(preview.Body.String(), "readonly") {
		t.Errorf("configured server preview = %d", preview.Code)
	}
	form.Set("servers", "fakeprod")
	if invalid := serveWithServers(t, http.MethodPost, "/roles/preview", form, servers); invalid.Code != http.StatusBadRequest {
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
	preview := serve(t, http.MethodPost, "/delete/preview", form)
	if preview.Code != http.StatusOK {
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
			response := serve(t, http.MethodPost, test.path, test.form)
			if response.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want 400", response.Code)
			}
		})
	}
	if response := serve(t, http.MethodGet, "/?user=Other%40your.org", nil); response.Code != http.StatusBadRequest {
		t.Errorf("unknown dashboard user status = %d, want 400", response.Code)
	}
}
