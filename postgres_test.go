package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestManagedUserNames(t *testing.T) {
	for _, test := range []struct {
		name string
		want bool
	}{
		{"someone@your.org", true},
		{"Someone@Your.Org", true},
		{"@your.org", false},
		{"someone@other.com", false},
		{"someone@your.org.evil", false},
		{"someone@@your.org", false},
	} {
		if got := managedUserName(test.name, "your.org"); got != test.want {
			t.Errorf("managedUserName(%q) = %t, want %t", test.name, got, test.want)
		}
	}
}

func TestHighestConfiguredRoleWins(t *testing.T) {
	priority := map[string]int{"admin": 0, "readwrite": 1, "readonly": 2}
	current := "none"
	for _, role := range []string{"readonly", "unrelated", "admin", "readwrite"} {
		current = highestRole(current, databaseRole{canLogin: true, group: role}, priority)
	}
	if current != "admin" {
		t.Errorf("highest role = %q, want admin", current)
	}
	if got := highestRole("none", databaseRole{canLogin: false, group: "admin"}, priority); got != "none" {
		t.Errorf("non-login account role = %q, want none", got)
	}
}

func TestPostgresActionSQLQuotesIdentifiers(t *testing.T) {
	if got, want := addUserSQL(`person"one@your.org`, `read"only`), "CREATE ROLE \"person\"\"one@your.org\" LOGIN;\nALTER ROLE \"person\"\"one@your.org\" SET log_statement = 'all';\nGRANT \"read\"\"only\" TO \"person\"\"one@your.org\";"; got != want {
		t.Errorf("add user SQL = %q, want %q", got, want)
	}
	if got, want := changeUserRoleSQL("person@your.org", "admin", "none"), `REVOKE "admin" FROM "person@your.org";`; got != want {
		t.Errorf("disable user SQL = %q, want %q", got, want)
	}
	if got, want := deleteUserSQL(`person"one@your.org`), `DROP ROLE "person""one@your.org";`; got != want {
		t.Errorf("delete user SQL = %q, want %q", got, want)
	}
}

type rescanDirectory struct {
	users []user
	next  []user
	err   error
	scans int
}

func (d *rescanDirectory) ListUsers(context.Context) ([]user, error) { return d.users, nil }
func (d *rescanDirectory) Rescan(context.Context) error {
	d.scans++
	if d.err != nil {
		return d.err
	}
	d.users = d.next
	return nil
}

func TestRescanUsersReplacesDirectoryOnlyOnSuccess(t *testing.T) {
	directory := &rescanDirectory{
		users: []user{{Email: "first@your.org", Roles: map[string]string{"prod": "readonly"}}},
		next:  []user{{Email: "second@your.org", Roles: map[string]string{"prod": "admin"}}},
	}
	auth := testAuth(t)
	value, err := auth.sign(sessionData{
		ID: "test-session", Subject: "test-user", OperatorEmail: "operator@your.org", TenantID: auth.config.TenantID, ClientID: auth.config.ClientID,
		Expires: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := newHandlerWithDirectory(auth, []serverConfig{{Name: "prod"}, {Name: "qa"}}, mockRoles(), "your.org", directory, false)
	unauthenticated := httptest.NewRecorder()
	handler.ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodPost, "/users/rescan", nil))
	if unauthenticated.Code != http.StatusUnauthorized || directory.scans != 0 {
		t.Errorf("unauthenticated rescan status = %d, scans = %d", unauthenticated.Code, directory.scans)
	}
	serve := func(method, path string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, nil)
		request.AddCookie(&http.Cookie{Name: sessionCookie, Value: value})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}

	page := serve(http.MethodGet, "/")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "first@your.org") || directory.scans != 0 {
		t.Fatalf("initial directory status = %d, scans = %d", page.Code, directory.scans)
	}
	rescan := serve(http.MethodPost, "/users/rescan")
	if rescan.Code != http.StatusSeeOther || rescan.Header().Get("Location") != "/" || directory.scans != 1 {
		t.Fatalf("rescan status = %d, scans = %d", rescan.Code, directory.scans)
	}
	page = serve(http.MethodGet, "/")
	if !strings.Contains(page.Body.String(), "second@your.org") || strings.Contains(page.Body.String(), "first@your.org") {
		t.Error("successful rescan did not replace the directory")
	}
	directory.err = errors.New("database unavailable")
	var failed *httptest.ResponseRecorder
	suppressExpectedLogs(func() {
		failed = serve(http.MethodPost, "/users/rescan")
	})
	if failed.Code != http.StatusServiceUnavailable {
		t.Errorf("failed rescan status = %d, want 503", failed.Code)
	}
	page = serve(http.MethodGet, "/")
	if !strings.Contains(page.Body.String(), "second@your.org") {
		t.Error("failed rescan discarded the previous directory")
	}
	directory.err = nil
	directory.next = nil
	if response := serve(http.MethodPost, "/users/rescan"); response.Code != http.StatusSeeOther {
		t.Errorf("empty rescan status = %d", response.Code)
	}
	page = serve(http.MethodGet, "/")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "0 users") {
		t.Error("empty directory did not render")
	}
}
