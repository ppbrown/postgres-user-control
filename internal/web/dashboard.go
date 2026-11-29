package web

import (
	"log/slog"
	"net/http"
	"net/url"
	"os"

	"bolthole.com/postgres-user-control/internal/auth"
	"bolthole.com/postgres-user-control/internal/postgres"
)

func (a *app) dashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	users, ok := a.loadUsers(w, r)
	if !ok {
		return
	}
	var selected postgres.User
	hasSelection := false
	if values, ok := r.URL.Query()["user"]; ok {
		if len(values) != 1 {
			http.Error(w, "Invalid user", http.StatusBadRequest)
			return
		}
		var found bool
		selected, found = findUser(users, values[0])
		if !found {
			http.Error(w, "Invalid user", http.StatusBadRequest)
			return
		}
		hasSelection = true
	}

	data := dashboardData{
		OperatorEmail: operatorEmail(r), BuildID: os.Getenv("BUILD_ID"), ServerNames: a.serverNames,
		AvailableRoles: a.roles, HasSelection: hasSelection, DummyMode: a.dummyMode,
		StandardRolesOK: len(a.pgUsers.MissingRoles()) == 0,
	}
	if hasSelection {
		data.Selected = a.viewUser(selected)
	}
	data.SuccessMessage = a.consumeSuccessNotice(w, r, selected.Email)
	for _, candidate := range users {
		data.Users = append(data.Users, a.viewUser(candidate))
	}
	render(w, http.StatusOK, "index.html", data)
}

// readUser parses a form with exactly one "user" field naming a known user.
func (a *app) readUser(w http.ResponseWriter, r *http.Request) (postgres.User, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return postgres.User{}, false
	}
	emails := r.PostForm["user"]
	if len(emails) != 1 {
		http.Error(w, "Invalid user", http.StatusBadRequest)
		return postgres.User{}, false
	}
	users, ok := a.loadUsers(w, r)
	if !ok {
		return postgres.User{}, false
	}
	selected, found := findUser(users, emails[0])
	if !found {
		http.Error(w, "Invalid user", http.StatusBadRequest)
		return postgres.User{}, false
	}
	return selected, true
}

// readSelection is readUser plus one or more distinct, known "servers",
// returned in configured order.
func (a *app) readSelection(w http.ResponseWriter, r *http.Request) (postgres.User, []string, bool) {
	selected, ok := a.readUser(w, r)
	if !ok {
		return postgres.User{}, nil, false
	}

	requested := r.PostForm["servers"]
	if len(requested) == 0 {
		http.Error(w, "Select at least one server", http.StatusBadRequest)
		return postgres.User{}, nil, false
	}
	seen := make(map[string]bool, len(requested))
	for _, name := range requested {
		if !a.validServer(name) || seen[name] {
			http.Error(w, "Invalid server", http.StatusBadRequest)
			return postgres.User{}, nil, false
		}
		seen[name] = true
	}
	var servers []string
	for _, name := range a.serverNames {
		if seen[name] {
			servers = append(servers, name)
		}
	}
	return selected, servers, true
}

func (a *app) loadUsers(w http.ResponseWriter, r *http.Request) ([]postgres.User, bool) {
	users, err := a.pgUsers.ListUsers(r.Context())
	if err != nil {
		slog.Error("load PostgreSQL users", "err", err)
		http.Error(w, "Unable to load users from PostgreSQL", http.StatusServiceUnavailable)
		return nil, false
	}
	return users, true
}

func findUser(users []postgres.User, email string) (postgres.User, bool) {
	for _, candidate := range users {
		if candidate.Email == email {
			return candidate, true
		}
	}
	return postgres.User{}, false
}

func (a *app) validServer(name string) bool {
	for _, server := range a.serverNames {
		if server == name {
			return true
		}
	}
	return false
}

func (a *app) validRole(role string) bool {
	if role == "none" {
		return true
	}
	for _, available := range a.roles {
		if role == available {
			return true
		}
	}
	return false
}

func roleLabel(role string) string {
	if role == "none" {
		return "Disabled"
	}
	return role
}

func (a *app) viewUser(candidate postgres.User) userView {
	view := userView{Email: candidate.Email}
	for _, server := range a.serverNames {
		view.Roles = append(view.Roles, serverRole{Name: server, Role: userRole(candidate, server)})
	}
	return view
}

func userRole(candidate postgres.User, server string) string {
	if role := candidate.Roles[server]; role != "" {
		return role
	}
	return "none"
}

func operatorEmail(r *http.Request) string {
	session, _ := auth.SessionFrom(r.Context())
	return session.Email
}

func backURL(email string) string {
	return "/?user=" + url.QueryEscape(email)
}
