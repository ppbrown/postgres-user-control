package web

import (
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"

	"bolthole.com/postgres-user-control/internal/postgres"
)

func (a *app) addUserPage(w http.ResponseWriter, r *http.Request) {
	render(w, http.StatusOK, "add-user.html", a.addUserFormData(r, "", "", nil))
}

func (a *app) addUserPreview(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		render(w, http.StatusBadRequest, "add-user.html", a.addUserFormData(r, "", "Enter a user name using letters A-Z only.", nil))
		return
	}
	values := r.PostForm["local"]
	if len(values) != 1 || !validUserLocalPart(values[0]) {
		localPart := ""
		if len(values) == 1 {
			localPart = values[0]
		}
		render(w, http.StatusBadRequest, "add-user.html", a.addUserFormData(r, localPart, "Enter a user name using letters A-Z only.", r.PostForm))
		return
	}

	selectedRoles := make(map[string]string, len(a.serverNames))
	hasEnabledRole := false
	for _, server := range a.serverNames {
		roles := r.PostForm["role_"+server]
		if len(roles) != 1 || !a.validRole(roles[0]) {
			render(w, http.StatusBadRequest, "add-user.html", a.addUserFormData(r, values[0], "Select a valid role for each database.", r.PostForm))
			return
		}
		selectedRoles[server] = roles[0]
		if roles[0] != "none" {
			hasEnabledRole = true
		}
	}
	if !hasEnabledRole {
		render(w, http.StatusBadRequest, "add-user.html", a.addUserFormData(r, values[0], "Select a role for at least one database.", r.PostForm))
		return
	}

	email := values[0] + "@" + a.userDomain
	users, ok := a.loadUsers(w, r)
	if !ok {
		return
	}
	for _, candidate := range users {
		if strings.EqualFold(candidate.Email, email) {
			render(w, http.StatusBadRequest, "add-user.html", a.addUserFormData(r, values[0], "That user already exists.", r.PostForm))
			return
		}
	}
	providerName := a.auth.ProviderName()
	exists, err := a.auth.UserExists(r.Context(), email)
	if err != nil {
		slog.Error("verify user in directory", "provider", providerName, "err", err)
		render(w, http.StatusServiceUnavailable, "add-user.html", a.addUserFormData(r, values[0],
			"Unable to verify this "+providerName+" user: "+err.Error()+". Try again, or sign out and sign in again.", r.PostForm))
		return
	}
	if !exists {
		render(w, http.StatusBadRequest, "add-user.html", a.addUserFormData(r, values[0], "No "+providerName+" user exists with that email address.", r.PostForm))
		return
	}

	title, description := "Add user", "Review the configuration below."
	if a.dummyMode {
		title, description = "Add user preview", "This user would be added with the configuration below:"
	}
	preview := previewData{
		OperatorEmail: operatorEmail(r),
		BuildID:       os.Getenv("BUILD_ID"),
		Title:         title,
		Description:   description,
		Email:         email,
		BackURL:       "/",
		HideCurrent:   true,
		DummyMode:     a.dummyMode,
	}
	var actions []postgres.Action
	for _, server := range a.serverNames {
		role := selectedRoles[server]
		preview.Rows = append(preview.Rows, previewRow{
			Server: server, Proposed: roleLabel(role),
		})
		if role != "none" {
			action := postgres.Action{Server: server, Statements: postgres.AddUserStatements(email, role)}
			actions = append(actions, action)
			preview.SQL = append(preview.SQL, sqlPreview{Server: server, Code: action.SQL()})
		}
	}
	if !a.dummyMode && !a.setApplyPlan(w, r, &preview, "add", actions, a.expectedStates(postgres.User{}), backURL(email), false) {
		return
	}
	render(w, http.StatusOK, "preview.html", preview)
}

func (a *app) addUserApply(w http.ResponseWriter, r *http.Request) {
	a.applyPostgresPlan(w, r, "add")
}

func (a *app) addUserFormData(r *http.Request, localPart, errorMessage string, values url.Values) addUserData {
	data := addUserData{
		OperatorEmail:  operatorEmail(r),
		BuildID:        os.Getenv("BUILD_ID"),
		LocalPart:      localPart,
		UserDomain:     a.userDomain,
		Error:          errorMessage,
		AvailableRoles: a.roles,
		DummyMode:      a.dummyMode,
	}
	for _, server := range a.serverNames {
		role := "none"
		if values != nil {
			if selected := values["role_"+server]; len(selected) == 1 && a.validRole(selected[0]) {
				role = selected[0]
			}
		}
		data.ServerRoles = append(data.ServerRoles, serverRole{Name: server, Role: role})
	}
	return data
}

func validUserLocalPart(localPart string) bool {
	if localPart == "" {
		return false
	}
	for _, character := range []byte(localPart) {
		if (character < 'A' || character > 'Z') && (character < 'a' || character > 'z') {
			return false
		}
	}
	return true
}
