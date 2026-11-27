package web

import (
	"net/http"
	"os"

	"bolthole.com/postgres-user-control/internal/postgres"
)

func (a *app) rolePreview(w http.ResponseWriter, r *http.Request) {
	selected, servers, ok := a.readSelection(w, r)
	if !ok {
		return
	}
	title, description := "Role changes", "Review the role changes on the listed servers."
	if a.dummyMode {
		title, description = "Role preview", "These role changes would be applied on the listed servers."
	}
	data := previewData{
		OperatorEmail: operatorEmail(r),
		BuildID:       os.Getenv("BUILD_ID"),
		Title:         title,
		Description:   description,
		Email:         selected.Email,
		BackURL:       backURL(selected.Email),
		DummyMode:     a.dummyMode,
	}
	var actions []postgres.Action
	for _, server := range servers {
		values := r.PostForm["role_"+server]
		if len(values) != 1 || !a.validRole(values[0]) {
			http.Error(w, "Invalid role", http.StatusBadRequest)
			return
		}
		current, present := selected.Roles[server]
		if !present {
			current = "none"
		}
		if values[0] != current {
			data.Rows = append(data.Rows, previewRow{
				Server: server, Current: roleLabel(current), Proposed: roleLabel(values[0]),
			})
			statements := postgres.ChangeUserRoleStatements(selected.Email, current, values[0])
			if !present {
				statements = postgres.AddUserStatements(selected.Email, values[0])
			}
			action := postgres.Action{Server: server, Statements: statements}
			actions = append(actions, action)
			data.SQL = append(data.SQL, sqlPreview{Server: server, Code: action.SQL()})
		}
	}
	if len(data.Rows) == 0 {
		http.Error(w, "No role changes selected", http.StatusBadRequest)
		return
	}
	if !a.dummyMode && !a.setApplyPlan(w, r, &data, "roles", actions, a.expectedStates(selected), backURL(selected.Email), false) {
		return
	}
	render(w, http.StatusOK, "preview.html", data)
}

func (a *app) roleApply(w http.ResponseWriter, r *http.Request) {
	a.applyPostgresPlan(w, r, "roles")
}
