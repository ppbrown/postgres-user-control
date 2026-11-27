package web

import (
	"net/http"
	"os"

	"bolthole.com/postgres-user-control/internal/postgres"
)

func (a *app) deleteConfirmation(w http.ResponseWriter, r *http.Request) {
	selected, ok := a.readUser(w, r)
	if !ok {
		return
	}
	render(w, http.StatusOK, "delete-confirm.html", deleteConfirmationData{
		OperatorEmail: operatorEmail(r), BuildID: os.Getenv("BUILD_ID"), Email: selected.Email,
		BackURL: backURL(selected.Email), DummyMode: a.dummyMode,
	})
}

func (a *app) deletePreview(w http.ResponseWriter, r *http.Request) {
	selected, ok := a.readUser(w, r)
	if !ok {
		return
	}
	title, description := "Delete user", "Review the user deletion below."
	if a.dummyMode {
		title, description = "Delete user preview", "This user would be deleted from all databases."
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
	for _, server := range a.serverNames {
		if _, exists := selected.Roles[server]; exists {
			action := postgres.Action{Server: server, Statements: postgres.DeleteUserStatements(selected.Email)}
			actions = append(actions, action)
			data.SQL = append(data.SQL, sqlPreview{Server: server, Code: action.SQL()})
		} else {
			data.SQL = append(data.SQL, sqlPreview{Server: server, Note: "(User not present on this server)"})
		}
	}
	if !a.dummyMode && !a.setApplyPlan(w, r, &data, "delete", actions, a.expectedStates(selected), "/", true) {
		return
	}
	render(w, http.StatusOK, "preview.html", data)
}

func (a *app) deleteApply(w http.ResponseWriter, r *http.Request) {
	a.applyPostgresPlan(w, r, "delete")
}
