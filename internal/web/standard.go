package web

import (
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"bolthole.com/postgres-user-control/internal/auth"
	"bolthole.com/postgres-user-control/internal/postgres"
)

const standardRolesKind = "standard-roles"

func (a *app) standardRolesPage(w http.ResponseWriter, r *http.Request) {
	missing := a.pgUsers.MissingRoles()
	data := standardRolesData{
		OperatorEmail: operatorEmail(r),
		BuildID:       os.Getenv("BUILD_ID"),
		StandardRoles: postgres.StandardRoles,
		SQL:           strings.Join(postgres.StandardRoleStatements(), "\n\n"),
		DummyMode:     a.dummyMode,
	}
	for _, server := range a.serverNames {
		data.Servers = append(data.Servers, serverMissingRoles{Name: server, Missing: missing[server]})
	}
	if !a.dummyMode {
		session, ok := auth.SessionFrom(r.Context())
		if !ok || session.ID == "" || len(a.serverNames) == 0 {
			http.Error(w, "Unable to prepare PostgreSQL changes", http.StatusInternalServerError)
			return
		}
		token, err := a.auth.Sign(applyPlan{
			Kind: standardRolesKind, Servers: a.serverNames, Redirect: "/",
			SessionID: session.ID, Expires: time.Now().Add(10 * time.Minute).Unix(),
		})
		if err != nil || len(token) > 4096 {
			slog.Error("sign standard roles plan", "length", len(token), "err", err)
			http.Error(w, "Unable to prepare PostgreSQL changes", http.StatusInternalServerError)
			return
		}
		data.ApplyToken = token
	}
	render(w, http.StatusOK, "standard-roles.html", data)
}

func (a *app) standardRolesApply(w http.ResponseWriter, r *http.Request) {
	if a.dummyMode {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid apply request", http.StatusBadRequest)
		return
	}
	values := r.PostForm["plan"]
	var plan applyPlan
	session, sessionOK := auth.SessionFrom(r.Context())
	now := time.Now()
	if len(values) != 1 || !a.auth.Verify(values[0], &plan) || !sessionOK || plan.SessionID != session.ID ||
		plan.Kind != standardRolesKind || plan.Expires < now.Unix() || plan.Expires > now.Add(15*time.Minute).Unix() ||
		!a.validServerList(plan.Servers) {
		http.Error(w, "Invalid or expired apply request. Review the changes again.", http.StatusBadRequest)
		return
	}
	actions := make([]postgres.Action, 0, len(plan.Servers))
	for _, server := range plan.Servers {
		actions = append(actions, postgres.Action{Server: server, Statements: postgres.StandardRoleStatements()})
	}
	result, err := a.pgUsers.Apply(r.Context(), actions)
	if err != nil {
		slog.Error("apply failed", "kind", standardRolesKind, "actor", session.Subject, "applied", result.AppliedServers, "failed_server", result.FailedServer, "not_attempted", result.NotAttemptedServers, "refreshed", result.Refreshed, "err", err)
		status := http.StatusServiceUnavailable
		if len(result.AppliedServers) > 0 || result.OutcomeUncertain {
			status = http.StatusInternalServerError
		}
		render(w, status, "apply-error.html", applyErrorData{
			OperatorEmail: operatorEmail(r),
			BuildID:       os.Getenv("BUILD_ID"),
			Email:         "Standard roles",
			Summary:       applyFailureMessage(result),
			Error:         err.Error(),
			BackURL:       "/standard-roles",
		})
		return
	}
	slog.Info("applied", "kind", standardRolesKind, "actor", session.Subject, "servers", len(plan.Servers))
	a.setSuccessNotice(w, r, session.ID, "apply", "")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// validServerList reports whether servers is a non-empty list of distinct,
// configured server names.
func (a *app) validServerList(servers []string) bool {
	if len(servers) == 0 {
		return false
	}
	seen := make(map[string]bool, len(servers))
	for _, name := range servers {
		if !a.validServer(name) || seen[name] {
			return false
		}
		seen[name] = true
	}
	return true
}
