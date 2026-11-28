package web

import (
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"bolthole.com/postgres-user-control/internal/auth"
	"bolthole.com/postgres-user-control/internal/postgres"
)

// roleChecker is implemented by directories that know which configured roles
// exist on each server.
type roleChecker interface {
	MissingRoles() map[string][]string
}

const standardRolesKind = "standard-roles"

// missingRoles returns the configured roles absent from each server, keyed by
// server name; an empty map means every configured role exists everywhere.
func (a *app) missingRoles() map[string][]string {
	if checker, ok := a.directory.(roleChecker); ok {
		return checker.MissingRoles()
	}
	return nil
}

func (a *app) standardRolesPage(w http.ResponseWriter, r *http.Request) {
	missing := a.missingRoles()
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
			log.Printf("sign standard roles plan: %v (length %d)", err, len(token))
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
	directory, ok := a.directory.(writer)
	if !ok {
		http.Error(w, "PostgreSQL changes are unavailable", http.StatusServiceUnavailable)
		return
	}
	actions := make([]postgres.Action, 0, len(plan.Servers))
	for _, server := range plan.Servers {
		actions = append(actions, postgres.Action{Server: server, Statements: postgres.StandardRoleStatements()})
	}
	result, err := directory.Apply(r.Context(), actions)
	if err != nil {
		log.Printf("ensure standard roles by %s: applied=%v failed=%q not_attempted=%v refreshed=%t: %v", session.Subject, result.AppliedServers, result.FailedServer, result.NotAttemptedServers, result.Refreshed, err)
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
	log.Printf("Ensured standard roles on %d server(s) by %s", len(plan.Servers), session.Subject)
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
