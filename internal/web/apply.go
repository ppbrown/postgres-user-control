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

// An apply plan is the signed record of a reviewed change. It is bound to the
// session that reviewed it, expires after ten minutes, and records the role
// state the review was based on so a changed database is detected at apply.

type expectedRoleState struct {
	Server  string `json:"server"`
	Present bool   `json:"present"`
	Role    string `json:"role"`
}

type applyPlan struct {
	Kind      string              `json:"kind"`
	Email     string              `json:"email"`
	Actions   []postgres.Action   `json:"actions"`
	Servers   []string            `json:"servers,omitempty"` // standard-roles plans only
	Expected  []expectedRoleState `json:"expected"`
	Redirect  string              `json:"redirect"`
	SessionID string              `json:"session_id"`
	Expires   int64               `json:"expires"`
}

type successNotice struct {
	Kind      string `json:"kind"`
	Email     string `json:"email"`
	SessionID string `json:"session_id"`
	Expires   int64  `json:"expires"`
}

const successNoticeCookie = "puc_success_notice"

func (a *app) setApplyPlan(w http.ResponseWriter, r *http.Request, data *previewData, kind string, actions []postgres.Action, expected []expectedRoleState, redirect string, danger bool) bool {
	session, ok := auth.SessionFrom(r.Context())
	if !ok || session.ID == "" || len(actions) == 0 {
		http.Error(w, "Unable to prepare PostgreSQL changes", http.StatusInternalServerError)
		return false
	}
	value, err := a.auth.Sign(applyPlan{
		Kind: kind, Email: data.Email, Actions: actions, Expected: expected, Redirect: redirect,
		SessionID: session.ID, Expires: time.Now().Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		slog.Error("sign apply plan", "err", err)
		http.Error(w, "Unable to prepare PostgreSQL changes", http.StatusInternalServerError)
		return false
	}
	if len(value) > 4096 {
		slog.Error("signed apply plan exceeds 4096 bytes", "length", len(value))
		http.Error(w, "Unable to prepare PostgreSQL changes", http.StatusInternalServerError)
		return false
	}
	data.ApplyPath = "/" + kind + "/apply"
	if kind == "add" {
		data.ApplyPath = "/users/add/apply"
	}
	data.ApplyToken = value
	data.ApplyDanger = danger
	return true
}

func (a *app) applyPostgresPlan(w http.ResponseWriter, r *http.Request, kind string) {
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
		plan.Kind != kind || plan.Email == "" || plan.Expires < now.Unix() || plan.Expires > now.Add(15*time.Minute).Unix() ||
		!auth.SafeNext(plan.Redirect) || !a.validApplyPlan(plan) {
		http.Error(w, "Invalid or expired apply request. Review the changes again.", http.StatusBadRequest)
		return
	}
	err := a.pgUsers.Rescan(r.Context())
	a.healthy.Store(err == nil)
	if err != nil {
		slog.Error("refresh before apply", "err", err)
		render(w, http.StatusServiceUnavailable, "apply-error.html", applyErrorData{
			OperatorEmail: operatorEmail(r),
			BuildID:       os.Getenv("BUILD_ID"),
			Email:         plan.Email,
			Summary:       "Unable to verify current PostgreSQL state. No changes were applied.",
			Error:         err.Error(),
			BackURL:       plan.Redirect,
		})
		return
	}
	users, ok := a.loadUsers(w, r)
	if !ok {
		return
	}
	if !matchesExpectedState(users, plan.Email, plan.Expected) {
		http.Error(w, "PostgreSQL state changed. Review the changes again.", http.StatusConflict)
		return
	}
	result, err := a.pgUsers.Apply(r.Context(), plan.Actions)
	if err != nil {
		slog.Error("apply failed", "kind", kind, "target", plan.Email, "actor", actor(session), "applied", result.AppliedServers, "failed_server", result.FailedServer, "not_attempted", result.NotAttemptedServers, "refreshed", result.Refreshed, "err", err)
		status := http.StatusServiceUnavailable
		if len(result.AppliedServers) > 0 || result.OutcomeUncertain {
			status = http.StatusInternalServerError
		}
		render(w, status, "apply-error.html", applyErrorData{
			OperatorEmail: operatorEmail(r),
			BuildID:       os.Getenv("BUILD_ID"),
			Email:         plan.Email,
			Summary:       applyFailureMessage(result),
			Error:         err.Error(),
			BackURL:       plan.Redirect,
		})
		return
	}
	slog.Info("applied", "kind", kind, "target", plan.Email, "actor", actor(session), "servers", len(plan.Actions))
	switch kind {
	case "add", "roles":
		a.setSuccessNotice(w, r, session.ID, "apply", plan.Email)
	case "delete":
		a.setSuccessNotice(w, r, session.ID, "apply", "")
	}
	http.Redirect(w, r, plan.Redirect, http.StatusSeeOther)
}

// actor identifies the operator in logs by their SSO identity (the email
// shown on the dashboard), falling back to the provider's subject ID.
func actor(session auth.Session) string {
	if session.Email != "" {
		return session.Email
	}
	return session.Subject
}

func (a *app) setSuccessNotice(w http.ResponseWriter, r *http.Request, sessionID, kind, email string) {
	expires := time.Now().Add(time.Minute)
	value, err := a.auth.Sign(successNotice{Kind: kind, Email: email, SessionID: sessionID, Expires: expires.Unix()})
	if err != nil {
		slog.Error("sign success notice", "err", err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: successNoticeCookie, Value: value, Path: "/", MaxAge: 60, Expires: expires,
		HttpOnly: true, Secure: auth.IsSecure(r), SameSite: http.SameSiteLaxMode,
	})
}

func (a *app) consumeSuccessNotice(w http.ResponseWriter, r *http.Request, email string) string {
	cookie, err := r.Cookie(successNoticeCookie)
	if err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{
		Name: successNoticeCookie, Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: auth.IsSecure(r), SameSite: http.SameSiteLaxMode,
	})
	var notice successNotice
	session, ok := auth.SessionFrom(r.Context())
	if !ok || !a.auth.Verify(cookie.Value, &notice) || notice.SessionID != session.ID || notice.Expires < time.Now().Unix() {
		return ""
	}
	switch notice.Kind {
	case "apply":
		if (notice.Email == "" && email == "") || (email != "" && strings.EqualFold(notice.Email, email)) {
			return "Changes were successful."
		}
	case "rescan":
		if email == "" && notice.Email == "" {
			return "Configuration and users were refreshed successfully."
		}
	}
	return ""
}

func applyFailureMessage(result postgres.ApplyResult) string {
	parts := make([]string, 0, 4)
	if len(result.AppliedServers) > 0 {
		parts = append(parts, "Applied successfully on: "+strings.Join(result.AppliedServers, ", ")+".")
	} else {
		parts = append(parts, "No server changes were confirmed.")
	}
	if result.FailedServer != "" {
		if result.OutcomeUncertain {
			parts = append(parts, "The result on "+result.FailedServer+" is uncertain because its transaction commit returned an error.")
		} else {
			parts = append(parts, "The change failed on "+result.FailedServer+".")
		}
	}
	if len(result.NotAttemptedServers) > 0 {
		parts = append(parts, "Not attempted: "+strings.Join(result.NotAttemptedServers, ", ")+".")
	}
	if result.Refreshed {
		parts = append(parts, "Current PostgreSQL status is up to date.")
	} else {
		parts = append(parts, "Current PostgreSQL status could not be refreshed.")
	}
	return strings.Join(parts, " ")
}

func (a *app) validApplyPlan(plan applyPlan) bool {
	if !postgres.ManagedUserName(plan.Email, a.userDomain) || len(plan.Actions) == 0 || len(plan.Expected) != len(a.serverNames) {
		return false
	}
	expectedServers := make(map[string]bool, len(plan.Expected))
	for _, expected := range plan.Expected {
		if !a.validServer(expected.Server) || expectedServers[expected.Server] || !a.validRole(expected.Role) || (!expected.Present && expected.Role != "none") {
			return false
		}
		expectedServers[expected.Server] = true
	}
	actionServers := make(map[string]bool, len(plan.Actions))
	for _, action := range plan.Actions {
		if !expectedServers[action.Server] || actionServers[action.Server] || len(action.Statements) == 0 {
			return false
		}
		actionServers[action.Server] = true
		for _, statement := range action.Statements {
			if statement == "" {
				return false
			}
		}
	}
	return true
}

func (a *app) expectedStates(candidate postgres.User) []expectedRoleState {
	states := make([]expectedRoleState, 0, len(a.serverNames))
	for _, server := range a.serverNames {
		role, present := candidate.Roles[server]
		if !present {
			role = "none"
		}
		states = append(states, expectedRoleState{Server: server, Present: present, Role: role})
	}
	return states
}

func matchesExpectedState(users []postgres.User, email string, expected []expectedRoleState) bool {
	var roles map[string]string
	for _, candidate := range users {
		if strings.EqualFold(candidate.Email, email) {
			roles = candidate.Roles
			break
		}
	}
	for _, state := range expected {
		role, present := roles[state.Server]
		if !present {
			role = "none"
		}
		if present != state.Present || role != state.Role {
			return false
		}
	}
	return true
}
