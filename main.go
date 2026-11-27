package main

import (
	"bytes"
	"context"
	"embed"
	"flag"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

//go:embed templates/*.html static/*.css static/*.js
var assets embed.FS

var pages = template.Must(template.ParseFS(assets, "templates/*.html"))

type user struct {
	Email string
	Roles map[string]string
}

type app struct {
	serverNames []string
	roles       []string
	userDomain  string
	directory   userDirectory
	dummyMode   bool
	auth        *authService
	configPath  string
	reloadMu    sync.Mutex
	stateMu     sync.RWMutex
}

type userDirectory interface {
	ListUsers(context.Context) ([]user, error)
	Rescan(context.Context) error
}

type userWriter interface {
	Apply(context.Context, []postgresAction) (postgresApplyResult, error)
}

type mockDirectory struct {
	users []user
}

func (d mockDirectory) ListUsers(context.Context) ([]user, error) {
	return d.users, nil
}

func (d mockDirectory) Rescan(context.Context) error { return nil }

type serverRole struct {
	Name string
	Role string
}

type userView struct {
	Email string
	Roles []serverRole
}

type dashboardData struct {
	OperatorEmail  string
	BuildID        string
	Users          []userView
	Selected       userView
	HasSelection   bool
	SuccessMessage string
	ServerNames    []string
	AvailableRoles []string
	DummyMode      bool
}

type previewRow struct {
	Server   string
	Current  string
	Proposed string
}

type sqlPreview struct {
	Server string
	Code   string
	Note   string
}

type previewData struct {
	OperatorEmail string
	BuildID       string
	Title         string
	Description   string
	Email         string
	Rows          []previewRow
	SQL           []sqlPreview
	ApplyPath     string
	ApplyToken    string
	ApplyDanger   bool
	BackURL       string
	HideCurrent   bool
	DummyMode     bool
}

type applyErrorData struct {
	OperatorEmail string
	BuildID       string
	Email         string
	Summary       string
	Error         string
	BackURL       string
}

type expectedRoleState struct {
	Server  string `json:"server"`
	Present bool   `json:"present"`
	Role    string `json:"role"`
}

type applyPlan struct {
	Kind      string              `json:"kind"`
	Email     string              `json:"email"`
	Actions   []postgresAction    `json:"actions"`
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

type deleteConfirmationData struct {
	OperatorEmail string
	BuildID       string
	Email         string
	BackURL       string
	DummyMode     bool
}

type addUserData struct {
	OperatorEmail  string
	BuildID        string
	LocalPart      string
	UserDomain     string
	Error          string
	ServerRoles    []serverRole
	AvailableRoles []string
	DummyMode      bool
}

func main() {
	configPath := flag.String("config", defaultConfigPath, "path to the JSON configuration file")
	flag.Parse()
	config, err := loadConfig(*configPath)
	if err != nil {
		log.Fatalf("configuration: %v", err)
	}
	auth, err := newAuth(config.Entra)
	if err != nil {
		log.Fatalf("authentication configuration: %v", err)
	}
	var directory userDirectory
	servers, roles := config.Servers, config.Roles
	if config.DummyServers {
		servers, roles = mockServers(), mockRoles()
		directory = newMockDirectory(config.UserDomain)
	} else {
		live, err := newPostgresDirectory(config.Servers, config.Roles, config.UserDomain)
		if err != nil {
			log.Fatalf("PostgreSQL configuration: %v", err)
		}
		defer live.Close()
		startupContext, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		err = live.Rescan(startupContext)
		cancel()
		if err != nil {
			log.Fatalf("load PostgreSQL users: %v", err)
		}
		users, _ := live.ListUsers(context.Background())
		log.Printf("Loaded %d users from %d PostgreSQL servers", len(users), len(config.Servers))
		directory = live
	}
	server := &http.Server{
		Addr:              ":8000",
		Handler:           newHandlerWithConfig(auth, servers, roles, config.UserDomain, directory, config.DummyServers, *configPath),
		ReadHeaderTimeout: 5 * time.Second,
	}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("Ready: listening on %s", server.Addr)
	log.Fatal(server.Serve(listener))
}

func newHandlerWithDirectory(auth *authService, servers []serverConfig, roles []string, userDomain string, directory userDirectory, dummyMode bool) http.Handler {
	return newHandlerWithConfig(auth, servers, roles, userDomain, directory, dummyMode, "")
}

func newHandlerWithConfig(auth *authService, servers []serverConfig, roles []string, userDomain string, directory userDirectory, dummyMode bool, configPath string) http.Handler {
	application := newApp(servers, roles, userDomain, directory, dummyMode)
	application.auth = auth
	application.configPath = configPath
	mux := http.NewServeMux()
	staticFiles, err := fs.Sub(assets, "static")
	if err != nil {
		panic(err)
	}
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticFiles))))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, "ok\n")
	})
	mux.HandleFunc("GET /auth/login", auth.login)
	mux.HandleFunc("GET /auth/callback", auth.callback)
	mux.HandleFunc("GET /auth/sign-in-failed", func(w http.ResponseWriter, _ *http.Request) {
		render(w, http.StatusOK, "sign-in-failed.html", nil)
	})
	mux.HandleFunc("POST /auth/logout", auth.logout)
	mux.HandleFunc("POST /auth/entra-logout", auth.entraLogout)
	mux.HandleFunc("GET /auth/signed-out", func(w http.ResponseWriter, _ *http.Request) {
		render(w, http.StatusOK, "signed-out.html", nil)
	})
	mux.Handle("GET /", auth.requireLogin(application.withState(http.HandlerFunc(application.dashboard))))
	mux.Handle("GET /users/add", auth.requireLogin(application.withState(http.HandlerFunc(application.addUserPage))))
	mux.Handle("POST /users/add/preview", auth.requireLogin(application.withState(http.HandlerFunc(application.addUserPreview))))
	mux.Handle("POST /users/add/apply", auth.requireLogin(application.withState(http.HandlerFunc(application.addUserApply))))
	mux.Handle("POST /users/rescan", auth.requireLogin(http.HandlerFunc(application.rescanUsers)))
	mux.Handle("POST /roles/preview", auth.requireLogin(application.withState(http.HandlerFunc(application.rolePreview))))
	mux.Handle("POST /roles/apply", auth.requireLogin(application.withState(http.HandlerFunc(application.roleApply))))
	mux.Handle("POST /delete/confirm", auth.requireLogin(application.withState(http.HandlerFunc(application.deleteConfirmation))))
	mux.Handle("POST /delete/preview", auth.requireLogin(application.withState(http.HandlerFunc(application.deletePreview))))
	mux.Handle("POST /delete/apply", auth.requireLogin(application.withState(http.HandlerFunc(application.deleteApply))))
	return mux
}

func (a *app) withState(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.stateMu.RLock()
		defer a.stateMu.RUnlock()
		next.ServeHTTP(w, r)
	})
}

func mockServers() []serverConfig {
	return []serverConfig{{Name: "fakeprod"}, {Name: "fakeqa"}}
}

func mockRoles() []string {
	return []string{"admin", "readwrite", "readonly"}
}

func newMockDirectory(domain string) mockDirectory {
	return mockDirectory{users: []user{
		{Email: "GoodUser@" + domain, Roles: map[string]string{"fakeprod": "admin", "fakeqa": "admin"}},
		{Email: "BadUser@" + domain, Roles: map[string]string{"fakeprod": "readwrite", "fakeqa": "readwrite"}},
		{Email: "randomuser@" + domain, Roles: map[string]string{"fakeprod": "readonly", "fakeqa": "readonly"}},
		{Email: "partial@" + domain, Roles: map[string]string{"fakeprod": "readonly"}},
	}}
}

func newApp(servers []serverConfig, roles []string, userDomain string, directory userDirectory, dummyMode bool) *app {
	return &app{
		serverNames: serverNames(servers), roles: roles, userDomain: userDomain, directory: directory, dummyMode: dummyMode,
	}
}

func (a *app) dashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	users, ok := a.loadUsers(w, r)
	if !ok {
		return
	}
	var selected user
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

func (a *app) rescanUsers(w http.ResponseWriter, r *http.Request) {
	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()
	if err := a.reloadAndRescan(r.Context()); err != nil {
		log.Printf("reload configuration and rescan users: %v", err)
		http.Error(w, "Unable to reload configuration and rescan users", http.StatusServiceUnavailable)
		return
	}
	if session, ok := r.Context().Value(sessionContextKey{}).(sessionData); ok {
		a.setSuccessNotice(w, r, session.ID, "rescan", "")
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *app) reloadAndRescan(ctx context.Context) error {
	if a.configPath == "" {
		a.stateMu.Lock()
		defer a.stateMu.Unlock()
		return a.directory.Rescan(ctx)
	}

	config, err := loadConfig(a.configPath)
	if err != nil {
		return fmt.Errorf("reload configuration: %w", err)
	}
	reloadedAuth, err := newAuth(config.Entra)
	if err != nil {
		return fmt.Errorf("reload authentication configuration: %w", err)
	}
	if reloadedAuth.config != a.auth.config {
		return fmt.Errorf("authentication configuration changed; restart the application to apply it")
	}

	servers, roles := config.Servers, config.Roles
	var nextDirectory userDirectory
	if config.DummyServers {
		servers, roles = mockServers(), mockRoles()
		nextDirectory = newMockDirectory(config.UserDomain)
	} else {
		nextDirectory, err = newPostgresDirectory(servers, roles, config.UserDomain)
		if err != nil {
			return fmt.Errorf("reload PostgreSQL configuration: %w", err)
		}
	}

	a.stateMu.Lock()
	if !config.DummyServers {
		if err := nextDirectory.Rescan(ctx); err != nil {
			a.stateMu.Unlock()
			closeDirectory(nextDirectory)
			return fmt.Errorf("full PostgreSQL rescan: %w", err)
		}
	}
	previousDirectory := a.directory
	a.serverNames = serverNames(servers)
	a.roles = roles
	a.userDomain = config.UserDomain
	a.directory = nextDirectory
	a.dummyMode = config.DummyServers
	a.stateMu.Unlock()

	closeDirectory(previousDirectory)
	return nil
}

func serverNames(servers []serverConfig) []string {
	names := make([]string, 0, len(servers))
	for _, server := range servers {
		names = append(names, server.Name)
	}
	return names
}

func closeDirectory(directory userDirectory) {
	if closer, ok := directory.(interface{ Close() }); ok {
		closer.Close()
	}
}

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
	exists, err := a.auth.userExists(r.Context(), email)
	if err != nil {
		log.Printf("verify Microsoft Entra user: %v", err)
		render(w, http.StatusServiceUnavailable, "add-user.html", a.addUserFormData(r, values[0], "Unable to verify this Microsoft Entra user. Try again, or sign out and sign in again.", r.PostForm))
		return
	}
	if !exists {
		render(w, http.StatusBadRequest, "add-user.html", a.addUserFormData(r, values[0], "No Microsoft Entra user exists with that email address.", r.PostForm))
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
	var actions []postgresAction
	for _, server := range a.serverNames {
		role := selectedRoles[server]
		preview.Rows = append(preview.Rows, previewRow{
			Server: server, Proposed: roleLabel(role),
		})
		if role != "none" {
			action := postgresAction{Server: server, Statements: addUserStatements(email, role)}
			actions = append(actions, action)
			preview.SQL = append(preview.SQL, sqlPreview{Server: server, Code: action.SQL()})
		}
	}
	if !a.dummyMode && !a.setApplyPlan(w, r, &preview, "add", actions, a.expectedStates(user{}), backURL(email), false) {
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
	var actions []postgresAction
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
			statements := changeUserRoleStatements(selected.Email, current, values[0])
			if !present {
				statements = addUserStatements(selected.Email, values[0])
			}
			action := postgresAction{Server: server, Statements: statements}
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
	var actions []postgresAction
	for _, server := range a.serverNames {
		_, exists := selected.Roles[server]
		if exists {
			action := postgresAction{Server: server, Statements: deleteUserStatements(selected.Email)}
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

func (a *app) setApplyPlan(w http.ResponseWriter, r *http.Request, data *previewData, kind string, actions []postgresAction, expected []expectedRoleState, redirect string, danger bool) bool {
	session, ok := r.Context().Value(sessionContextKey{}).(sessionData)
	if !ok || session.ID == "" || len(actions) == 0 {
		http.Error(w, "Unable to prepare PostgreSQL changes", http.StatusInternalServerError)
		return false
	}
	value, err := a.auth.sign(applyPlan{
		Kind: kind, Email: data.Email, Actions: actions, Expected: expected, Redirect: redirect,
		SessionID: session.ID, Expires: time.Now().Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		log.Printf("sign PostgreSQL apply plan: %v", err)
		http.Error(w, "Unable to prepare PostgreSQL changes", http.StatusInternalServerError)
		return false
	}
	if len(value) > 4096 {
		log.Printf("signed PostgreSQL apply plan exceeds 4096 bytes")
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
	session, sessionOK := r.Context().Value(sessionContextKey{}).(sessionData)
	now := time.Now()
	if len(values) != 1 || !a.auth.verify(values[0], &plan) || !sessionOK || plan.SessionID != session.ID ||
		plan.Kind != kind || plan.Email == "" || plan.Expires < now.Unix() || plan.Expires > now.Add(15*time.Minute).Unix() ||
		!safeNext(plan.Redirect) || !a.validApplyPlan(plan) {
		http.Error(w, "Invalid or expired apply request. Review the changes again.", http.StatusBadRequest)
		return
	}
	if err := a.directory.Rescan(r.Context()); err != nil {
		log.Printf("refresh before PostgreSQL apply: %v", err)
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
	writer, ok := a.directory.(userWriter)
	if !ok {
		http.Error(w, "PostgreSQL changes are unavailable", http.StatusServiceUnavailable)
		return
	}
	result, err := writer.Apply(r.Context(), plan.Actions)
	if err != nil {
		log.Printf("apply PostgreSQL %s for %s by %s: applied=%v failed=%q not_attempted=%v refreshed=%t: %v", kind, plan.Email, session.Subject, result.AppliedServers, result.FailedServer, result.NotAttemptedServers, result.Refreshed, err)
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
	log.Printf("Applied PostgreSQL %s for %s on %d server(s) by %s", kind, plan.Email, len(plan.Actions), session.Subject)
	switch kind {
	case "add", "roles":
		a.setSuccessNotice(w, r, session.ID, "apply", plan.Email)
	case "delete":
		a.setSuccessNotice(w, r, session.ID, "apply", "")
	}
	http.Redirect(w, r, plan.Redirect, http.StatusSeeOther)
}

func (a *app) setSuccessNotice(w http.ResponseWriter, r *http.Request, sessionID, kind, email string) {
	expires := time.Now().Add(time.Minute)
	value, err := a.auth.sign(successNotice{Kind: kind, Email: email, SessionID: sessionID, Expires: expires.Unix()})
	if err != nil {
		log.Printf("sign success notice: %v", err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: "puc_success_notice", Value: value, Path: "/", MaxAge: 60, Expires: expires,
		HttpOnly: true, Secure: requestScheme(r) == "https", SameSite: http.SameSiteLaxMode,
	})
}

func (a *app) consumeSuccessNotice(w http.ResponseWriter, r *http.Request, email string) string {
	cookie, err := r.Cookie("puc_success_notice")
	if err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{
		Name: "puc_success_notice", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: requestScheme(r) == "https", SameSite: http.SameSiteLaxMode,
	})
	var notice successNotice
	session, ok := r.Context().Value(sessionContextKey{}).(sessionData)
	if !ok || !a.auth.verify(cookie.Value, &notice) || notice.SessionID != session.ID || notice.Expires < time.Now().Unix() {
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

func applyFailureMessage(result postgresApplyResult) string {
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
	if !managedUserName(plan.Email, a.userDomain) || len(plan.Actions) == 0 || len(plan.Expected) != len(a.serverNames) {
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

func (a *app) expectedStates(candidate user) []expectedRoleState {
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

func matchesExpectedState(users []user, email string, expected []expectedRoleState) bool {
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

func (a *app) readUser(w http.ResponseWriter, r *http.Request) (user, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return user{}, false
	}
	emails := r.PostForm["user"]
	if len(emails) != 1 {
		http.Error(w, "Invalid user", http.StatusBadRequest)
		return user{}, false
	}
	users, ok := a.loadUsers(w, r)
	if !ok {
		return user{}, false
	}
	selected, found := findUser(users, emails[0])
	if !found {
		http.Error(w, "Invalid user", http.StatusBadRequest)
		return user{}, false
	}
	return selected, true
}

func (a *app) readSelection(w http.ResponseWriter, r *http.Request) (user, []string, bool) {
	selected, ok := a.readUser(w, r)
	if !ok {
		return user{}, nil, false
	}

	requested := r.PostForm["servers"]
	if len(requested) == 0 {
		http.Error(w, "Select at least one server", http.StatusBadRequest)
		return user{}, nil, false
	}
	seen := make(map[string]bool, len(requested))
	for _, name := range requested {
		if !a.validServer(name) || seen[name] {
			http.Error(w, "Invalid server", http.StatusBadRequest)
			return user{}, nil, false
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

func (a *app) loadUsers(w http.ResponseWriter, r *http.Request) ([]user, bool) {
	users, err := a.directory.ListUsers(r.Context())
	if err != nil {
		log.Printf("load PostgreSQL users: %v", err)
		http.Error(w, "Unable to load users from PostgreSQL", http.StatusServiceUnavailable)
		return nil, false
	}
	return users, true
}

func findUser(users []user, email string) (user, bool) {
	for _, candidate := range users {
		if candidate.Email == email {
			return candidate, true
		}
	}
	return user{}, false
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

func roleLabel(role string) string {
	if role == "none" {
		return "Disabled"
	}
	return role
}

func (a *app) viewUser(candidate user) userView {
	view := userView{Email: candidate.Email}
	for _, server := range a.serverNames {
		view.Roles = append(view.Roles, serverRole{Name: server, Role: userRole(candidate, server)})
	}
	return view
}

func operatorEmail(r *http.Request) string {
	session, _ := r.Context().Value(sessionContextKey{}).(sessionData)
	return session.OperatorEmail
}

func userRole(candidate user, server string) string {
	if role := candidate.Roles[server]; role != "" {
		return role
	}
	return "none"
}

func backURL(email string) string {
	return "/?user=" + url.QueryEscape(email)
}

func render(w http.ResponseWriter, status int, name string, data any) {
	var output bytes.Buffer
	if err := pages.ExecuteTemplate(&output, name, data); err != nil {
		log.Printf("render %s: %v", name, err)
		http.Error(w, "Unable to render page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = output.WriteTo(w)
}
