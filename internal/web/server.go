// Package web is the HTTP front end: the dashboard, the add, role-change, and
// delete review pages, and applying reviewed changes to PostgreSQL.
package web

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"bolthole.com/postgres-user-control/internal/auth"
	"bolthole.com/postgres-user-control/internal/config"
	"bolthole.com/postgres-user-control/internal/postgres"
)

// PGUsers is the managed PostgreSQL users across the configured servers:
// reading them, and applying reviewed changes to them.
type PGUsers interface {
	// ListUsers returns the users from the last scan.
	ListUsers(context.Context) ([]postgres.User, error)
	// Rescan reloads the users from every server.
	Rescan(context.Context) error
	// MissingRoles returns the configured roles absent from each server,
	// keyed by server name; empty means every role exists everywhere.
	MissingRoles() map[string][]string
	// Apply runs reviewed actions on the servers.
	Apply(context.Context, []postgres.Action) (postgres.ApplyResult, error)
	// Close releases database connections.
	Close()
}

// Options configures New.
type Options struct {
	Auth   *auth.Service
	Config config.Config
	// ConfigPath, when set, is reread by Rescan Users so server and role
	// changes take effect without a restart.
	ConfigPath string
}

// Server is the app's http.Handler.
type Server struct {
	app     *app
	handler http.Handler
}

// New builds the PostgreSQL users from the configuration and, outside dummy
// mode, loads users from every server before returning.
func New(ctx context.Context, options Options) (*Server, error) {
	current, err := openState(options.Config)
	if err != nil {
		return nil, fmt.Errorf("PostgreSQL configuration: %w", err)
	}
	if !options.Config.DummyServers {
		scanContext, cancel := context.WithTimeout(ctx, 15*time.Second)
		err := current.pgUsers.Rescan(scanContext)
		cancel()
		if err != nil {
			current.pgUsers.Close()
			return nil, fmt.Errorf("load PostgreSQL users: %w", err)
		}
		users, _ := current.pgUsers.ListUsers(ctx)
		slog.Info("loaded PostgreSQL users", "users", len(users), "servers", len(current.serverNames))
	}
	a := &app{state: current, auth: options.Auth, config: options.Config, configPath: options.ConfigPath}
	a.healthy.Store(true) // the initial scan passed
	return newServer(a), nil
}

func newServer(a *app) *Server {
	return &Server{app: a, handler: a.routes()}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

// Close releases the database connections.
func (s *Server) Close() {
	s.app.stateMu.Lock()
	defer s.app.stateMu.Unlock()
	s.app.pgUsers.Close()
}

// state is everything that Rescan Users can replace.
type state struct {
	serverNames []string
	roles       []string
	userDomain  string
	pgUsers     PGUsers
	dummyMode   bool
}

type app struct {
	state
	auth       *auth.Service
	config     config.Config
	configPath string
	reloadMu   sync.Mutex
	stateMu    sync.RWMutex
	// healthy is what /healthz reports: false until New's initial scan
	// passes, then whether the most recent full rescan succeeded.
	healthy atomic.Bool
}

func openState(c config.Config) (state, error) {
	if c.DummyServers {
		return state{
			serverNames: dummyServerNames(), roles: dummyRoles(), userDomain: c.UserDomain,
			pgUsers: newDummyPGUsers(c.UserDomain), dummyMode: true,
		}, nil
	}
	pgUsers, err := postgres.NewUsers(c.Servers, c.Roles, c.UserDomain)
	if err != nil {
		return state{}, err
	}
	names := make([]string, 0, len(c.Servers))
	for _, server := range c.Servers {
		names = append(names, server.Name)
	}
	return state{serverNames: names, roles: c.Roles, userDomain: c.UserDomain, pgUsers: pgUsers}, nil
}

func (a *app) routes() http.Handler {
	mux := http.NewServeMux()
	staticFiles, err := fs.Sub(assets, "static")
	if err != nil {
		panic(err)
	}
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticFiles))))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if !a.healthy.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprint(w, "unhealthy: the last PostgreSQL scan did not succeed\n")
			return
		}
		fmt.Fprint(w, "ok\n")
	})

	a.auth.Register(mux)
	mux.HandleFunc("GET "+auth.SignInFailedPath, func(w http.ResponseWriter, _ *http.Request) {
		render(w, http.StatusOK, "sign-in-failed.html", signInFailedData{
			ProviderName: a.auth.ProviderName(), HasSignOut: a.auth.HasProviderSignOut(),
		})
	})
	mux.HandleFunc("GET "+auth.SignedOutPath, func(w http.ResponseWriter, _ *http.Request) {
		render(w, http.StatusOK, "signed-out.html", nil)
	})

	protected := func(handler http.HandlerFunc) http.Handler {
		return a.auth.RequireLogin(a.withState(handler))
	}
	mux.Handle("GET /", protected(a.dashboard))
	mux.Handle("GET /users/add", protected(a.addUserPage))
	mux.Handle("POST /users/add/preview", protected(a.addUserPreview))
	mux.Handle("POST /users/add/apply", protected(a.addUserApply))
	mux.Handle("POST /users/rescan", a.auth.RequireLogin(http.HandlerFunc(a.rescanUsers)))
	mux.Handle("POST /roles/preview", protected(a.rolePreview))
	mux.Handle("POST /roles/apply", protected(a.roleApply))
	mux.Handle("POST /delete/confirm", protected(a.deleteConfirmation))
	mux.Handle("POST /delete/preview", protected(a.deletePreview))
	mux.Handle("POST /delete/apply", protected(a.deleteApply))
	mux.Handle("GET /standard-roles", protected(a.standardRolesPage))
	mux.Handle("POST /standard-roles/apply", protected(a.standardRolesApply))
	var handler http.Handler = mux
	if a.config.ProxyIP != "" || a.config.MonitorIP != "" {
		handler = onlyFromAllowedIPs(net.ParseIP(a.config.ProxyIP), net.ParseIP(a.config.MonitorIP), handler)
	}
	return securityHeaders(handler)
}

// onlyFromAllowedIPs rejects requests whose direct peer is not allowed:
// /healthz is limited to monitorIP, and every other path to proxyIP. A nil
// IP leaves its paths open to any address.
func onlyFromAllowedIPs(proxyIP, monitorIP net.IP, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowed, setting := proxyIP, "proxy_ip"
		if r.URL.Path == "/healthz" {
			allowed, setting = monitorIP, "monitor_ip"
		}
		if allowed != nil {
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if remote := net.ParseIP(host); err != nil || remote == nil || !remote.Equal(allowed) {
				slog.Warn("rejected request not from "+setting, "remote", r.RemoteAddr, "path", r.URL.Path)
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// contentSecurityPolicy allows only the app's own scripts, styles, and
// requests, plus the favicon, and forbids framing. form-action is left
// open because the provider sign-out form redirects to the provider.
const contentSecurityPolicy = "default-src 'self'; img-src 'self' https://bolthole.com; " +
	"object-src 'none'; base-uri 'none'; frame-ancestors 'none'"

// securityHeaders sets the browser security headers on every response.
// HSTS is sent only on HTTPS requests.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		header.Set("Content-Security-Policy", contentSecurityPolicy)
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("X-Frame-Options", "DENY")
		if auth.IsSecure(r) {
			header.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// withState holds the state read lock for the request, so Rescan Users cannot
// swap the PostgreSQL users mid-request.
func (a *app) withState(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.stateMu.RLock()
		defer a.stateMu.RUnlock()
		next.ServeHTTP(w, r)
	})
}

func (a *app) rescanUsers(w http.ResponseWriter, r *http.Request) {
	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()
	err := a.reloadAndRescan(r.Context())
	a.healthy.Store(err == nil)
	if err != nil {
		slog.Error("reload configuration and rescan users", "err", err)
		http.Error(w, "Unable to reload configuration and rescan users", http.StatusServiceUnavailable)
		return
	}
	if session, ok := auth.SessionFrom(r.Context()); ok {
		a.setSuccessNotice(w, r, session.ID, "rescan", "")
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// reloadAndRescan rereads the configuration (when a path is set), builds and
// fully scans new PostgreSQL users, and only then replaces the active state. Any
// failure leaves the previous state in place.
func (a *app) reloadAndRescan(ctx context.Context) error {
	if a.configPath == "" {
		a.stateMu.Lock()
		defer a.stateMu.Unlock()
		return a.pgUsers.Rescan(ctx)
	}

	next, err := config.Load(a.configPath)
	if err != nil {
		return fmt.Errorf("reload configuration: %w", err)
	}
	if !config.SameAuth(a.config, next) {
		return fmt.Errorf("authentication configuration changed; restart the application to apply it")
	}
	nextState, err := openState(next)
	if err != nil {
		return fmt.Errorf("reload PostgreSQL configuration: %w", err)
	}

	a.stateMu.Lock()
	if !next.DummyServers {
		if err := nextState.pgUsers.Rescan(ctx); err != nil {
			a.stateMu.Unlock()
			nextState.pgUsers.Close()
			return fmt.Errorf("full PostgreSQL rescan: %w", err)
		}
	}
	previous := a.pgUsers
	a.state = nextState
	a.config = next
	a.stateMu.Unlock()

	previous.Close()
	return nil
}
