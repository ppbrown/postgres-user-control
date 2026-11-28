// Package postgres reads and changes the human login roles on a set of
// PostgreSQL servers. Users are login roles named <name>@<user domain>.
package postgres

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// User is a managed account and its role on each server where it exists.
// "none" means the account exists there without a configured role.
type User struct {
	Email string
	Roles map[string]string
}

// ManagedUserName reports whether a role name is a user in userDomain.
func ManagedUserName(name, userDomain string) bool {
	local, domain, found := strings.Cut(name, "@")
	return found && local != "" && strings.EqualFold(domain, userDomain)
}

func sortedUsers(users map[string]*User) []User {
	result := make([]User, 0, len(users))
	for _, candidate := range users {
		result = append(result, *candidate)
	}
	sort.Slice(result, func(i, j int) bool {
		return strings.ToLower(result[i].Email) < strings.ToLower(result[j].Email)
	})
	return result
}

const usersQuery = `
SELECT account.rolname, account.rolcanlogin, COALESCE(granted.rolname, '')
FROM pg_roles AS account
LEFT JOIN pg_roles AS granted
  ON granted.rolname::text = ANY($1::text[])
  AND pg_has_role(account.oid, granted.oid, 'MEMBER')
WHERE lower(right(account.rolname::text, length($2::text) + 1)) = '@' || $2::text
ORDER BY account.rolname`

const existingRolesQuery = `SELECT rolname::text FROM pg_roles WHERE rolname::text = ANY($1::text[])`

// ServerConfig is one entry of the "servers" configuration array.
type ServerConfig struct {
	Name           string `json:"name"`
	Hostname       string `json:"hostname"`
	Port           uint16 `json:"port"`
	Database       string `json:"database"`
	ConnectionUser string `json:"connection_user"`
	Password       string `json:"password"`
}

// ApplyResult reports how far a multi-server apply got.
type ApplyResult struct {
	AppliedServers      []string
	FailedServer        string
	NotAttemptedServers []string
	OutcomeUncertain    bool // the failed server's commit returned an error
	Refreshed           bool // the in-memory users were rescanned afterwards
}

type server struct {
	name string
	pool *pgxpool.Pool
}

type databaseRole struct {
	name     string
	canLogin bool
	group    string
}

// Users is the live set of managed users across the configured servers.
// It serves reads from memory; Rescan reloads it from PostgreSQL.
type Users struct {
	servers  []server
	roles    []string
	domain   string
	priority map[string]int
	scanMu   sync.Mutex
	mu       sync.RWMutex
	users    []User
	missing  map[string][]string // server name -> configured roles absent there
}

// NewUsers creates connection pools for the servers. It does not connect
// or scan until Rescan is called. roles are ordered from highest to lowest.
func NewUsers(servers []ServerConfig, roles []string, domain string) (*Users, error) {
	pg := &Users{roles: roles, domain: domain, priority: make(map[string]int, len(roles))}
	for index, role := range roles {
		pg.priority[role] = index
	}
	for _, config := range servers {
		port := config.Port
		if port == 0 {
			port = 5432
		}
		database := config.Database
		if database == "" {
			database = "postgres"
		}
		address := url.URL{
			Scheme: "postgres",
			User:   url.UserPassword(config.ConnectionUser, config.Password),
			Host:   net.JoinHostPort(config.Hostname, strconv.Itoa(int(port))),
			Path:   "/" + database,
		}
		options := url.Values{"sslmode": {"require"}, "sslrootcert": {""}}
		address.RawQuery = options.Encode()
		poolConfig, err := pgxpool.ParseConfig(address.String())
		if err != nil {
			pg.Close()
			return nil, fmt.Errorf("server %q: invalid PostgreSQL connection settings", config.Name)
		}
		poolConfig.MaxConns = 2
		poolConfig.ConnConfig.ConnectTimeout = 5 * time.Second
		pool, err := pgxpool.NewWithConfig(context.Background(), poolConfig)
		if err != nil {
			pg.Close()
			return nil, fmt.Errorf("server %q: create PostgreSQL pool: %w", config.Name, err)
		}
		pg.servers = append(pg.servers, server{name: config.Name, pool: pool})
	}
	return pg, nil
}

// Close closes all connection pools.
func (d *Users) Close() {
	for _, server := range d.servers {
		server.pool.Close()
	}
}

// ListUsers returns the users from the last scan.
func (d *Users) ListUsers(context.Context) ([]User, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.users, nil
}

// MissingRoles returns, for each server lacking any, the configured roles
// that did not exist there at the last scan, in configured order.
func (d *Users) MissingRoles() map[string][]string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	result := make(map[string][]string, len(d.missing))
	for name, roles := range d.missing {
		result[name] = append([]string(nil), roles...)
	}
	return result
}

// Rescan reloads all users from every server, replacing the in-memory users only if
// every server succeeds.
func (d *Users) Rescan(ctx context.Context) error {
	d.scanMu.Lock()
	defer d.scanMu.Unlock()
	users, missing, err := d.scanUsers(ctx)
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.users = users
	d.missing = missing
	d.mu.Unlock()
	return nil
}

// Apply runs each action in its own transaction, in order, stopping at the
// first failure. Servers that were changed are rescanned afterwards.
func (d *Users) Apply(ctx context.Context, actions []Action) (ApplyResult, error) {
	result := ApplyResult{}
	if len(actions) == 0 {
		return result, fmt.Errorf("no PostgreSQL actions supplied")
	}

	d.scanMu.Lock()
	defer d.scanMu.Unlock()
	applyContext, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	var applyErr error
	for index, action := range actions {
		server, found := d.server(action.Server)
		if !found {
			result.FailedServer = action.Server
			result.NotAttemptedServers = actionServerNames(actions[index+1:])
			applyErr = fmt.Errorf("server %q is not configured", action.Server)
			break
		}
		if len(action.Statements) == 0 {
			result.FailedServer = action.Server
			result.NotAttemptedServers = actionServerNames(actions[index+1:])
			applyErr = fmt.Errorf("server %q has no SQL statements", action.Server)
			break
		}
		uncertain, err := execute(applyContext, server, action)
		if err != nil {
			result.FailedServer = action.Server
			result.NotAttemptedServers = actionServerNames(actions[index+1:])
			result.OutcomeUncertain = uncertain
			applyErr = err
			break
		}
		result.AppliedServers = append(result.AppliedServers, action.Server)
	}

	refreshContext, cancelRefresh := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelRefresh()
	refreshErr := d.refreshAppliedState(refreshContext, result)
	if refreshErr == nil {
		result.Refreshed = true
	}
	if applyErr != nil {
		if refreshErr != nil {
			return result, fmt.Errorf("%v; refresh after apply failure: %w", applyErr, refreshErr)
		}
		return result, applyErr
	}
	if refreshErr != nil {
		return result, fmt.Errorf("refresh after apply: %w", refreshErr)
	}
	return result, nil
}

func actionServerNames(actions []Action) []string {
	names := make([]string, 0, len(actions))
	for _, action := range actions {
		names = append(names, action.Server)
	}
	return names
}

func (d *Users) refreshAppliedState(ctx context.Context, result ApplyResult) error {
	serverNames := append([]string(nil), result.AppliedServers...)
	if result.OutcomeUncertain && result.FailedServer != "" {
		serverNames = append(serverNames, result.FailedServer)
	}
	var failures []string
	for _, name := range serverNames {
		server, found := d.server(name)
		if !found {
			failures = append(failures, fmt.Sprintf("server %q is not configured", name))
			continue
		}
		users, missing, err := d.scanServer(ctx, server)
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		d.replaceServerUsers(name, users, missing)
	}
	if len(failures) > 0 {
		return fmt.Errorf("%s", strings.Join(failures, "; "))
	}
	return nil
}

func (d *Users) replaceServerUsers(serverName string, serverUsers []User, missing []string) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.missing == nil {
		d.missing = make(map[string][]string)
	}
	delete(d.missing, serverName)
	if len(missing) > 0 {
		d.missing[serverName] = missing
	}

	users := make(map[string]*User, len(d.users)+len(serverUsers))
	for _, existing := range d.users {
		roles := make(map[string]string, len(existing.Roles))
		for name, role := range existing.Roles {
			if name != serverName {
				roles[name] = role
			}
		}
		if len(roles) > 0 {
			candidate := User{Email: existing.Email, Roles: roles}
			users[strings.ToLower(existing.Email)] = &candidate
		}
	}
	for _, scanned := range serverUsers {
		key := strings.ToLower(scanned.Email)
		candidate, exists := users[key]
		if !exists {
			candidate = &User{Email: scanned.Email, Roles: make(map[string]string)}
			users[key] = candidate
		}
		candidate.Roles[serverName] = scanned.Roles[serverName]
	}
	d.users = sortedUsers(users)
}

func (d *Users) server(name string) (server, bool) {
	for _, server := range d.servers {
		if server.name == name {
			return server, true
		}
	}
	return server{}, false
}

func execute(ctx context.Context, server server, action Action) (bool, error) {
	transaction, err := server.pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("server %q: begin transaction: %w", server.name, err)
	}
	defer func() {
		rollbackContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = transaction.Rollback(rollbackContext)
	}()
	for index, statement := range action.Statements {
		if _, err := transaction.Exec(ctx, statement); err != nil {
			return false, fmt.Errorf("server %q: execute statement %d: %w", server.name, index+1, err)
		}
	}
	if err := transaction.Commit(ctx); err != nil {
		return true, fmt.Errorf("server %q: commit transaction outcome is uncertain: %w", server.name, err)
	}
	return false, nil
}

func (d *Users) scanUsers(ctx context.Context) ([]User, map[string][]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	users := make(map[string]*User)
	missing := make(map[string][]string)
	for _, server := range d.servers {
		serverUsers, serverMissing, err := d.scanServer(ctx, server)
		if err != nil {
			return nil, nil, err
		}
		if len(serverMissing) > 0 {
			missing[server.name] = serverMissing
		}
		for _, scanned := range serverUsers {
			key := strings.ToLower(scanned.Email)
			candidate, exists := users[key]
			if !exists {
				candidate = &User{Email: scanned.Email, Roles: make(map[string]string)}
				users[key] = candidate
			}
			candidate.Roles[server.name] = scanned.Roles[server.name]
		}
	}
	return sortedUsers(users), missing, nil
}

// scanServer loads one server's users and the configured roles missing there.
func (d *Users) scanServer(ctx context.Context, server server) ([]User, []string, error) {
	users, err := d.scanServerUsers(ctx, server)
	if err != nil {
		return nil, nil, err
	}
	missing, err := d.scanMissingRoles(ctx, server)
	if err != nil {
		return nil, nil, err
	}
	return users, missing, nil
}

func (d *Users) scanMissingRoles(ctx context.Context, server server) ([]string, error) {
	rows, err := server.pool.Query(ctx, existingRolesQuery, d.roles)
	if err != nil {
		return nil, fmt.Errorf("server %q: query configured roles: %w", server.name, err)
	}
	defer rows.Close()
	existing := make(map[string]bool, len(d.roles))
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("server %q: read configured roles: %w", server.name, err)
		}
		existing[name] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("server %q: query configured roles: %w", server.name, err)
	}
	var missing []string
	for _, role := range d.roles {
		if !existing[role] {
			missing = append(missing, role)
		}
	}
	return missing, nil
}

func (d *Users) scanServerUsers(ctx context.Context, server server) ([]User, error) {
	users := make(map[string]*User)
	rows, err := server.pool.Query(ctx, usersQuery, d.roles, d.domain)
	if err != nil {
		return nil, fmt.Errorf("server %q: query roles: %w", server.name, err)
	}
	defer rows.Close()
	for rows.Next() {
		var entry databaseRole
		if err := rows.Scan(&entry.name, &entry.canLogin, &entry.group); err != nil {
			return nil, fmt.Errorf("server %q: read roles: %w", server.name, err)
		}
		if !ManagedUserName(entry.name, d.domain) {
			continue
		}
		key := strings.ToLower(entry.name)
		candidate, exists := users[key]
		if !exists {
			candidate = &User{Email: entry.name, Roles: map[string]string{server.name: "none"}}
			users[key] = candidate
		}
		candidate.Roles[server.name] = highestRole(candidate.Roles[server.name], entry, d.priority)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("server %q: query roles: %w", server.name, err)
	}
	return sortedUsers(users), nil
}

// highestRole keeps whichever of current and entry's role ranks higher.
// Roles of accounts that cannot log in are ignored.
func highestRole(current string, entry databaseRole, priority map[string]int) string {
	index, matched := priority[entry.group]
	if !entry.canLogin || !matched {
		return current
	}
	if current != "none" && priority[current] <= index {
		return current
	}
	return entry.group
}
