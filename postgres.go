package main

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

const postgresUsersQuery = `
SELECT account.rolname, account.rolcanlogin, COALESCE(granted.rolname, '')
FROM pg_roles AS account
LEFT JOIN pg_roles AS granted
  ON granted.rolname::text = ANY($1::text[])
  AND pg_has_role(account.oid, granted.oid, 'MEMBER')
WHERE lower(right(account.rolname::text, length($2::text) + 1)) = '@' || $2::text
ORDER BY account.rolname`

type postgresServer struct {
	name string
	pool *pgxpool.Pool
}

type postgresAction struct {
	Server     string   `json:"server"`
	Statements []string `json:"statements"`
}

type postgresApplyResult struct {
	AppliedServers      []string
	FailedServer        string
	NotAttemptedServers []string
	OutcomeUncertain    bool
	Refreshed           bool
}

type postgresDirectory struct {
	servers  []postgresServer
	roles    []string
	domain   string
	priority map[string]int
	scanMu   sync.Mutex
	mu       sync.RWMutex
	users    []user
}

type databaseRole struct {
	name     string
	canLogin bool
	group    string
}

func newPostgresDirectory(servers []serverConfig, roles []string, domain string) (*postgresDirectory, error) {
	directory := &postgresDirectory{roles: roles, domain: domain, priority: make(map[string]int, len(roles))}
	for index, role := range roles {
		directory.priority[role] = index
	}
	for _, server := range servers {
		port := server.Port
		if port == 0 {
			port = 5432
		}
		database := server.Database
		if database == "" {
			database = "postgres"
		}
		address := url.URL{
			Scheme: "postgres",
			User:   url.UserPassword(server.ConnectionUser, server.Password),
			Host:   net.JoinHostPort(server.Hostname, strconv.Itoa(int(port))),
			Path:   "/" + database,
		}
		options := url.Values{"sslmode": {"require"}, "sslrootcert": {""}}
		address.RawQuery = options.Encode()
		poolConfig, err := pgxpool.ParseConfig(address.String())
		if err != nil {
			directory.Close()
			return nil, fmt.Errorf("server %q: invalid PostgreSQL connection settings", server.Name)
		}
		poolConfig.MaxConns = 2
		poolConfig.ConnConfig.ConnectTimeout = 5 * time.Second
		pool, err := pgxpool.NewWithConfig(context.Background(), poolConfig)
		if err != nil {
			directory.Close()
			return nil, fmt.Errorf("server %q: create PostgreSQL pool: %w", server.Name, err)
		}
		directory.servers = append(directory.servers, postgresServer{name: server.Name, pool: pool})
	}
	return directory, nil
}

func (d *postgresDirectory) Close() {
	for _, server := range d.servers {
		server.pool.Close()
	}
}

func (d *postgresDirectory) ListUsers(context.Context) ([]user, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.users, nil
}

func (d *postgresDirectory) Rescan(ctx context.Context) error {
	d.scanMu.Lock()
	defer d.scanMu.Unlock()
	users, err := d.scanUsers(ctx)
	if err != nil {
		return err
	}
	d.replaceUsers(users)
	return nil
}

func (d *postgresDirectory) Apply(ctx context.Context, actions []postgresAction) (postgresApplyResult, error) {
	result := postgresApplyResult{}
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
		uncertain, err := executePostgresAction(applyContext, server, action)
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

func actionServerNames(actions []postgresAction) []string {
	names := make([]string, 0, len(actions))
	for _, action := range actions {
		names = append(names, action.Server)
	}
	return names
}

func (d *postgresDirectory) refreshAppliedState(ctx context.Context, result postgresApplyResult) error {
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
		users, err := d.scanServerUsers(ctx, server)
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		d.replaceServerUsers(name, users)
	}
	if len(failures) > 0 {
		return fmt.Errorf("%s", strings.Join(failures, "; "))
	}
	return nil
}

func (d *postgresDirectory) replaceUsers(users []user) {
	d.mu.Lock()
	d.users = users
	d.mu.Unlock()
}

func (d *postgresDirectory) replaceServerUsers(serverName string, serverUsers []user) {
	d.mu.Lock()
	defer d.mu.Unlock()

	users := make(map[string]*user, len(d.users)+len(serverUsers))
	for _, existing := range d.users {
		roles := make(map[string]string, len(existing.Roles))
		for name, role := range existing.Roles {
			if name != serverName {
				roles[name] = role
			}
		}
		if len(roles) > 0 {
			candidate := user{Email: existing.Email, Roles: roles}
			users[strings.ToLower(existing.Email)] = &candidate
		}
	}
	for _, scanned := range serverUsers {
		key := strings.ToLower(scanned.Email)
		candidate, exists := users[key]
		if !exists {
			candidate = &user{Email: scanned.Email, Roles: make(map[string]string)}
			users[key] = candidate
		}
		candidate.Roles[serverName] = scanned.Roles[serverName]
	}
	d.users = sortedUsers(users)
}

func (d *postgresDirectory) server(name string) (postgresServer, bool) {
	for _, server := range d.servers {
		if server.name == name {
			return server, true
		}
	}
	return postgresServer{}, false
}

func executePostgresAction(ctx context.Context, server postgresServer, action postgresAction) (bool, error) {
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

func (d *postgresDirectory) scanUsers(ctx context.Context) ([]user, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	users := make(map[string]*user)
	for _, server := range d.servers {
		serverUsers, err := d.scanServerUsers(ctx, server)
		if err != nil {
			return nil, err
		}
		for _, scanned := range serverUsers {
			key := strings.ToLower(scanned.Email)
			candidate, exists := users[key]
			if !exists {
				candidate = &user{Email: scanned.Email, Roles: make(map[string]string)}
				users[key] = candidate
			}
			candidate.Roles[server.name] = scanned.Roles[server.name]
		}
	}
	return sortedUsers(users), nil
}

func (d *postgresDirectory) scanServerUsers(ctx context.Context, server postgresServer) ([]user, error) {
	users := make(map[string]*user)
	rows, err := server.pool.Query(ctx, postgresUsersQuery, d.roles, d.domain)
	if err != nil {
		return nil, fmt.Errorf("server %q: query roles: %w", server.name, err)
	}
	defer rows.Close()
	for rows.Next() {
		var entry databaseRole
		if err := rows.Scan(&entry.name, &entry.canLogin, &entry.group); err != nil {
			return nil, fmt.Errorf("server %q: read roles: %w", server.name, err)
		}
		if !managedUserName(entry.name, d.domain) {
			continue
		}
		key := strings.ToLower(entry.name)
		candidate, exists := users[key]
		if !exists {
			candidate = &user{Email: entry.name, Roles: map[string]string{server.name: "none"}}
			users[key] = candidate
		}
		candidate.Roles[server.name] = highestRole(candidate.Roles[server.name], entry, d.priority)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("server %q: query roles: %w", server.name, err)
	}
	return sortedUsers(users), nil
}

func sortedUsers(users map[string]*user) []user {
	result := make([]user, 0, len(users))
	for _, candidate := range users {
		result = append(result, *candidate)
	}
	sort.Slice(result, func(i, j int) bool {
		return strings.ToLower(result[i].Email) < strings.ToLower(result[j].Email)
	})
	return result
}

func managedUserName(name, userDomain string) bool {
	local, domain, found := strings.Cut(name, "@")
	return found && local != "" && strings.EqualFold(domain, userDomain)
}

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

func addUserSQL(email, role string) string {
	return strings.Join(addUserStatements(email, role), "\n")
}

func addUserStatements(email, role string) []string {
	user := quotePostgresIdentifier(email)
	return []string{
		fmt.Sprintf("CREATE ROLE %s LOGIN;", user),
		fmt.Sprintf("ALTER ROLE %s SET log_statement = 'all';", user),
		fmt.Sprintf("GRANT %s TO %s;", quotePostgresIdentifier(role), user),
	}
}

func changeUserRoleSQL(email, current, proposed string) string {
	return strings.Join(changeUserRoleStatements(email, current, proposed), "\n")
}

func changeUserRoleStatements(email, current, proposed string) []string {
	user := quotePostgresIdentifier(email)
	statements := make([]string, 0, 2)
	if current != "none" {
		statements = append(statements, fmt.Sprintf("REVOKE %s FROM %s;", quotePostgresIdentifier(current), user))
	}
	if proposed != "none" {
		statements = append(statements, fmt.Sprintf("GRANT %s TO %s;", quotePostgresIdentifier(proposed), user))
	}
	return statements
}

func deleteUserSQL(email string) string {
	return strings.Join(deleteUserStatements(email), "\n")
}

func deleteUserStatements(email string) []string {
	return []string{fmt.Sprintf("DROP ROLE %s;", quotePostgresIdentifier(email))}
}

func (a postgresAction) SQL() string {
	return strings.Join(a.Statements, "\n")
}

func quotePostgresIdentifier(identifier string) string {
	return `"` + strings.ReplaceAll(identifier, `"`, `""`) + `"`
}
