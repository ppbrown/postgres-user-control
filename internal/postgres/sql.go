package postgres

import (
	"fmt"
	"strings"
)

// Action is the SQL to run on one server, in a single transaction.
type Action struct {
	Server     string   `json:"server"`
	Statements []string `json:"statements"`
}

// SQL returns the statements as one newline-separated script, for display.
func (a Action) SQL() string {
	return strings.Join(a.Statements, "\n")
}

// AddUserStatements creates a login role that logs all statements and grants it role.
func AddUserStatements(email, role string) []string {
	user := quoteIdentifier(email)
	return []string{
		fmt.Sprintf("CREATE ROLE %s LOGIN;", user),
		fmt.Sprintf("ALTER ROLE %s SET log_statement = 'all';", user),
		fmt.Sprintf("GRANT %s TO %s;", quoteIdentifier(role), user),
	}
}

// ChangeUserRoleStatements revokes current and grants proposed. "none" on
// either side means no role.
func ChangeUserRoleStatements(email, current, proposed string) []string {
	user := quoteIdentifier(email)
	statements := make([]string, 0, 2)
	if current != "none" {
		statements = append(statements, fmt.Sprintf("REVOKE %s FROM %s;", quoteIdentifier(current), user))
	}
	if proposed != "none" {
		statements = append(statements, fmt.Sprintf("GRANT %s TO %s;", quoteIdentifier(proposed), user))
	}
	return statements
}

// DeleteUserStatements drops the login role.
func DeleteUserStatements(email string) []string {
	return []string{fmt.Sprintf("DROP ROLE %s;", quoteIdentifier(email))}
}

func quoteIdentifier(identifier string) string {
	return `"` + strings.ReplaceAll(identifier, `"`, `""`) + `"`
}
