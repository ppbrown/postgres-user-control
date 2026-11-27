package postgres

import (
	"strings"
	"testing"
)

func TestManagedUserNames(t *testing.T) {
	for _, test := range []struct {
		name string
		want bool
	}{
		{"someone@your.org", true},
		{"Someone@Your.Org", true},
		{"@your.org", false},
		{"someone@other.com", false},
		{"someone@your.org.evil", false},
		{"someone@@your.org", false},
	} {
		if got := ManagedUserName(test.name, "your.org"); got != test.want {
			t.Errorf("ManagedUserName(%q) = %t, want %t", test.name, got, test.want)
		}
	}
}

func TestHighestConfiguredRoleWins(t *testing.T) {
	priority := map[string]int{"admin": 0, "readwrite": 1, "readonly": 2}
	current := "none"
	for _, role := range []string{"readonly", "unrelated", "admin", "readwrite"} {
		current = highestRole(current, databaseRole{canLogin: true, group: role}, priority)
	}
	if current != "admin" {
		t.Errorf("highest role = %q, want admin", current)
	}
	if got := highestRole("none", databaseRole{canLogin: false, group: "admin"}, priority); got != "none" {
		t.Errorf("non-login account role = %q, want none", got)
	}
}

func TestActionSQLQuotesIdentifiers(t *testing.T) {
	sql := func(statements []string) string { return strings.Join(statements, "\n") }
	if got, want := sql(AddUserStatements(`person"one@your.org`, `read"only`)), "CREATE ROLE \"person\"\"one@your.org\" LOGIN;\nALTER ROLE \"person\"\"one@your.org\" SET log_statement = 'all';\nGRANT \"read\"\"only\" TO \"person\"\"one@your.org\";"; got != want {
		t.Errorf("add user SQL = %q, want %q", got, want)
	}
	if got, want := sql(ChangeUserRoleStatements("person@your.org", "admin", "none")), `REVOKE "admin" FROM "person@your.org";`; got != want {
		t.Errorf("disable user SQL = %q, want %q", got, want)
	}
	if got, want := sql(DeleteUserStatements(`person"one@your.org`)), `DROP ROLE "person""one@your.org";`; got != want {
		t.Errorf("delete user SQL = %q, want %q", got, want)
	}
	if got := (Action{Statements: []string{"A;", "B;"}}).SQL(); got != "A;\nB;" {
		t.Errorf("Action.SQL = %q", got)
	}
}
