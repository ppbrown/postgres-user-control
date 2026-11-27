// Package postgres reads and changes the human login roles on a set of
// PostgreSQL servers. Users are login roles named <name>@<user domain>.
package postgres

import (
	"sort"
	"strings"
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
