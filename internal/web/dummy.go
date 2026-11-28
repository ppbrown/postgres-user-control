package web

import (
	"context"

	"bolthole.com/postgres-user-control/internal/postgres"
)

// Dummy mode (dummy_servers: true) serves fixed servers, roles, and users and
// never connects to PostgreSQL. Changes can be previewed but not applied.

func dummyServerNames() []string {
	return []string{"fakeprod", "fakeqa"}
}

func dummyRoles() []string {
	return []string{"admin", "readwrite", "readonly"}
}

type dummyDirectory struct {
	users []postgres.User
}

func newDummyDirectory(domain string) dummyDirectory {
	return dummyDirectory{users: []postgres.User{
		{Email: "GoodUser@" + domain, Roles: map[string]string{"fakeprod": "admin", "fakeqa": "admin"}},
		{Email: "BadUser@" + domain, Roles: map[string]string{"fakeprod": "readwrite", "fakeqa": "readwrite"}},
		{Email: "randomuser@" + domain, Roles: map[string]string{"fakeprod": "readonly", "fakeqa": "readonly"}},
		{Email: "partial@" + domain, Roles: map[string]string{"fakeprod": "readonly"}},
	}}
}

func (d dummyDirectory) ListUsers(context.Context) ([]postgres.User, error) { return d.users, nil }

func (d dummyDirectory) Rescan(context.Context) error { return nil }

// MissingRoles reports a gap so Create standard roles stays active in dummy
// mode and its page can be previewed.
func (d dummyDirectory) MissingRoles() map[string][]string {
	return map[string][]string{"fakeqa": {"readonly"}}
}
