package web

import (
	"context"
	"errors"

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

type dummyPGUsers struct {
	users []postgres.User
}

func newDummyPGUsers(domain string) dummyPGUsers {
	return dummyPGUsers{users: []postgres.User{
		{Email: "GoodUser@" + domain, Roles: map[string]string{"fakeprod": "admin", "fakeqa": "admin"}},
		{Email: "BadUser@" + domain, Roles: map[string]string{"fakeprod": "readwrite", "fakeqa": "readwrite"}},
		{Email: "randomuser@" + domain, Roles: map[string]string{"fakeprod": "readonly", "fakeqa": "readonly"}},
		{Email: "partial@" + domain, Roles: map[string]string{"fakeprod": "readonly"}},
	}}
}

func (d dummyPGUsers) ListUsers(context.Context) ([]postgres.User, error) { return d.users, nil }

func (d dummyPGUsers) Rescan(context.Context) error { return nil }

// MissingRoles reports a gap so Create standard roles stays active in dummy
// mode and its page can be previewed.
func (d dummyPGUsers) MissingRoles() map[string][]string {
	return map[string][]string{"fakeqa": {"readonly"}}
}

// Apply always fails; the apply routes are disabled in dummy mode.
func (d dummyPGUsers) Apply(context.Context, []postgres.Action) (postgres.ApplyResult, error) {
	return postgres.ApplyResult{}, errors.New("PostgreSQL changes are not available with dummy_servers")
}

func (d dummyPGUsers) Close() {}
