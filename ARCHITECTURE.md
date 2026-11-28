# Architecture

## Code layout

| Path | Contents |
|---|---|
| [main.go](main.go) | Entry point: loads the config, builds the sign-in service and web server |
| [internal/config](internal/config) | Config file loading, validation, and provider detection |
| [internal/auth](internal/auth) | Provider-independent sign-in: OAuth flow, sessions, middleware |
| [internal/auth/oidc](internal/auth/oidc) | Token endpoint, ID token signature checks, and delegated token store shared by providers |
| [internal/auth/entra](internal/auth/entra) | Microsoft Entra provider and Microsoft Graph user lookup |
| [internal/auth/google](internal/auth/google) | Google Workspace provider and Directory API user lookup |
| [internal/postgres](internal/postgres) | Reading and changing login roles on the PostgreSQL servers |
| [internal/web](internal/web) | HTTP handlers, templates, and static files |

To add another provider, implement `auth.Provider` in a new package under `internal/auth`, then add its config block to `config.Config` and `config.NewProvider`.

## PostgreSQL user scan

Server names, connection settings, and roles come from the mounted JSON config. At startup the app connects to every configured server and loads PostgreSQL roles matching `*@<user_domain>` before reporting Ready. Configured roles are ordered from highest to lowest; the first role associated with a user is shown for that server.

## Reload

Rescan Users rereads the mounted config, rebuilds all configured server connections, and scans every server before replacing the active PostgreSQL users. If any part fails, the previous configuration and PostgreSQL users remain active. Authentication configuration changes still require an application restart.

## Reviewing and applying changes

Add, role-change, and delete reviews include the exact per-server SQL and an Apply button. Apply plans are signed, bound to the signed-in session, expire after ten minutes, and are rejected if PostgreSQL state changed after review.

Each server commits independently. If a later server fails, earlier commits are kept, remaining servers are not attempted, and the app refreshes its PostgreSQL status before reporting the result.

## Dummy mode

With `dummy_servers: true`, the app uses two built-in dummy servers (`fakeprod` and `fakeqa`), three built-in roles, and four dummy users. `partial@<user_domain>` has a role only on `fakeprod`. All changes remain previews in dummy mode.
