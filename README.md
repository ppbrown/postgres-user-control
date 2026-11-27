# PostgreSQL user control

PostgreSQL user control shows and manages human user roles across configured PostgreSQL servers. Users are PostgreSQL login roles named after their email address in a single configured domain (for example `someone@your.org`). Sign-in through Microsoft Entra ID or Google Workspace protects the app. The app implements OpenID Connect itself, so no separate auth proxy is needed.

## Deployment

Build the container image from the [Dockerfile](Dockerfile), or let CI build it. The GitHub Actions workflow publishes to `ghcr.io/<owner>/<repo>`, and the GitLab pipeline publishes to the project's container registry (`$CI_REGISTRY_IMAGE`). The app listens on port 8000.

However you deploy it, provide its configuration at `/run/secrets/postgres-user-control/config.json`. In Kubernetes, this is typically a Secret mounted read-only into the pod. [SECRETS.md](SECRETS.md) describes the file.

### Sign-in

Include an `entra` block or a `google` block in the configuration; the app uses whichever is present. It builds its sign-in callback URL from the request host and scheme, so register each public URL ending in `/auth/callback` with your provider. [SECRETS.md](SECRETS.md) covers the setup for Microsoft Entra, and [SSO-GOOGLE.md](SSO-GOOGLE.md) covers Google Workspace.

Every signed-in user can manage every PostgreSQL user, so limit who can sign in at the provider. Run a single replica: sign-in tokens are held in memory.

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

## Current behavior

With `dummy_servers: true`, the app uses two built-in dummy servers (`fakeprod` and `fakeqa`), three built-in roles, and four dummy users. `partial@<user_domain>` has a role only on `fakeprod`. All changes remain previews in dummy mode. When `dummy_servers` is false or omitted, server names, connection settings, and roles come from the mounted JSON config secret. The app connects to every configured server and loads PostgreSQL roles matching `*@<user_domain>` before reporting Ready. Configured roles are ordered from highest to lowest; the first role associated with a user is shown for that server. Rescan Users rereads the mounted config, rebuilds all configured server connections, and scans every server before replacing the active directory. If any part fails, the previous configuration and directory remain active. Authentication configuration changes still require an application restart. Add, role-change, and delete reviews include the exact per-server SQL and an Apply button. Apply plans are signed, bound to the signed-in session, expire after ten minutes, and are rejected if PostgreSQL state changed after review. Each server commits independently. If a later server fails, earlier commits are kept, remaining servers are not attempted, and the app refreshes its PostgreSQL status before reporting the result.

Local developer setup and validation commands are in [DEVELOPMENT.md](DEVELOPMENT.md).
