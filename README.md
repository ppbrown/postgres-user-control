# PostgreSQL user control

PostgreSQL user control shows and manages human user roles across configured PostgreSQL servers. Users are PostgreSQL login roles named after their email address in a single configured domain (for example `someone@your.org`). Microsoft Entra sign-in, implemented with built-in OAuth code, protects the app.

## Deployment

Build the container image from the [Dockerfile](Dockerfile), or let CI build it. The GitHub Actions workflow publishes to `ghcr.io/<owner>/<repo>`, and the GitLab pipeline publishes to the project's container registry (`$CI_REGISTRY_IMAGE`). The app listens on port 8000.

However you deploy it, provide its configuration at `/run/secrets/postgres-user-control/config.json`. In Kubernetes, this is typically a Secret mounted read-only into the pod. [SECRETS.md](SECRETS.md) describes the file.

### Microsoft Entra integration

The app builds its sign-in callback URL from the request host and scheme; register each public URL ending in `/auth/callback` as a Web redirect URI in Microsoft Entra. [SECRETS.md](SECRETS.md) contains the required JSON and ESO mapping.



## Current behavior

With `dummy_servers: true`, the app uses two built-in dummy servers (`fakeprod` and `fakeqa`), three built-in roles, and four dummy users. `partial@<user_domain>` has a role only on `fakeprod`. All changes remain previews in dummy mode. When `dummy_servers` is false or omitted, server names, connection settings, and roles come from the mounted JSON config secret. The app connects to every configured server and loads PostgreSQL roles matching `*@<user_domain>` before reporting Ready. Configured roles are ordered from highest to lowest; the first role associated with a user is shown for that server. Rescan Users rereads the mounted config, rebuilds all configured server connections, and scans every server before replacing the active directory. If any part fails, the previous configuration and directory remain active. Authentication configuration changes still require an application restart. Add, role-change, and delete reviews include the exact per-server SQL and an Apply button. Apply plans are signed, bound to the signed-in session, expire after ten minutes, and are rejected if PostgreSQL state changed after review. Each server commits independently. If a later server fails, earlier commits are kept, remaining servers are not attempted, and the app refreshes its PostgreSQL status before reporting the result.

Local developer setup and validation commands are in [DEVELOPMENT.md](DEVELOPMENT.md).
