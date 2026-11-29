# Local development

This file describes some tips if you want to tweak this app, and run it in "local only mode" for development purposes.

If you dont plan on tweaking the code yourself,  you should just skip this file.

# Requirements

Install Go 1.27.2.

For local dummy data, save a file such as [local/config.json](local/config.json) (which git ignores) and populate it with one of the examples from below, replacing the placeholders. 

The simplest setup needs no sign-in provider at all. With `developer_email`, every request is signed in as that address. It only works with `dummy_servers`, and Add User does not check that the new user exists in any directory:

```json
{
  "user_domain": "your.org",
  "developer_email": "dev@your.org",
  "dummy_servers": true
}
```

To test sign-in itself, use a real SSO provider instead, set up as described in [CONFIG.md](CONFIG.md), and register `http://localhost:8000/auth/callback` as a redirect URI. Then Add User checks that the constructed `<name>@<user_domain>` user exists in the provider's directory, even when `dummy_servers` is enabled. Dummy mode only prevents PostgreSQL access.

For Microsoft Entra:

```json
{
  "user_domain": "your.org",
  "entra": {
    "tenant_id": "replace-with-tenant-id",
    "client_id": "replace-with-client-id",
    "client_secret": "replace-with-entra-client-secret-value"
  },
  "dummy_servers": true
}
```

For Google Workspace:

```json
{
  "user_domain": "your.org",
  "google": {
    "client_id": "replace-with-client-id.apps.googleusercontent.com",
    "client_secret": "replace-with-google-client-secret"
  },
  "dummy_servers": true
}
```

The Google OAuth client must be of type **Web application**, with `http://localhost:8000/auth/callback` as an authorized redirect URI. Sign-in also needs a Workspace admin to trust the app. See [SSO-GOOGLE.md](SSO-GOOGLE.md).

With `dummy_servers: true`, the app uses built-in `fakeprod` and `fakeqa` servers, the `admin`, `readwrite`, and `readonly` roles, and four dummy users in the configured `user_domain`. `partial@your.org` has `readonly` on `fakeprod` and no role on `fakeqa`. Any configured `roles` or `servers` are ignored in this mode. `fakeqa` reports `readonly` as missing, so Create standard roles stays active and its page can be previewed.

Start the app with:

```powershell
go run . -config <path-to-config.json>
```

Open <http://localhost:8000>. The app normally reads `/run/secrets/postgres-user-control/config.json`; `-config` selects the local file. `GET /healthz` returns `ok`, or `503` if the most recent PostgreSQL scan failed.

Run the Go checks:

```powershell
go test ./...
go vet ./...
```


# GitHub CI actions

GitHub Actions ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs vet, tests, and compilation on pull requests and on pushes to `main` and `v*` tags. For pushes and manual runs it then publishes `ghcr.io/<owner>/<repo>:<ref>-<run id>-<commit sha>`. A `v1.2.3` tag also publishes `1.2.3`, `1.2`, and `latest`. It authenticates with the built-in `GITHUB_TOKEN`, so no secrets are needed.

# GitLab CI actions

If you have cloned this repo to gitlab, a default CI config is provide. 
GitLab CI will runs tests, vet, and compilation on pushes to `main`, then uses Kaniko to publish an immutable tag:

```text
$CI_REGISTRY_IMAGE:main-$CI_PIPELINE_ID-$CI_COMMIT_SHA
```

CI uses GitLab's predefined `CI_REGISTRY`, `CI_REGISTRY_USER`, `CI_REGISTRY_PASSWORD`, and `CI_REGISTRY_IMAGE`, so it pushes to the project's own container registry with no extra setup. To push to a different registry, set all four as CI/CD variables.
