# Configuration and sign-in

The app reads its configuration from `/run/secrets/postgres-user-control/config.json` at startup. The `-config` flag selects a different file.

One way to supply it in Kubernetes is to keep the JSON in Azure Key Vault and have External Secrets Operator (ESO) copy it into the `config.json` key of a Kubernetes Secret. Mount that Secret read-only into the pod at `/run/secrets/postgres-user-control`. The examples below name both the Key Vault secret and the Kubernetes Secret `postgres-user-control`; any names will do. Any other way of getting the file into the container works too.

## The configuration file

Choose a sign-in provider by including **either** an `entra` block **or** a `google` block. Exactly one must be present; the app detects the provider from which one it finds.

With Microsoft Entra:

```json
{
  "user_domain": "your.org",
  "session_secret": "replace-with-base64url-encoded-32-random-bytes",
  "entra": {
    "tenant_id": "11111111-1111-1111-1111-111111111111",
    "client_id": "22222222-2222-2222-2222-222222222222",
    "client_secret": "replace-with-entra-client-secret-value"
  },
  "roles": ["admin", "readwrite", "readonly"],
  "servers": [
    {
      "name": "prod",
      "hostname": "postgres-prod.example.com",
      "port": 5432,
      "database": "postgres",
      "connection_user": "user-control-admin",
      "password": "replace-with-postgres-password"
    }
  ]
}
```

With Google Workspace, replace the `entra` block with:

```json
  "google": {
    "client_id": "123456789012-abc.apps.googleusercontent.com",
    "client_secret": "replace-with-google-client-secret",
    "hosted_domain": "your.org"
  },
```

### Common settings

- `user_domain` (required): the email domain of the users this app manages, such as `your.org`. The app lists and manages only PostgreSQL roles named `<name>@<user_domain>`, and Add User creates roles in that domain. Use the domain of your users' sign-in addresses, because Add User checks that the new user exists in your directory.
- `session_secret` (required): at least 32 random bytes, encoded as base64url without padding. It signs the app's sign-in, session, and apply-plan cookies. Changing it ends all existing sessions.
- `roles` (required unless `dummy_servers` is true): the available role names, ordered from highest to lowest power. Use at least one unique, non-empty role. Do not include `Disabled` or `none`; `Disabled` is built into the app.
- `servers` (required unless `dummy_servers` is true): each server needs a unique `name`, plus `hostname`, `connection_user`, and `password`. `port` defaults to `5432`, and `database` defaults to `postgres`. Connections require TLS but do not verify the server certificate. The connection user must be allowed to run the reviewed `CREATE ROLE`, `ALTER ROLE`, `GRANT`, `REVOKE`, and `DROP ROLE` statements.
- `dummy_servers` (optional): see [DEVELOPMENT.md](DEVELOPMENT.md).

Generate a session secret in PowerShell:

```powershell
$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$rng.Dispose()
[Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
```

or in a POSIX shell:

```sh
head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'
```

### Redirect URI

The app builds its redirect URI from the request host and scheme, adding `/auth/callback`. Your ingress or reverse proxy must forward the public `Host` header and set `X-Forwarded-Proto: https`. Plain HTTP is accepted only for `localhost`. Register each public `https://<host>/auth/callback` with your provider, plus `http://localhost:8000/auth/callback` for local development.

## Microsoft Entra

`entra` items, all required:

- `tenant_id`: Microsoft Entra tenant (directory) ID. The app accepts sign-ins only from this tenant.
- `client_id`: application (client) ID of an Entra app registration.
- `client_secret`: the **value** of a client secret for that app registration, not its secret ID.

In the app registration:

1. Add each redirect URI as a **Web** platform redirect URI.
2. Create a client secret.
3. Add the Microsoft Graph delegated permission `User.ReadBasic.All`. Add User uses it to check that the new user exists.

The app requests `openid profile email offline_access` plus that permission, and validates the returned ID token's signature, issuer, audience, tenant, and nonce.

By default anyone in the tenant can sign in, and everyone who signs in can manage every user. To limit access, set **Assignment required** on the Entra enterprise application and assign only the intended users or groups.

## Google Workspace

`google` items:

- `client_id` and `client_secret` (required): from an OAuth client of type **Web application**.
- `hosted_domain` (optional, defaults to `user_domain`): the Workspace domain allowed to sign in. The app rejects any account whose ID token does not carry this domain in its `hd` claim, including personal Gmail accounts, and requires a verified email address.

In the Google Cloud console, in a project owned by your Workspace organization:

1. Configure the OAuth consent screen with user type **Internal**, so only your Workspace users can authorize the app.
2. Create an OAuth client ID of type **Web application** and add each redirect URI under **Authorized redirect URIs**.
3. Enable the **Admin SDK API**. Add User uses its Directory API to check that the new user exists.

In the Google Admin console, make sure **Directory → Directory settings → Sharing settings → Contact sharing** is enabled. The app looks users up with `viewType=domain_public`, which ordinary (non-admin) users may do only when contact sharing is on. If it is off, Add User fails with an HTTP 403 message naming these two settings.

The app requests `openid email profile` plus `https://www.googleapis.com/auth/admin.directory.user.readonly`, with offline access. Google shows a short consent screen at each sign-in; that is what makes Google return the refresh token that keeps a session usable past the one-hour access token lifetime.

Google has no OpenID Connect sign-out page, so the sign-in-failed page offers only "Try signing in again".

Everyone in the Workspace domain can sign in, and everyone who signs in can manage every user. Google has no equivalent of Entra's per-app user assignment, so if access must be narrower than the whole domain, put the app behind an access proxy.

## Sessions, restarts, and replicas

The operator's delegated access and refresh tokens are kept only in the app's memory, never on disk. As a result:

- Restarting the app signs everyone out.
- Run **one replica**, or use sticky sessions. A request that reaches a replica other than the one where the operator signed in is sent back to sign in, even though the session cookie is valid everywhere.

## Reloading

Rescan Users rereads this file, rebuilds the configured server connections, and scans every server before replacing the active state. A failed reload or scan keeps the previous state. Changes to `session_secret`, `entra`, or `google` are refused on reload; restart the app to apply them.

The configured `roles` list must be ordered from highest to lowest power. For each PostgreSQL server, the app finds direct or indirect membership in those roles and displays the first matching role. `Disabled` means the account cannot log in, is absent from that server, or has no configured role membership; it does not inspect other privileges or grants.

## Example ESO mapping

An `ExternalSecret` for the Key Vault secret:

```yaml
spec:
  target:
    name: postgres-user-control
  data:
    - secretKey: config.json
      remoteRef:
        key: postgres-user-control
```

Install ESO and configure a SecretStore for your Key Vault separately. Use Rescan Users to apply server and role changes from an updated Secret, or restart the app.

## Upgrading from a configuration with `entra.session_secret`

Earlier versions kept `session_secret` inside the `entra` block. Move it to the top level; the app refuses to start and says so if it is still inside `entra`.
