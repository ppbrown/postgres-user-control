# Secrets and Entra SSO

The app expects to have its configuration values mounted as `/run/secrets/postgres-user-control/config.json` at startup by default. 

One way to supply it in Kubernetes is to keep the JSON in Azure Key Vault and have External Secrets Operator (ESO) copy it into the `config.json` key of a Kubernetes Secret. Mount that Secret read-only into the pod at `/run/secrets/postgres-user-control`. The examples below name both the Key Vault secret and the Kubernetes Secret `postgres-user-control`; any names will do.

To create the config, copy this JSON into the Key Vault secret (or wherever you store it) and replace the domain, Entra, and PostgreSQL placeholders:

```json
{
  "user_domain": "your.org",
  "entra": {
    "tenant_id": "11111111-1111-1111-1111-111111111111",
    "client_id": "22222222-2222-2222-2222-222222222222",
    "client_secret": "replace-with-entra-client-secret-value",
    "session_secret": "replace-with-base64url-encoded-32-random-bytes"
  },
  "roles": ["admin", "readwrite", "readonly"],
  "servers": [
    {
      "name": "prod",
      "hostname": "postgres-prod.example.com",
      "port": 5432,
      "database": "postgres",
      "connection_user": "user-control-reader",
      "password": "replace-with-postgres-password"
    }
  ]
}
```

`user_domain` (required): the email domain of the users this app manages, such as `your.org`. The app lists and manages only PostgreSQL roles named `<name>@<user_domain>`, and Add User creates roles in that domain. The domain should match your users' Entra user principal names, because Add User checks the new user exists in Entra.

Required `entra` items:

- `tenant_id`: Microsoft Entra tenant (directory) ID. The app accepts sign-ins only from this tenant.
- `client_id`: application (client) ID of an Entra app registration.
- `client_secret`: **value** of a client secret for that app registration, not its secret ID.
- `session_secret`: at least 32 random bytes, encoded as base64url without padding. It signs the app's login and session cookies. Keep the same value across replicas; rotating it ends existing sessions.

The app builds its Entra redirect URI from the request host and scheme, adding
`/auth/callback`. Your ingress or reverse proxy must forward the public host and HTTPS scheme to the app.
Register each public `https://<host>/auth/callback` URI as a **Web** redirect URI
in Entra. Direct local development uses `http://localhost:8000/auth/callback`.

Generate a session secret in PowerShell:

```powershell
$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$rng.Dispose()
[Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
```

The Entra registration uses the authorization code flow with a client secret. Add the Microsoft Graph delegated permission `User.ReadBasic.All`; the app requests `openid profile offline_access` plus that permission, validates the returned ID token, and keeps the operator's Graph access and refresh tokens only in server memory for Add User validation. Configure **Assignment required** and assign only intended users or groups in the Entra enterprise application if access must be limited within the tenant.

The required `roles` array supplies the available role names. Use at least one unique, non-empty role. Do not include `Disabled` or `none`; `Disabled` is built into the app. The `servers` array requires a unique `name`, `hostname`, `connection_user`, and `password` for each server. `port` defaults to `5432`, and `database` defaults to `postgres`. Connections require TLS but do not verify the server certificate. The app reads accounts named `*@<user_domain>` from each PostgreSQL server before reporting Ready. Rescan Users rereads this mounted file, rebuilds the configured server connections, and scans every server before replacing the active state. A failed reload or scan preserves the previous state. Changes under `entra` require an application restart. In live mode, the configured connection user must be allowed to run the reviewed `CREATE ROLE`, `ALTER ROLE`, `GRANT`, `REVOKE`, and `DROP ROLE` statements.

The configured `roles` list must be ordered from highest to lowest power. For each PostgreSQL server, the app finds direct or indirect membership in those roles and displays the first matching role. `Disabled` means the account cannot log in, is absent from that server, or has no configured role membership; it does not inspect other privileges or grants.

Example ESO `ExternalSecret` mapping for the Key Vault secret:

```yaml
spec:
  target:
    name: postgres-user-control
  data:
    - secretKey: config.json
      remoteRef:
        key: postgres-user-control
```

Install ESO and configure a SecretStore for your Key Vault separately.

Restart the app after changing the Secret so it loads the new JSON.
