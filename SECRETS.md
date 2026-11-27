# SECRETS.md

This file is written from the context of setting up the app to run within kubernetes. 
It walks you through how to set up the application's configuration as a "Secret" file.


The app reads its configuration from `/run/secrets/postgres-user-control/config.json` at startup, unless the `-config` flag selects a different file.

This is in order to seamlessly integrate with the standard Kubernetes pattern, where config values are secrets mounted to a file.

You can either manually create a secret definition in your cluster, or configure it as an External Secret via ESO, with backend of Azure Key Vault (or AWS Secrets, or Google, etc).

Either way, mount that as `/run/secrets/postgres-user-control`.

## The configuration file

Below is the expected format for the configuration information. Remember that the app presumes you are using your enterprise SSO as a basis for allowing people access.

Choose a sign-in provider by including **either** an `entra` block **or** a `google` block in the configuration. Exactly one must be present; the app detects the provider from which one it finds.

With Microsoft Entra:

```json
{
  "user_domain": "your.org",
  "session_secret": "search-below-for-session-secret",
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
- `self_signed_cn` (optional): serve HTTPS on port 8000 with a self-signed certificate for this hostname, such as `control.your.org`. A new certificate is generated at each startup; its fingerprint is logged.
- `tls_cert_file` (optional): serve HTTPS on port 8000 with this PEM file, holding the certificate chain followed by the private key (`cat fullchain.pem privkey.pem > tls.pem`). Example: `/run/secrets/postgres-user-control/tls.pem`.
- `letsencrypt_host` (optional): serve HTTPS on port 8000 with a Let's Encrypt certificate for this hostname, obtained and renewed automatically. Let's Encrypt must reach the app at `https://<host>/` on public port 443. Certificates are cached in `/var/lib/postgres-user-control/letsencrypt`, which must be persistent storage.

Set at most one of these TLS settings. They apply only at startup.

Recommended: run the app behind a separate reverse proxy that handles public TLS and handles the SSO based filtering. Set either`self_signed_cn` or `tls_cert_file` in the app config so the proxy-to-app hop is encrypted too. 
If using self_signed, the certificate changes at each restart, so configure the proxy not to verify the upstream certificate.

### How to generate the random session-secret

For some reason, SSO configs want an app-generated random session secret. Here's the easy way to generate one for your configs.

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

### Registering the app with your sign-in provider

Before anyone can sign in, an admin must register this app with your provider: an **app registration** in Microsoft Entra, or an **OAuth client** in Google. The registration gives you the client ID and client secret for the config file. The steps for each provider are in [Microsoft Entra](#microsoft-entra) below and in [SSO-GOOGLE.md](SSO-GOOGLE.md).

In the registration, add a redirect URI for every address people will use to open the app:

- `https://<host>/auth/callback` for each hostname, for example `https://pg-users.your.org/auth/callback`
- `http://localhost:8000/auth/callback`, if you also run the app locally

If an address is missing, sign-in at that address fails with a "redirect URI mismatch" error.

Behind a reverse proxy or ingress, the proxy must pass through the original `Host` header and set `X-Forwarded-Proto: https`. Without them, sign-in fails with the same error. The app requires HTTPS for every hostname except `localhost`.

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

The `google` config items and the full Google Cloud and Admin console setup are in [SSO-GOOGLE.md](SSO-GOOGLE.md).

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

