# Configuration

The app reads one JSON file at startup: `/run/secrets/postgres-user-control/config.json`, or the file named by the `-config` flag. In Kubernetes, store it as a Secret and mount it at `/run/secrets/postgres-user-control`.

## Quick start

1. **Register the app with your sign-in provider** and note its client ID and secret: [SSO-ENTRA.md](SSO-ENTRA.md) or [SSO-GOOGLE.md](SSO-GOOGLE.md). Register `https://<host>/auth/callback` for each hostname people will use.
2. **Generate a session secret:**

   ```sh
   head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'
   ```

   PowerShell:

   ```powershell
   $bytes = New-Object byte[] 32
   [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
   [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
   ```

3. **Write `config.json`:**

   ```json
   {
     "user_domain": "your.org",
     "session_secret": "paste-the-generated-secret",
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

   For Google Workspace, replace the `entra` block with a `google` block, as shown in [SSO-GOOGLE.md](SSO-GOOGLE.md). Include exactly one of the two; the app picks the provider from whichever is present.

4. **Mount it and start the app.** It listens on port 8000.

## Settings

Required (`roles` and `servers` are not needed when `dummy_servers` is true):

- `user_domain`: the email domain of the users this app manages, such as `your.org`. The app lists and manages only PostgreSQL roles named `<name>@<user_domain>`, and Add User creates roles in that domain. Use the domain of your users' sign-in addresses, because Add User checks that the new user exists in your directory.
- `session_secret`: at least 32 random bytes, encoded as base64url without padding. It signs the app's sign-in, session, and apply-plan cookies. Changing it ends all existing sessions.
- `entra` or `google`: the sign-in provider. Its items are described in [SSO-ENTRA.md](SSO-ENTRA.md) and [SSO-GOOGLE.md](SSO-GOOGLE.md).
- `roles`: the available role names, ordered from highest to lowest power. Use at least one unique, non-empty role. Do not include `Disabled` or `none`; `Disabled` is built into the app.
- `servers`: each server needs a unique `name`, plus `hostname`, `connection_user`, and `password`. `port` defaults to `5432`, and `database` defaults to `postgres`. Connections require TLS but do not verify the server certificate. The connection user must be allowed to run the reviewed `CREATE ROLE`, `ALTER ROLE`, `GRANT`, `REVOKE`, and `DROP ROLE` statements.

Optional:

- `self_signed_cn`: serve HTTPS with a self-signed certificate for this hostname, such as `control.your.org`. A new certificate is generated at each startup; its fingerprint is logged.
- `tls_cert_file`: serve HTTPS with this PEM file, holding the certificate chain followed by the private key (`cat fullchain.pem privkey.pem > tls.pem`). Example: `/run/secrets/postgres-user-control/tls.pem`.
- `letsencrypt_host`: serve HTTPS with a Let's Encrypt certificate for this hostname, obtained and renewed automatically. See [Let's Encrypt](#lets-encrypt).
- `dummy_servers`: use built-in fake servers instead of `roles` and `servers`. See [DEVELOPMENT.md](DEVELOPMENT.md).

Set at most one of the three TLS settings. Without any, the app serves plain HTTP.

## Details

### Recommended deployment

Run the app behind a separate reverse proxy that handles public TLS and SSO-based filtering. Set `self_signed_cn` or `tls_cert_file` so the proxy-to-app hop is encrypted too. With `self_signed_cn` the certificate changes at each restart, so configure the proxy not to verify the upstream certificate.

### Reverse proxies and redirect URIs

Register a redirect URI for every address people will use to open the app: `https://<host>/auth/callback` for each hostname, plus `http://localhost:8000/auth/callback` if you also run it locally. A missing address makes sign-in there fail with a "redirect URI mismatch" error.

The app builds its callback URL from the request, so a proxy must pass through the original `Host` header and set `X-Forwarded-Proto: https`. Without them, sign-in fails with the same error. The app requires HTTPS for every hostname except `localhost`.

### Let's Encrypt

With `letsencrypt_host`, Let's Encrypt must reach the app at `https://<host>/` on public port 443, so forward 443 to port 8000. Certificates are cached in `/var/lib/postgres-user-control/letsencrypt`, which must be persistent, writable storage.

### Sessions, restarts, and replicas

The operator's delegated access and refresh tokens are kept only in the app's memory, never on disk. As a result:

- Restarting the app signs everyone out.
- Run **one replica**, or use sticky sessions. A request that reaches a replica other than the one where the operator signed in is sent back to sign in, even though the session cookie is valid everywhere.

### Reloading

Rescan Users rereads the config file, rebuilds the configured server connections, and scans every server before replacing the active state. A failed reload or scan keeps the previous state. Changes to `session_secret`, `entra`, `google`, and the TLS settings need a restart; the first three are refused on reload.

### How roles are shown

For each PostgreSQL server, the app finds direct or indirect membership in the configured `roles` and displays the first match, which is why the list must run from highest to lowest power. `Disabled` means the account cannot log in, is absent from that server, or has no configured role membership; it does not inspect other privileges or grants.

### Standard roles

At startup and on each rescan, the app checks that every configured role exists on every server. If so, the **Create standard roles** button is greyed out with a green check. Otherwise it opens a page listing the missing roles per server, the SQL, and an Execute button that runs it on all servers.

The SQL creates the built-in `admin`, `readwrite`, and `readonly` group roles (`NOLOGIN`), each only if no role of that name exists; existing roles are never changed. If your configured `roles` use other names, this does not create them. Everything granted is cluster-wide, so it covers every current and future database. It needs PostgreSQL 14 or later and a superuser connection user (to create `admin`).

- `readonly`: `pg_read_all_data`.
- `readwrite`: `pg_read_all_data`, `pg_write_all_data`.
- `admin`: `SUPERUSER`, plus those two, `pg_monitor`, `pg_signal_backend`, and `pg_maintain` (PostgreSQL 17+). PostgreSQL does not pass the `SUPERUSER` attribute to members: a user granted `admin` must run `SET ROLE admin` to act as superuser. The `pg_*` memberships are inherited, so without `SET ROLE` they still have full read, write, monitoring, and maintenance access.

### Example ESO mapping

Instead of creating the Secret by hand, you can sync it from Azure Key Vault, AWS Secrets Manager, Google Secret Manager, or similar with the External Secrets Operator. An `ExternalSecret` for a Key Vault secret:

```yaml
spec:
  target:
    name: postgres-user-control
  data:
    - secretKey: config.json
      remoteRef:
        key: postgres-user-control
```

Install ESO and configure a SecretStore for your vault separately. Use Rescan Users to apply server and role changes from an updated Secret, or restart the app.
