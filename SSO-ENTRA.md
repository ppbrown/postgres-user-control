# Microsoft Entra sign-in

This guide sets up Microsoft Entra ID as the app's sign-in provider. For the rest of the configuration file, see [CONFIG.md](CONFIG.md).

Add User checks that each new user exists in your Entra directory, using the signed-in operator's delegated Microsoft Graph access. Setup needs someone who can create app registrations in the tenant, and possibly an admin to grant consent (step 5).

## Setup checklist

### In the Microsoft Entra admin center (entra.microsoft.com)

1. **App registration:** under **Identity → Applications → App registrations**, choose **New registration**. Set **Supported account types** to **Accounts in this organizational directory only** (single tenant).
2. **Redirect URIs:** under **Authentication**, add a **Web** platform, and add every address people will use to open the app:
   - `https://<host>/auth/callback` for each hostname, for example `https://pg-users.your.org/auth/callback`
   - `http://localhost:8000/auth/callback`, if you also run the app locally
3. **IDs:** from the registration's **Overview**, copy the **Directory (tenant) ID** and **Application (client) ID**.
4. **Client secret:** under **Certificates & secrets**, create a client secret and copy its **Value**, not its Secret ID. Note the expiry date; sign-in stops working when it expires.
5. **API permission:** under **API permissions**, add **Microsoft Graph → Delegated permissions → `User.ReadBasic.All`**. If your tenant doesn't let users consent to apps themselves, an admin must click **Grant admin consent**.
6. **Limit who can sign in (recommended):** under **Identity → Applications → Enterprise applications**, open the app, set **Properties → Assignment required** to **Yes**, and assign the intended users or groups under **Users and groups**.

### In the config file

7. Add an `entra` block, instead of a `google` block:

```json
  "entra": {
    "tenant_id": "11111111-1111-1111-1111-111111111111",
    "client_id": "22222222-2222-2222-2222-222222222222",
    "client_secret": "replace-with-entra-client-secret-value"
  },
```

All three are required, from steps 3 and 4. The app accepts sign-ins only from this tenant.

Optional: add `"audit_blob_container": "https://<account>.blob.core.windows.net/<container>"` to also append every log record, as JSON lines, to one append blob per UTC month (`2026-11.jsonl`) in that container. The app writes with its own identity, so give the app registration the **Storage Blob Data Contributor** role on the container. For tamper-proof storage, set a time-based immutability policy on the container with **Allow protected append writes** turned on. The app writes an `app_start` record at startup and refuses to start if it can't.

Restart the app after changing the `entra` block. Rescan Users does not apply those changes.

Behind a reverse proxy or ingress, the proxy must pass through the original `Host` header and set `X-Forwarded-Proto: https`. Without them, sign-in fails with a redirect URI mismatch. The app requires HTTPS for every hostname except `localhost`.

## Scopes the app requests

`openid profile email offline_access https://graph.microsoft.com/User.ReadBasic.All`

The app validates the ID token's signature, issuer, audience, tenant, and nonce.

## What users see

- A one-time consent prompt for the Graph permission, unless an admin granted consent in step 5.
- Sign Out also signs the user out of Microsoft.
- Add User looks up the new user by user principal name, so `user_domain` must match your users' UPN domain. If the lookup fails, Add User shows the error Microsoft Graph returned.

## Who can sign in

Without step 6, everyone in the tenant can sign in, and everyone who signs in can manage every PostgreSQL user.

To limit sign-in in the app's own config instead, use `allowed_emails` or `allowed_group` (see [CONFIG.md](CONFIG.md)). For `allowed_group`:

1. In the Entra admin center, open the group and copy its **Object ID** into `allowed_group`.
2. In the app registration, under **Token configuration → Add groups claim**, choose **Security groups** (or **All groups** if it is a Microsoft 365 group), and save. The app reads membership from this claim, so it needs no extra Graph permission. Nested group membership counts.

Operators in more than 200 groups don't get the claim, and are refused unless they are also in `allowed_emails`. The app logs why each refused sign-in failed.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `AADSTS50011` | The address isn't a registered redirect URI, or the proxy changed `Host` or the scheme | Step 2, and check the proxy headers |
| `AADSTS7000215` | The config holds the secret's ID, not its value | Step 4 |
| `AADSTS7000222` | The client secret expired | Create a new one (step 4) and restart |
| `AADSTS700016` | Wrong `client_id`, or the app is registered in another tenant | Step 3 |
| `AADSTS50105` | Assignment is required and the user isn't assigned | Step 6 |
| Sign-in fails, and the log says the token has no groups claim | `allowed_group` is set but the groups claim isn't | "Who can sign in", step 2 |
| `AADSTS65001`, or "Need admin approval" | Consent for `User.ReadBasic.All` hasn't been granted | Step 5 |
