# Google Workspace sign-in

This guide sets up Google Workspace as the app's sign-in provider. For the rest of the configuration file, see [CONFIG.md](CONFIG.md).

> To avoid the extra hassle of Branding setup, set up this app in a Google Cloud project where **Google Auth Platform → Audience** is **Internal**, not External. Otherwise, you will
> get hit with blocks when a user tries to use SSO for it.

Add User checks that each new user exists in your Workspace directory. To do that, the app asks Google for an Admin SDK scope at sign-in, which Workspace allows only after an admin trusts the app. So setup needs both:

- someone who can manage a **Google Cloud project** in your organization, and
- a **Workspace admin** with the Security privilege, for two settings in the Google Admin console.

## Setup checklist

### In the Google Cloud console (console.cloud.google.com)

1. **Project:** create or pick a project under your Workspace organization. In the project picker it should appear under your domain, not "No organization".
2. **Audience:** under **Google Auth Platform → Audience**, set the user type to **Internal**. This applies to every OAuth client in the project, so use a separate project if other apps there need outside users.
3. **Branding:** under **Google Auth Platform → Branding**, fill in the required fields and save. Don't click **Verify Branding**. Internal apps are [exempt](https://developers.google.com/identity/protocols/oauth2/production-readiness/brand-verification) from it.
4. **Admin SDK API:** under **APIs & Services → Library**, enable **Admin SDK API**.
5. **OAuth client:** under **Google Auth Platform → Clients**, create a client of type **Web application**. Under **Authorized redirect URIs**, add every address people will use to open the app:
   - `https://<host>/auth/callback` for each hostname, for example `https://pg-users.your.org/auth/callback`
   - `http://localhost:8000/auth/callback`, if you also run the app locally

   Copy the **client ID** and **client secret**.

### In the Google Admin console (admin.google.com)

6. **Trust the app:** go to **Security → Access and data control → API controls → Settings → Internal apps**, and check **Trust internal apps**. This covers every app whose project belongs to your organization.
   To trust only this app instead, use **API controls → Manage Third-Party App Access → Configure new app**, search by the client ID, and set it to **Trusted**.
7. **Contact sharing:** go to **Directory → Directory settings → Sharing settings**, and enable **Contact sharing**. The app looks users up with `viewType=domain_public`, which ordinary (non-admin) users may do only while contact sharing is on.

Google says Admin console changes can take up to 24 hours to apply, though they usually apply sooner.

### In the config file

8. Add a `google` block, instead of an `entra` block:

```json
  "google": {
    "client_id": "123456789012-abc.apps.googleusercontent.com",
    "client_secret": "replace-with-google-client-secret"
  },
```

- `client_id` and `client_secret` (required): from the OAuth client in step 5.

Only accounts in the `user_domain` Workspace domain can sign in. The app rejects any account whose ID token does not carry that domain in its `hd` claim, including personal Gmail accounts. It also requires a verified email address.

Restart the app after changing the `google` block. Rescan Users does not apply those changes.

Behind a reverse proxy or ingress, the proxy must pass through the original `Host` header and set `X-Forwarded-Proto: https`. Without them, sign-in fails with `redirect_uri_mismatch`. The app requires HTTPS for every hostname except `localhost`.

## Scopes the app requests

`openid email profile https://www.googleapis.com/auth/admin.directory.user.readonly`, with offline access so Google returns a refresh token. With `allowed_group` set, also `https://www.googleapis.com/auth/cloud-identity.groups.readonly`.

## What users see

- Google shows a short consent screen at each sign-in. This is what makes Google return the refresh token, which keeps a session usable after the one-hour access token expires.
- Google has no OpenID Connect sign-out page, so the sign-in-failed page offers only "Try signing in again".
- If the directory lookup fails, Add User shows the error Google returned.

## Who can sign in

Without `allowed_emails` or `allowed_group` (see [CONFIG.md](CONFIG.md)), everyone in the Workspace domain can sign in, and everyone who signs in can manage every PostgreSQL user.

For `allowed_group`, set it to the group's email address, such as `pg-admins@your.org`, then:

1. In the Google Cloud console, under **APIs & Services → Library**, enable **Cloud Identity API**.
2. In Google Groups, open the group's settings, and under **Who can see members**, include group members (the default is fine).

The app then asks for one more scope at sign-in, `https://www.googleapis.com/auth/cloud-identity.groups.readonly`, and checks the operator's membership with their own access. Only direct members count; members of a nested group do not. If the check fails, the app logs the reason and refuses the sign-in, unless the operator is in `allowed_emails`.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| "Access blocked: Your institution's admin needs to review …", `Error 400: access_not_configured` | Workspace hasn't trusted the app's Admin SDK scope | Step 6 |
| The blocked app is named "Project Default Service Account" | The Branding page was never filled in | Step 3 |
| `Error 400: redirect_uri_mismatch` | The address isn't an authorized redirect URI, or the proxy changed `Host` or the scheme | Step 5, and check the proxy headers |
| `Error 403: org_internal` | The account is outside the organization that owns the project | Sign in with an account from that organization |
| Group members are refused, and the log shows a Cloud Identity 403 | The Cloud Identity API is disabled, or members can't see the group's members | "Who can sign in", steps 1 and 2 |
| Add User fails with HTTP 403 | The Admin SDK API is disabled, or contact sharing is off | Steps 4 and 7 |
