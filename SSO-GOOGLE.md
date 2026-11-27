# Google Workspace sign-in

This guide sets up Google Workspace as the app's sign-in provider. For the rest of the configuration file, see [SECRETS.md](SECRETS.md).

> To avoid the extra hassle of Branding setup, set up this app in a Google Cloud project where **Google Auth Platform → Audience** is **Internal**, not External. Otherwise, you will
> get hit with blocks when a user tries to use SSO for it.

There are two ways to run the app:

- **Basic sign-in (the default).** Only the Google Cloud console is involved. The app asks Google for basic sign-in scopes, so it normally needs no Workspace admin approval.
- **With directory lookup.** Add User also checks that the new user exists in your Workspace directory. That needs an Admin SDK scope, and Workspace allows the app to use it only after a Workspace admin trusts the app in the Google Admin console.

Start with basic sign-in. Turn on directory lookup later if you want the extra check.

## Scopes the app requests

| Mode | Scopes |
|---|---|
| Basic sign-in | `openid email profile` |
| With `directory_lookup` | the above, plus `https://www.googleapis.com/auth/admin.directory.user.readonly` |

In both modes the app asks for offline access, so Google returns a refresh token.

## Google Cloud console

### Pick or create the project

Use a project that belongs to your Workspace **organization**. In the project picker it should appear under your domain, not under "No organization". Otherwise you cannot set the user type to Internal.

### Set up the consent screen

Under **Google Auth Platform**:

1. **Audience**: set the user type to **Internal**. Only accounts in your organization can then sign in.
2. **Branding**: fill in the fields the form requires and save.

Don't click **Verify Branding**. Google's [brand verification rules](https://developers.google.com/identity/protocols/oauth2/production-readiness/brand-verification) apply only to apps that are **External** and **Published**. Internal apps are exempt, so its automated checks don't apply to this app.

### Create the OAuth client

Under **Google Auth Platform → Clients**, create a client of type **Web application**.

Under **Authorized redirect URIs**, add one entry for every address people will use to open the app:

- `https://<host>/auth/callback` for each hostname, for example `https://pg-users.your.org/auth/callback`
- `http://localhost:8000/auth/callback`, if you also run the app locally

If an address is missing, sign-in at that address fails with `redirect_uri_mismatch`.

Copy the **client ID** and **client secret**. They go into the config file.

## The config file

Add a `google` block to the configuration, instead of an `entra` block:

```json
  "google": {
    "client_id": "123456789012-abc.apps.googleusercontent.com",
    "client_secret": "replace-with-google-client-secret",
    "hosted_domain": "your.org"
  },
```

- `client_id` and `client_secret` (required): from the Web application OAuth client.
- `hosted_domain` (optional, defaults to `user_domain`): the Workspace domain allowed to sign in. The app rejects any account whose ID token does not carry this domain in its `hd` claim, including personal Gmail accounts. It also requires a verified email address.
- `directory_lookup` (optional, default `false`): see [Directory lookup](#directory-lookup).

Behind a reverse proxy or ingress, the proxy must pass through the original `Host` header and set `X-Forwarded-Proto: https`. Without them, sign-in fails with `redirect_uri_mismatch`. The app requires HTTPS for every hostname except `localhost`.

### Without directory lookup

Add User cannot confirm that the address belongs to a real Workspace user. A mistyped name creates a PostgreSQL role nobody can sign in as. Check the name on the review page before you apply.

## Directory lookup

Set `"directory_lookup": true` in the `google` block, then do the following.

In the **Google Cloud console**, under **APIs & Services → Library**, enable the **Admin SDK API**.

In the **Google Admin console** (admin.google.com), as a super admin or an admin with the Security privilege:

1. **Trust the app.** Go to **Security → Access and data control → API controls → Settings → Internal apps**, and check **Trust internal apps**. This trusts every app whose project belongs to your organization. To trust only this app instead, use **Manage Third-Party App Access → Configure new app**, search by the client ID, and set it to **Trusted**.
2. **Turn on contact sharing.** Go to **Directory → Directory settings → Sharing settings**, and enable **Contact sharing**. The app looks users up with `viewType=domain_public`. Ordinary users, not just admins, may make that lookup only while contact sharing is on.

Google says Admin console changes can take up to 24 hours to apply, though they usually apply sooner. Restart the app after changing `directory_lookup`. Rescan Users does not apply changes to the `google` block.

## What users see

- Google shows a short consent screen at each sign-in. This is what makes Google return the refresh token, which keeps a session usable after the one-hour access token expires.
- Google has no OpenID Connect sign-out page, so the sign-in-failed page offers only "Try signing in again".

## Who can sign in

Everyone in the Workspace domain can sign in, and everyone who signs in can manage every PostgreSQL user. Google has no equivalent of Entra's per-app user assignment. If access must be narrower than the whole domain, put the app behind an access proxy.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| "Access blocked: Your institution's admin needs to review …", `Error 400: access_not_configured` | The app requests a scope your Workspace hasn't approved for it | Set `directory_lookup` to `false`, or have an admin [trust the app](#directory-lookup) |
| The blocked app is named "Project Default Service Account" | The Branding page was never filled in | [Set up the consent screen](#set-up-the-consent-screen) |
| `Error 400: redirect_uri_mismatch` | The address isn't an authorized redirect URI, or the proxy changed `Host` or the scheme | [Create the OAuth client](#create-the-oauth-client), and check the proxy headers |
| `Error 403: org_internal` | The account is outside the organization that owns the project | Sign in with an account from that organization |
| With `directory_lookup` on, Add User fails with HTTP 403 | The Admin SDK API is disabled, or contact sharing is off | See [Directory lookup](#directory-lookup) |
