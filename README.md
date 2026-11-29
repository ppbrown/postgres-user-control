# PostgreSQL user control

The purpose of this program is to provide an easy-to-use GUI  interface to manage human users' access to postgres database instances, using SSO based credentials at all levels.

Intended deployment is as an internal-only tool for sysadmins, not a public facing service. Intended scale is if you have beween 1-10 instances, and maybe 3-30 users across all instances. It will "work" if you have more, but it wont be as pretty.

I wrote this, because I looked around for an easy pre-written tool, but didnt find one.
I thought this sort of thing would be easier to automate, but then I found out that postgres does not directly support assigning access by SSO Group membership. So I decided to write a simple management GUI.

![Sample view showing user1@bolthole.com, user2@bolthole.com and different levels of access](samplescreen.png)

Note that this tool explicitly and exclusively manages users of type "USER@your.domain". It ignores any service accounts and system accounts that dont fit this pattern.

It manages access via pre-defined roles, and menu driven selection.

![user modification screen showing dropdown of access levels](modifyuser.png)


# Security model at database
Human users are expected to log in to PostgreSQL using their standard email address and password. You will need to modify postgres's `pg_hba.conf` file to have a line like

    host    all       /^.+@your\.domain$    10.0.0.0/8   ldap ldapserver=ldap.your.domain ldapprefix="" ldapsuffix=""


You will probably also want to BLOCK non-ldap logins from all except designated app server networks.
eg:

    host    all       all                   10.9.9.0/24   scram-sha-256
    host    all       all                   0.0.0.0/0     reject


# Security model of app

There are multiple ways to potentially deploy the app. One way is to put it behind a proxy that only lets authorized users through, so the proxy is ultimately the security gate responsible.

You may also use the access control limits and SSO built into the app itself. It implements OpenID Connect. That being said:
**USE THIS CODE AT YOUR OWN RISK**. No liability is assumed, dont blame me if there are security issues with it. Security concious admins should only use this as an internal service behind a firewall, not as a publically facing service.

For full details of how to configure it for Microsoft Entra SSO or Google SSO, see [SSO-ENTRA.md](SSO-ENTRA.md) or [SSO-GOOGLE.md](SSO-GOOGLE.md).


## Deployment

Build the container image from the [Dockerfile](Dockerfile), or let CI build it. The GitHub Actions workflow publishes to `ghcr.io/<owner>/<repo>`, and the GitLab pipeline publishes to the project's container registry (`$CI_REGISTRY_IMAGE`). The app listens on port 8000.

The app is expected to run in Kubernetes, with its configuration kept in a key vault (such as Azure Key Vault, synced into the cluster as a Secret) and mounted read-only into the pod at `/run/secrets/postgres-user-control/config.json`. The file holds the PostgreSQL passwords and the identity provider's client secret, so it should not be stored in plain text anywhere else. A local configuration file is for development only; see [DEVELOPMENT.md](DEVELOPMENT.md). [CONFIG.md](CONFIG.md) describes the file and shows how to sync it from a key vault.

`GET /healthz` returns `200 ok` only after the initial PostgreSQL scan at startup has passed, and from then on reflects the most recent full scan (Rescan Users, or the rescan before each apply): if that scan failed, it returns `503`.

### Sign-in

Include an `entra` block or a `google` block in the configuration; the app uses whichever is present. It builds its sign-in callback URL from the request host and scheme, so register each public URL ending in `/auth/callback` with your provider. [SSO-ENTRA.md](SSO-ENTRA.md) covers the setup for Microsoft Entra, and [SSO-GOOGLE.md](SSO-GOOGLE.md) covers Google Workspace.

Every signed-in user can manage every PostgreSQL user, so limit who can sign in at the provider. Run a single replica: sign-in tokens are held in memory.

Code layout and internal behavior are in [ARCHITECTURE.md](ARCHITECTURE.md). Local developer setup and validation commands are in [DEVELOPMENT.md](DEVELOPMENT.md).
