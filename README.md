# PostgreSQL user control

- [PostgreSQL user control](#postgresql-user-control)
- [Security model at database](#security-model-at-database)
- [Security model of app](#security-model-of-app)
- [Deployment](#deployment)
  - [The easy way (Helm chart)](#the-easy-way-helm-chart)
  - [The hard way](#the-hard-way)
  - [App footprint](#app-footprint)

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

There are multiple ways to potentially deploy the app. One way is to put it behind a proxy that only lets authorized users through, so the proxy is ultimately the security gate responsible. (however, for logging purposes, the proxy must send the operator's email address in an `X-Forwarded-Email` header. Set `proxy_ip` and leave out the `entra` and `google` blocks to use this mode; see [CONFIG.md](CONFIG.md#proxy-mode))

You may also use the access control limits and SSO built into the app itself. It implements OpenID Connect. That being said:
**USE THIS CODE AT YOUR OWN RISK**. No liability is assumed, dont blame me if there are security issues with it. Security concious admins should only use this as an internal service behind a firewall, not as a publically facing service.

Include an `entra` block or a `google` block in the configuration; the app uses whichever is present. It builds its sign-in callback URL from the request host and scheme, so register each public URL ending in `/auth/callback` with your provider. For full details of how to configure it for Microsoft Entra SSO or Google SSO, see [SSO-ENTRA.md](SSO-ENTRA.md) or [SSO-GOOGLE.md](SSO-GOOGLE.md).

Every signed-in user can manage every PostgreSQL user, so limit who can sign in at the provider.


# Deployment

## The easy way (Helm chart)

A Helm chart is in [helm/](helm/); see [helm/README.md](helm/README.md)
for the quick-start on how to just use the container image that is auto-built from this repo.

(Now viewable in https://github.com/ppbrown/postgres-user-control/pkgs/container/postgres-user-control)

## The hard way

If you are building your own image, you should normally let CI build the container image from the Dockerfile. The GitHub Actions workflow publishes to `ghcr.io/<owner>/<repo>`

In contrast, the GitLab pipeline would publishes to the project's container registry defined by (`$CI_REGISTRY_IMAGE`). 

## App footprint
The app listens on port 8000. It is expected to run in Kubernetes, with its configuration kept in a key vault (such as Azure Key Vault, synced into the cluster as a Secret) and mounted read-only into the pod at `/run/secrets/postgres-user-control/config.json`. The file holds the PostgreSQL passwords and the identity provider's client secret, so it should not be stored in plain text anywhere else. 

[CONFIG.md](CONFIG.md) describes the file and shows how to sync it from a key vault.

The app does support a -config option, but that is intended for development only; see [DEVELOPMENT.md](DEVELOPMENT.md). 

Sign-in tokens are held in memory, so restarting the app signs everyone out.

Code layout and internal behavior are in [ARCHITECTURE.md](ARCHITECTURE.md). Local developer setup and validation commands are in [DEVELOPMENT.md](DEVELOPMENT.md).
