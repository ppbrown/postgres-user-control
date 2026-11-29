# Helm chart

This chart runs postgres-user-control in Kubernetes as a single pod, with a Service on port 8000 and an optional Ingress.

## Install

1. Write `config.json` as described in [CONFIG.md](../CONFIG.md).
2. Store it in a Secret named `postgres-user-control` under the key `config.json`, in the namespace you install into. Create it by hand, or sync it from a key vault with External Secrets ([example](../CONFIG.md#example-eso-mapping)):

   ```sh
   kubectl create secret generic postgres-user-control --from-file=config.json
   ```

   The chart never creates this Secret, so the PostgreSQL passwords and client secret don't appear in Helm values.
3. Install the chart:

   ```sh
   helm install postgres-user-control oci://ghcr.io/ppbrown/charts/postgres-user-control -f my-values.yaml
   ```

   This installs the newest chart version. Add `--version <chart version>` to pick a specific one.

## Settings

All settings, with comments, are in [values.yaml](values.yaml). The ones you are most likely to change:

| Setting | Default | Notes |
|---|---|---|
| `image.tag` | `latest` | Set a version such as `1.2.3` to pin a release. |
| `configSecret` | `postgres-user-control` | Name of the Secret holding `config.json`. |
| `tls.selfSigned` | `true` | Serve HTTPS with a self-signed certificate generated at each startup, unless `config.json` sets its own TLS option. Set to `false` for plain HTTP. |
| `tls.selfSignedCN` | Service DNS name | Hostname in the self-signed certificate, such as `control.your.org`. |
| `scheme` | from `tls.selfSigned` | Scheme for the health check. Set to `HTTPS` only if `tls.selfSigned` is `false` but `config.json` sets a TLS option. |
| `readinessProbe.enabled` | `true` | Set to `false` when `config.json` sets `monitor_ip`, because `/healthz` then refuses Kubernetes' own checks. |
| `ingress.enabled` | `false` | While the app serves HTTPS, add your ingress controller's backend-protocol annotation, and don't verify the upstream certificate, since it changes at each restart. The Ingress must pass the original `Host` header and set `X-Forwarded-Proto: https` (see [CONFIG.md](../CONFIG.md#reverse-proxies-and-redirect-uris)). |
| `persistence.enabled` | `false` | A small volume for the Let's Encrypt cache. Needed only with `letsencrypt_host`. |

## Behavior

- **One pod only.** Sign-in sessions live in memory, so there is always exactly one replica, and an upgrade stops the old pod before starting the new one. Everyone is signed out on each restart.
- **Health checks.** Kubernetes sends traffic to the pod only while `/healthz` passes, which needs the last PostgreSQL scan to have succeeded. The pod is restarted only if port 8000 stops answering, so a PostgreSQL outage doesn't cause restarts.
- **Config changes.** Kubernetes updates the mounted Secret on its own within a minute or two. Press **Rescan Users** to apply server and role changes. Changes to sign-in or TLS settings need a restart: `kubectl rollout restart deployment/postgres-user-control` (with the release name used in step 3).
- **Security.** The pod runs as user 65532 with a read-only root filesystem and no Linux capabilities, and it gets no Kubernetes API token.
