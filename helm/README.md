# Helm chart

This chart runs postgres-user-control in Kubernetes as a single pod, with a Service on port 8000 and an optional Ingress.

## Install

Note: These steps use the namespace `postgres-user-control`. To use another, change it in every command.

1. Write a temporary `config.json` as described in [CONFIG.md](../CONFIG.md).
2. Store its contents in a Secret named `postgres-user-control` under the key `config.json`, in the app's namespace. This can be done by either creating it by hand as shown below...

   ```sh
   NS=postgres-user-control
   kubectl create namespace $NS 
   kubectl -n $NS create secret generic $NS --from-file=config.json
   ```
   
   ... or via sync from a key vault with External Secrets ([example](../CONFIG.md#example-eso-mapping)):

  

3. Install the chart:

   ```sh
   #This is a single line
   helm install -n postgres-user-control postgres-user-control oci://ghcr.io/ppbrown/charts/postgres-user-control -f my-values.yaml
   ```

   `-f my-values.yaml` is optional.

## Settings

All changeable settings are in [values.yaml](values.yaml), with comments.

## Ingress

To have the chart create a new Ingress to accept traffic, set its hostname, either with an override values.yaml or directly on the command line as follows:

```sh
helm install ... --set ingress.host=control.your.org
```

This Ingress is set up for Traefik, the default in k3s, RKE2, and Rancher Desktop. Other ingress controllers need the steps in [Using your own Ingress](#using-your-own-ingress). Register `https://control.your.org/auth/callback` with your SSO provider, as described in [SSO-ENTRA.md](../SSO-ENTRA.md) or [SSO-GOOGLE.md](../SSO-GOOGLE.md).

The IP address to put in DNS is in the ADDRESS column of `kubectl -n postgres-user-control get ingress`.

## Using your own Ingress

- Route to the Service `postgres-user-control`, port 8000.
- Connect over HTTPS, without verifying the certificate.
- Make sure it passes the original `Host` header.

## Behavior

- **One pod only.** Sign-in sessions live in memory, so there is always exactly one replica, and an upgrade stops the old pod before starting the new one. Everyone is signed out on each restart.
- **Health checks.** Kubernetes sends traffic to the pod only while `/healthz` passes, which needs the last PostgreSQL scan to have succeeded. The pod is restarted only if port 8000 stops answering, so a PostgreSQL outage doesn't cause restarts.
- **Config changes.** Kubernetes updates the mounted Secret on its own within a minute or two. Press **Rescan Users** to apply server and role changes. Changes to sign-in or TLS settings need a restart: `kubectl -n postgres-user-control rollout restart deployment/postgres-user-control` (with the release name used in step 3).
- **Security.** The pod runs as user 65532 with a read-only root filesystem and no Linux capabilities, and it gets no Kubernetes API token.

## Maintainer note: when the chart is published

[chart.yml](../.github/workflows/chart.yml) pushes the chart to `oci://ghcr.io/<owner>/charts/postgres-user-control` when:

- a push to `main` changes anything under `helm/`, or
- you run the "Helm chart" workflow manually from the Actions tab.

The published version is `version:` in [Chart.yaml](Chart.yaml). Bump it for each release; publishing the same version again silently replaces it. Version tags (`v*`) don't publish the chart; they only publish the container image.
