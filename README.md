# secrets-store-csi-driver-provider-selectel

A [Secrets Store CSI Driver](https://secrets-store-csi-driver.sigs.k8s.io/) provider for
[Selectel Secrets Manager](https://docs.selectel.ru/). It mounts secrets as files into pods and can
sync them into Kubernetes `Secret` objects.

## Requirements

- Secrets Store CSI Driver 1.6 or newer, installed with the same `providersDir` as this chart
  (default `/var/run/secrets-store-csi-providers`).
- `syncSecret.enabled=true` in the driver, if you use `secretObjects`.
- `enableSecretRotation=true` and `rotationPollInterval` in the driver, if you need rotation.

## Installation

The container image is not published yet. Build it, push it to a registry your cluster can pull from, and pass it
to the chart. `make image` builds for the platform of the build machine.

```bash
make image IMAGE=<registry>/secrets-store-csi-driver-provider-selectel:<tag>
docker push <registry>/secrets-store-csi-driver-provider-selectel:<tag>

helm install selectel-csi-provider charts/secrets-store-csi-driver-provider-selectel \
  --namespace kube-system \
  --set image.repository=<registry>/secrets-store-csi-driver-provider-selectel \
  --set image.tag=<tag>
```

By default the container runs as root: the image sets no other user and the chart sets no security context. Change
this with `securityContext.pod` and `securityContext.container`; the provider must still be able to create its
socket in `providersDir` on the node.

Chart values: `image.repository`, `image.tag` (defaults to the chart `appVersion`), `image.pullPolicy`,
`providersDir`, `healthPort` (`8080`), `logLevel` (`info`), `goMemLimit` (`80MiB`, the soft memory limit of Go: keep
it below `resources.limits.memory`), `resources`, `nodeSelector`, `tolerations`,
`affinity`, `podAnnotations`, `priorityClassName`, `securityContext.pod`, `securityContext.container`,
`serviceAccount.create`, `serviceAccount.name`. See `values.yaml` for the defaults.

## Credentials

Create a Selectel service user. The provider authenticates through Keystone with a password grant:
`accountID` is the account (domain) and `projectID` is the project that owns the secrets. The address of
the Secrets Manager API is taken from the Keystone catalog. Tokens are reused between mounts.

Store the user name and password in a `Secret` with keys `username` and `password`, in the namespace of the pods
that reference it through `nodePublishSecretRef`:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: selectel-creds
  namespace: <namespace>
stringData:
  username: <service-user-name>
  password: <service-user-password>
```

## Usage

```yaml
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata:
  name: selectel-secrets
  namespace: <namespace>
spec:
  provider: selectel
  parameters:
    accountID: "<account-id>"
    projectID: "<project-uuid>"
    objects: |
      - key: db-creds
        version: latest
        fileName: db.json
      - key: db-creds
        version: latest
        property: password
        fileName: db-password
  secretObjects:
    - secretName: db-creds-synced
      type: Opaque
      data:
        - objectName: db-password
          key: password
```

Pod:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: app
  namespace: <namespace>
spec:
  containers:
    - name: app
      image: busybox:1.37
      command: ["sleep", "3600"]
      volumeMounts:
        - name: secrets
          mountPath: /mnt/secrets
          readOnly: true
  volumes:
    - name: secrets
      csi:
        driver: secrets-store.csi.k8s.io
        readOnly: true
        volumeAttributes:
          secretProviderClass: selectel-secrets
        nodePublishSecretRef:
          name: selectel-creds
```

A runnable example against a fake Selectel API is in [`e2e/manifests/`](e2e/manifests/).

## SecretProviderClass parameters

| Parameter | Required | Default | Description |
| --- | --- | --- | --- |
| `accountID` | yes | | Selectel account (Keystone domain). |
| `projectID` | yes | | Project that owns the secrets. |
| `objects` | yes | | YAML list of secrets to mount, see below. |
| `authURL` | no | `https://cloud.api.selcloud.ru/identity/v3` | Keystone v3 endpoint, including `/v3`. |
| `caBundle` | no | system roots | PEM bundle for TLS to Keystone and the Secrets Manager API. |

File permissions come from the driver (`permission` of the mount request, a decimal mode in 0..511);
the default is `0644`.

## Objects

`objects` is a YAML list. Unknown fields are rejected.

| Field | Required | Description |
| --- | --- | --- |
| `key` | yes | Secret key in Secrets Manager. |
| `version` | no | `latest` (default, case-insensitive) or a version number, starting at 1. |
| `property` | no | [gjson](https://github.com/tidwall/gjson) path into a JSON value; empty means the whole value. |
| `fileName` | no | File name in the volume; defaults to `key`. |

`fileName` rules: no `/`, `\` or control characters, no leading or trailing whitespace, not `.`, must not start
with `..`, and must be unique among the objects. A `key` that breaks these rules needs an explicit `fileName`.

## Rotation

The provider reports the secret version number as `ObjectVersion.version`. With rotation enabled, the
driver remounts the volume and updates files (and synced Secrets) when the version changes. Objects with a
fixed `version` do not change. Successful mounts are logged at `debug` level (`logLevel=debug`), failed ones at `warn`.

## Mount errors

| gRPC code | Cause |
| --- | --- |
| `InvalidArgument` | Invalid parameters, objects, permission, `caBundle` or missing `username`/`password`. |
| `Unauthenticated` | Keystone rejected the credentials, or Secrets Manager rejected a newly issued token. |
| `NotFound` | Secret, version or `property` not found. |
| `Internal` | Any other failure, e.g. network or API errors, or a response that is not from the API, including a 404 of a gateway. |

Requests that fail with throttling, a server error or a network error are retried twice, one second
apart. A token rejected by Secrets Manager is replaced and the request is repeated once.

Errors never contain the password, tokens or secret values.

## Limitations

- Read-only: the provider never writes to Secrets Manager.
- Synced Kubernetes Secrets must stay within 1 MiB in total.
- All files of one mount together must fit into the driver's gRPC message limit, 4 MiB by default (`--max-call-recv-msg-size`).
- Only username/password credentials from a `Secret`; workload identity is not supported.

## Development

```bash
make             # list targets
make build       # bin/provider
make test        # go test -race ./...
make lint        # golangci-lint (vet, staticcheck, gosec, misspell, gofmt, goimports, ...)
make fmt         # format the code
make licenses    # licenses of the dependencies shipped in the binary
make actionlint  # GitHub Actions workflows
make helm-lint   # helm lint and template checks
make check       # all of the above checks, no Docker needed
make image       # docker image
make e2e         # kind-based end-to-end test, see e2e/README.md
```

Tools (golangci-lint, go-licenses, actionlint) run through `go run` with versions pinned in the `Makefile`.
CI (`.github/workflows/ci.yml`) runs lint, licenses, actionlint, test, helm lint and the image build; e2e is run locally.
