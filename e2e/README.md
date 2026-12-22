# e2e in kind

`make e2e` (or `bash e2e/kind.sh`) creates a kind cluster, installs Secrets Store CSI Driver and this provider,
and mounts secrets served by an in-memory fake of Keystone and Selectel Secrets Manager
(`e2e/fake-selectel`). It checks the mounted files, the synced Secret, rotation and the `Unauthenticated` error.

Requirements: Docker (running), `kind`, `kubectl`, `helm`, `curl`.

| Variable | Default | Meaning |
|---|---|---|
| `CLUSTER` | `selectel-csi-e2e` | kind cluster name |
| `KEEP_CLUSTER` | `0` | `1` keeps the cluster after the run |

The fake serves the API on `:8080` and its admin API (`PUT /admin/secrets/{key}`, `POST /admin/revoke`) on a separate
port `:8081`, so the admin API is not reachable from the address the provider uses.
The script exits with 2 if the Docker daemon is not running.
