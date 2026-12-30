#!/usr/bin/env bash
# End-to-end test: kind cluster + Secrets Store CSI Driver + this provider + fake Selectel backend.
set -euo pipefail

CLUSTER=${CLUSTER:-selectel-csi-e2e}
DRIVER_CHART_VERSION=1.6.2
KEEP_CLUSTER=${KEEP_CLUSTER:-0}
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

PF_PID=""
cleanup() {
  local code=$?
  [ -n "$PF_PID" ] && kill "$PF_PID" 2>/dev/null || true
  if [ "$KEEP_CLUSTER" != "1" ]; then
    kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
  fi
  exit "$code"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# wait_for <timeout seconds> <cmd...>: retry the command every 2 seconds until it succeeds.
wait_for() {
  local timeout=$1
  shift
  local deadline=$((SECONDS + timeout))
  until "$@"; do
    [ "$SECONDS" -lt "$deadline" ] || return 1
    sleep 2
  done
}

in_app() { kubectl -n e2e exec app -- cat "/mnt/secrets/$1"; }

file_is() { [ "$(in_app "$1" 2>/dev/null)" = "$2" ]; }

synced_password_is() {
  [ "$(kubectl -n e2e get secret app-db-synced -o jsonpath='{.data.password}' 2>/dev/null | base64 -d)" = "$1" ]
}

bad_mount_event() {
  kubectl -n e2e get events --field-selector involvedObject.name=bad,reason=FailedMount \
    -o jsonpath='{.items[*].message}'
}

bad_mount_unauthenticated() { grep -q Unauthenticated <<<"$(bad_mount_event)"; }

docker info >/dev/null 2>&1 || {
  echo "Docker daemon is not running" >&2
  exit 2
}

SEED='{"user":"app","password":"pw1"}'

kind create cluster --name "$CLUSTER" --wait 120s

make image IMAGE=selectel-csi-provider:e2e
docker buildx build --load -f e2e/fake-selectel/Dockerfile -t fake-selectel:e2e .
kind load docker-image selectel-csi-provider:e2e --name "$CLUSTER"
kind load docker-image fake-selectel:e2e --name "$CLUSTER"

helm upgrade --install csi-secrets-store secrets-store-csi-driver \
  --repo https://kubernetes-sigs.github.io/secrets-store-csi-driver/charts \
  --version "$DRIVER_CHART_VERSION" -n kube-system \
  --set syncSecret.enabled=true --set enableSecretRotation=true --set rotationPollInterval=5s --wait

kubectl apply -f e2e/manifests/fake-selectel.yaml
kubectl -n e2e rollout status deploy/fake-selectel

helm upgrade --install selectel-provider charts/secrets-store-csi-driver-provider-selectel -n kube-system \
  --set image.repository=selectel-csi-provider --set image.tag=e2e --set image.pullPolicy=Never --wait

kubectl apply -f e2e/manifests/credentials.yaml -f e2e/manifests/spc.yaml -f e2e/manifests/pods.yaml
kubectl -n e2e wait pod/app --for=condition=Ready --timeout=120s

file_is db.json "$SEED" || fail "db.json does not contain the seed JSON"
file_is db-password pw1 || fail "db-password is not pw1"
file_is db-v1 "$SEED" || fail "db-v1 does not contain the seed JSON"
wait_for 60 synced_password_is pw1 || fail "synced Secret app-db-synced does not hold pw1"

# Rotation: a new secret version appears, the pinned version stays.
kubectl -n e2e port-forward svc/fake-selectel 18081:8081 >/dev/null 2>&1 &
PF_PID=$!
wait_for 30 curl -sS -o /dev/null localhost:18081/ || fail "admin port-forward is not reachable"
curl -fsS -X PUT --data '{"user":"app","password":"pw2"}' localhost:18081/admin/secrets/app-db >/dev/null ||
  fail "cannot publish a new secret version"
wait_for 90 file_is db-password pw2 || fail "db-password was not rotated to pw2"
file_is db-v1 "$SEED" || fail "db-v1 changed after rotation"
wait_for 90 synced_password_is pw2 || fail "synced Secret app-db-synced was not rotated to pw2"

# Wrong credentials: the mount fails with Unauthenticated and the message does not leak the password.
wait_for 90 bad_mount_unauthenticated || fail "no FailedMount event with Unauthenticated for pod bad"
if grep -q wrong <<<"$(bad_mount_event)"; then
  fail "FailedMount event for pod bad leaks the password"
fi
phase=$(kubectl -n e2e get pod bad -o jsonpath='{.status.phase}')
[ "$phase" != "Running" ] || fail "pod bad is Running"

echo "E2E OK"
