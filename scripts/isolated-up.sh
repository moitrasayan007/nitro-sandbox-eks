#!/usr/bin/env bash
# Deploy the isolated-sandbox demos. The first sandbox pod makes Auto Mode
# launch a Nitro-Enclaves-enabled node, so allow a few minutes.
. "$(dirname "$0")/lib.sh"
need kubectl

log "Applying manifests/isolated"
k apply -k "$ROOT/manifests/isolated"

log "Waiting for pods (first sandbox node takes a few minutes to launch)"
k -n sandbox-demo wait --for=condition=Ready pod/shared-kernel pod/nitro-sandboxed --timeout=15m
k -n sandbox-demo rollout status deploy/code-runner --timeout=15m
k -n sandbox-lab wait --for=condition=Ready pod/escape-attempt --timeout=15m

k get pods -A -l 'app in (kernel-compare,code-runner,escape-attempt,offline-compute)' \
  -o custom-columns='NAMESPACE:.metadata.namespace,NAME:.metadata.name,RUNTIME:.spec.runtimeClassName,NODE:.spec.nodeName,STATUS:.status.phase'
ok "isolated demos running. Next: make verify-isolated"
