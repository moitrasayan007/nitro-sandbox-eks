#!/usr/bin/env bash
# Prove the isolated-sandbox properties with observable checks.
. "$(dirname "$0")/lib.sh"
need kubectl
fails=0
check() { if eval "$2"; then ok "$1"; else bad "$1"; fails=$((fails + 1)); fi; }

field() { grep "^$2=" <<<"$1" | head -1 | cut -d= -f2-; }

log "1. Same image, different kernel"
shared="$(k -n sandbox-demo logs shared-kernel)"
boxed="$(k -n sandbox-demo logs nitro-sandboxed)"
printf '%-10s | %-45s | %s\n' field "shared-kernel (runc)" "nitro-sandboxed (isolated-sandbox)"
for f in kernel boot_id product cpus mem disks; do
  printf '%-10s | %-45.45s | %s\n' "$f" "$(field "$shared" "$f")" "$(field "$boxed" "$f")"
done
check "sandboxed pod has its own boot id (own kernel instance)" \
  '[[ "$(field "$shared" boot_id)" != "$(field "$boxed" boot_id)" ]]'

node_shared="$(k -n sandbox-demo get pod shared-kernel -o jsonpath='{.spec.nodeName}')"
node_boxed="$(k -n sandbox-demo get pod nitro-sandboxed -o jsonpath='{.spec.nodeName}')"
log "nodes: shared-kernel -> $node_shared, nitro-sandboxed -> $node_boxed"
k get node "$node_boxed" -L node.kubernetes.io/instance-type,kubernetes.io/arch,karpenter.sh/nodepool 2>/dev/null || true

log "2. Privileged + hostPID + hostPath:/ inside a sandbox"
lab="$(k -n sandbox-lab logs escape-attempt)"; echo "$lab"
check "privileged pod cannot see the node's kubelet" 'grep -Eq "kubelet visible\? : 0?$" <<<"$lab"'

log "3. Network-isolated job"
k -n sandbox-demo wait --for=condition=complete job/offline-compute --timeout=15m >/dev/null 2>&1 || true
job="$(k -n sandbox-demo logs job/offline-compute 2>/dev/null || true)"; echo "$job"
check "network-isolated sandbox has no network" 'grep -q "RESULT: network-isolated OK" <<<"$job"'

log "4. Code runner (sandboxed untrusted code + NetworkPolicy)"
netpol="$(k -n kube-system get configmap amazon-vpc-cni -o jsonpath='{.data.enable-network-policy-controller}' 2>/dev/null || true)"
[[ "$netpol" == "true" ]] || warn "network policy controller is off; run 'make enable-network-policy' or the egress check fails"
k -n sandbox-demo delete job code-runner-probe --ignore-not-found >/dev/null
k apply -f "$ROOT/manifests/isolated/tests/code-runner-probe.yaml" >/dev/null
k -n sandbox-demo wait --for=condition=complete job/code-runner-probe --timeout=5m >/dev/null 2>&1 || true
probe="$(k -n sandbox-demo logs job/code-runner-probe 2>/dev/null || true)"; echo "$probe"
check "code runner executes code, blocks egress, kills runaway code" \
  '[[ -n "$probe" ]] && ! grep -q "^FAIL" <<<"$probe"'

log "5. Runtime class on every demo pod"
k get pods -A -l 'app in (kernel-compare,code-runner,escape-attempt,offline-compute)' \
  -o custom-columns='NAME:.metadata.name,RUNTIME:.spec.runtimeClassName,NODE:.spec.nodeName'

(( fails == 0 )) && ok "all isolated-sandbox checks passed" || die "$fails check(s) failed"
