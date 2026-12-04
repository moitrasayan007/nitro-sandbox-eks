#!/usr/bin/env bash
# Prove the confidential-sandbox guarantees, positive and negative:
#   1. the attested pod can use the secret          (works)
#   2. kubectl exec into it                          (denied by Cedar policy)
#   3. you, the AWS admin, call kms:Decrypt          (denied by key policy)
#   4. same IAM role, but no attestation             (denied by key policy)
#   5. operator loosens the policy (allows exec)     (pod runs, exec works, KMS refuses: PCR17 changed)
#   6. operator edits the pod spec, keeps the policy (sandbox refuses to start the container)
. "$(dirname "$0")/lib.sh"
need aws kubectl curl python3
load_confidential_outputs
fails=0
check() { if eval "$2"; then ok "$1"; else bad "$1"; fails=$((fails + 1)); fi; }

cleanup() {
  [[ -n "${PF_PID:-}" ]] && kill "$PF_PID" 2>/dev/null || true
  k -n confidential delete pod same-role-no-attestation --ignore-not-found --wait=false >/dev/null 2>&1 || true
  k -n confidential delete deploy vault-debug vault-drift --ignore-not-found --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT

# ---------------------------------------------------------- preflight
# Without a running vault every "denied" check below would pass for the wrong reason.
[[ -f "$BUILD/vault.image" ]] || die "no vault build found - run 'make confidential' first"
aws s3api head-object --bucket "$SEALED_BUCKET" --key vault/signing-key.sealed >/dev/null 2>&1 \
  || die "sealed key not in s3://$SEALED_BUCKET - run 'make confidential' first"
ready="$(k -n confidential get deploy vault -o jsonpath='{.status.readyReplicas}' 2>/dev/null || true)"
[[ "${ready:-0}" -ge 1 ]] || die "deploy/vault is not ready - run 'make confidential' first"

# ---------------------------------------------------------------- 1
log "1. The attested pod uses the key"
k -n confidential port-forward svc/vault 18080:8080 >/dev/null 2>&1 & PF_PID=$!
for _ in $(seq 1 20); do curl -fs localhost:18080/livez >/dev/null 2>&1 && break; sleep 1; done
att="$(curl -fs localhost:18080/attestation || true)"; echo "$att"
measured="$(python3 -c 'import json,sys; print((json.load(sys.stdin).get("pcr17") or "").lower())' <<<"$att" 2>/dev/null || true)"
check "sandbox's own PCR17 equals the value pinned in the KMS key policy" '[[ -n "$measured" && "$measured" == "$PINNED_PCR17" ]]'
sig="$(curl -fs 'localhost:18080/sign?msg=hello' || true)"; echo "$sig"
check "vault signs with the unsealed key" 'grep -q hmac_sha256 <<<"$sig"'

# ---------------------------------------------------------------- 2
log "2. kubectl exec into the confidential pod"
check "exec is denied" '! k -n confidential exec deploy/vault -- python3 -c "print(1)" >/dev/null 2>&1'

# ---------------------------------------------------------------- 3
log "3. You (account admin) try to decrypt the sealed key"
aws s3 cp "s3://$SEALED_BUCKET/vault/signing-key.sealed" "$BUILD/sealed.check" --only-show-errors
out="$(aws kms decrypt --key-id "$KMS_KEY_ARN" --ciphertext-blob "fileb://$BUILD/sealed.check" \
        --encryption-context purpose=vault-signing-key --query KeyId --output text 2>&1 || true)"
echo "$out"
check "admin kms:Decrypt is denied" 'grep -q AccessDenied <<<"$out"'
rm -f "$BUILD/sealed.check"

# ---------------------------------------------------------------- 4
log "4. Same service account / IAM role, isolated sandbox, no attestation"
render "$ROOT/manifests/confidential/tests/no-attestation.yaml.tpl" | k apply -f - >/dev/null
phase="$(wait_for_pod_phase confidential test=no-attestation 900)"
out="$(k -n confidential logs same-role-no-attestation 2>/dev/null || true)"; echo "$out"
check "IAM permission alone does not release the key (phase=$phase)" 'grep -q "denied without attestation" <<<"$out"'

# ---------------------------------------------------------------- 5
log "5. Operator 'debug build': regenerate the policy with exec allowed, deploy it"
IMAGE="$(cat "$BUILD/vault.image")"; export IMAGE APP_NAME=vault-debug
CEDAR_POLICY="" render "$ROOT/manifests/confidential/vault.yaml.tpl" > "$BUILD/vault-debug.unsigned.yaml"
generate_policy "$BUILD/vault-debug.unsigned.yaml" "$BUILD/vault-debug" --allow-exec-all-for-container vault
CEDAR_POLICY="$(cat "$BUILD/vault-debug.policy.b64")" render "$ROOT/manifests/confidential/vault.yaml.tpl" | k apply -f - >/dev/null
log "waiting for vault-debug to try (and fail) to unseal..."
logs=""
for _ in $(seq 1 90); do
  logs="$(k -n confidential logs deploy/vault-debug 2>/dev/null || true)"
  grep -q "unseal failed" <<<"$logs" && break
  sleep 10
done
grep "unseal failed" <<<"$logs" | head -2
check "loosened policy => different PCR17 => KMS refuses" 'grep -q "AccessDenied" <<<"$logs" && ! grep -q "signing key unsealed" <<<"$logs"'
check "...even though exec now works (the operator got a shell, not the key)" \
  'k -n confidential exec deploy/vault-debug -- python3 -c "print(1)" >/dev/null 2>&1'

# ---------------------------------------------------------------- 6
log "6. Operator redirects the pod to another bucket but keeps the original policy"
export APP_NAME=vault-drift
CEDAR_POLICY="" render "$ROOT/manifests/confidential/vault.yaml.tpl" > "$BUILD/vault-drift.unsigned.yaml"
generate_policy "$BUILD/vault-drift.unsigned.yaml" "$BUILD/vault-drift"
CEDAR_POLICY="$(cat "$BUILD/vault-drift.policy.b64")" SEALED_BUCKET="attacker-controlled-bucket" \
  render "$ROOT/manifests/confidential/vault.yaml.tpl" | k apply -f - >/dev/null
started=no; reason=""
for _ in $(seq 1 90); do
  st="$(k -n confidential get pod -l app=vault-drift -o jsonpath='{.items[0].status.containerStatuses[0].state}' 2>/dev/null || true)"
  [[ "$st" == *running* ]] && { started=yes; break; }
  reason="$(k -n confidential get pod -l app=vault-drift \
            -o jsonpath='{.items[0].status.containerStatuses[0].state.waiting.reason}' 2>/dev/null || true)"
  [[ -n "$reason" && "$reason" != ContainerCreating && "$reason" != PodInitializing ]] && break
  # some runtimes report sandbox-level failures only as pod events
  k -n confidential get events --field-selector type=Warning 2>/dev/null | grep -q 'vault-drift.*Failed' \
    && { reason="${reason:-FailedEvent}"; break; }
  sleep 10
done
k -n confidential get events --field-selector type=Warning --sort-by=.lastTimestamp 2>/dev/null \
  | grep vault-drift | tail -3 || true
check "spec drift is refused at admission inside the sandbox (reason=${reason:-none})" \
  '[[ "$started" == no && -n "$reason" ]]'

(( fails == 0 )) && ok "all confidential-sandbox checks passed" || die "$fails check(s) failed"
