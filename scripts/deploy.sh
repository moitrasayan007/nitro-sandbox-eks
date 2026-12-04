#!/usr/bin/env bash
# Deploy both CDK stacks, wire up kubectl, and wait for the sandbox RuntimeClasses.
. "$(dirname "$0")/lib.sh"
need aws node npx kubectl python3

cd "$ROOT"
[[ -d node_modules ]] || { log "Installing npm dependencies"; npm install --no-fund --no-audit; }

log "Account $(account_id), region $AWS_REGION, cluster $CLUSTER_NAME"
log "Cluster admin principal: $(admin_principal_arn)"

log "Bootstrapping CDK (no-op if already done)"
cdk bootstrap "aws://$(account_id)/$AWS_REGION" >/dev/null

log "Deploying stacks (the EKS cluster takes ~10-15 minutes)"
cdk deploy --all --require-approval never

aws eks update-kubeconfig --region "$AWS_REGION" --name "$CLUSTER_NAME" --alias "$KCTX" >/dev/null
log "kubectl context: $KCTX"

log "Waiting for Auto Mode's sandbox RuntimeClasses"
for _ in $(seq 1 60); do
  k get runtimeclass isolated-sandbox confidential-sandbox >/dev/null 2>&1 && break
  sleep 10
done
k get runtimeclass isolated-sandbox confidential-sandbox \
  || die "sandbox RuntimeClasses not found - is the cluster on Kubernetes 1.36+ with Auto Mode enabled?"

log "Scheduling that the isolated-sandbox RuntimeClass applies to pods:"
k get runtimeclass isolated-sandbox -o jsonpath='{.scheduling}{"\n"}{.overhead}{"\n"}' || true
ok "cluster ready. Next: make enable-network-policy isolated verify-isolated"
