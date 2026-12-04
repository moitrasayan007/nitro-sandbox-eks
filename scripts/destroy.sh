#!/usr/bin/env bash
# Remove workloads first (so Auto Mode drains its nodes), then both stacks.
. "$(dirname "$0")/lib.sh"
need aws kubectl npx

log "Deleting demo namespaces"
k delete namespace sandbox-demo sandbox-lab confidential --ignore-not-found --wait=true --timeout=10m || \
  warn "namespace deletion did not finish; continuing"

log "Destroying CDK stacks"
cdk destroy --all --force
rm -rf "$BUILD"
ok "destroyed. The KMS key is scheduled for deletion (7-day window); ECR/S3 were emptied."
