#!/usr/bin/env bash
# The confidential pipeline, in the order the EKS guide requires:
#   build+push image -> render final spec (digest-pinned) -> generate Cedar policy
#   -> pin PCR17 in the KMS key policy (CDK) -> seal the secret -> deploy the pod.
. "$(dirname "$0")/lib.sh"
need aws docker kubectl python3 openssl npx
load_confidential_outputs

# ------------------------------------------------------------ 1. image
src_hash="$(cd "$ROOT/apps/vault" && find . -type f ! -path './tests/*' ! -name '*.pyc' | LC_ALL=C sort \
            | xargs cat | sha256 | cut -c1-12)"
TAG="v-$src_hash"
log "ECR login $REGISTRY"
aws ecr get-login-password | docker login --username AWS --password-stdin "$REGISTRY" >/dev/null

if aws ecr describe-images --repository-name "$REPO_NAME" --image-ids imageTag="$TAG" >/dev/null 2>&1; then
  log "Image $REPO_URI:$TAG already pushed (tags are immutable)"
else
  log "Building + pushing $REPO_URI:$TAG (linux/amd64, single manifest)"
  docker buildx build --platform linux/amd64 --provenance=false --sbom=false \
    -t "$REPO_URI:$TAG" --push "$ROOT/apps/vault"
fi
DIGEST="$(aws ecr describe-images --repository-name "$REPO_NAME" --image-ids imageTag="$TAG" \
          --query 'imageDetails[0].imageDigest' --output text)"
export IMAGE="$REPO_URI@$DIGEST"
log "Image pinned by digest: $IMAGE"
echo "$IMAGE" > "$BUILD/vault.image"

# ------------------------------------------------- 2. render + 3. policy
export APP_NAME=vault
CEDAR_POLICY="" render "$ROOT/manifests/confidential/vault.yaml.tpl" > "$BUILD/vault.unsigned.yaml"
generate_policy "$BUILD/vault.unsigned.yaml" "$BUILD/vault"
PCR17="$(cat "$BUILD/vault.pcr17")"
CEDAR_POLICY="$(cat "$BUILD/vault.policy.b64")" render "$ROOT/manifests/confidential/vault.yaml.tpl" > "$BUILD/vault.yaml"
log "Cedar policy for review: $BUILD/vault.cedar"

# -------------------------------------------------- 4. pin PCR17 in KMS
if [[ "$PCR17" != "$PINNED_PCR17" ]]; then
  log "Pinning PCR17=$PCR17 in the KMS key policy (was ${PINNED_PCR17:0:16}...)"
  set_ctx_value pcr17 "$PCR17"   # versioned in cdk.context.json, so later deploys keep it
  cdk deploy "$CONFIDENTIAL_STACK" --exclusively --require-approval never
else
  log "KMS key policy already pins PCR17=$PCR17"
fi

# ----------------------------------------------------- 5. seal secret
OBJ="vault/signing-key.sealed"
if aws s3api head-object --bucket "$SEALED_BUCKET" --key "$OBJ" >/dev/null 2>&1; then
  log "Sealed signing key already present: s3://$SEALED_BUCKET/$OBJ"
else
  log "Generating a random 32-byte signing key and sealing it with KMS (plaintext is never written to disk)"
  openssl rand 32 \
    | aws kms encrypt --key-id "$KMS_KEY_ARN" --plaintext fileb:///dev/stdin \
        --encryption-context purpose=vault-signing-key --query CiphertextBlob --output text \
    | python3 -c 'import base64,sys; sys.stdout.buffer.write(base64.b64decode(sys.stdin.read()))' \
    > "$BUILD/signing-key.sealed"
  aws s3 cp "$BUILD/signing-key.sealed" "s3://$SEALED_BUCKET/$OBJ" --only-show-errors
fi

# ---------------------------------------------------------- 6. deploy
log "Deploying the confidential vault"
k apply -f "$ROOT/manifests/confidential/base.yaml"
k apply -f "$BUILD/vault.yaml"
if ! k -n confidential rollout status deploy/vault --timeout=15m; then
  k -n confidential describe pod -l app=vault | tail -30 >&2
  k -n confidential logs -l app=vault --tail=30 >&2 || true
  die "vault did not become ready (see events/logs above; README > Troubleshooting)"
fi
k -n confidential logs -l app=vault --tail=20
ok "vault unsealed its key inside a confidential sandbox. Next: make verify-confidential"
