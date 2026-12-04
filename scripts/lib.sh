# shellcheck shell=bash
# Shared helpers. Source from other scripts: . "$(dirname "$0")/lib.sh"
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="$ROOT/build"
TOOLS="$ROOT/.tools"
mkdir -p "$BUILD"

c_bold=$'\033[1m'; c_green=$'\033[32m'; c_red=$'\033[31m'; c_yellow=$'\033[33m'; c_off=$'\033[0m'
log()  { printf '%s==>%s %s\n' "$c_bold" "$c_off" "$*" >&2; }
ok()   { printf '%sPASS%s %s\n' "$c_green" "$c_off" "$*" >&2; }
bad()  { printf '%sFAIL%s %s\n' "$c_red" "$c_off" "$*" >&2; }
warn() { printf '%sWARN%s %s\n' "$c_yellow" "$c_off" "$*" >&2; }
die()  { bad "$*"; exit 1; }

need() { for t in "$@"; do command -v "$t" >/dev/null 2>&1 || die "'$t' is required but not installed"; done; }

sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

ctx_value() { # read a key from cdk.context.json, then cdk.json
  python3 - "$ROOT" "$1" <<'EOF'
import json, os, sys
root, key = sys.argv[1], sys.argv[2]
for f in ("cdk.context.json", "cdk.json"):
    p = os.path.join(root, f)
    if os.path.exists(p):
        d = json.load(open(p))
        d = d.get("context", d) if f == "cdk.json" else d
        if key in d:
            print(d[key]); break
EOF
}

set_ctx_value() { # persist a value in cdk.context.json (commit this file)
  python3 - "$ROOT/cdk.context.json" "$1" "$2" <<'EOF'
import json, os, sys
path, key, value = sys.argv[1:4]
d = json.load(open(path)) if os.path.exists(path) else {}
d[key] = value
json.dump(d, open(path, "w"), indent=2, sort_keys=True)
open(path, "a").write("\n")
EOF
}

CLUSTER_NAME="${CLUSTER_NAME:-$(ctx_value clusterName)}"
AWS_REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-$(aws configure get region 2>/dev/null || true)}}"
[[ -n "$AWS_REGION" ]] || die "Set AWS_REGION (or configure a default region)"
export AWS_REGION AWS_DEFAULT_REGION="$AWS_REGION" CDK_DEFAULT_REGION="$AWS_REGION"

CLUSTER_STACK=NitroSandbox-Cluster
CONFIDENTIAL_STACK=NitroSandbox-Confidential
KCTX="${KUBE_CONTEXT:-$CLUSTER_NAME}"
k() { kubectl --context "$KCTX" "$@"; }

account_id() { aws sts get-caller-identity --query Account --output text; }

admin_principal_arn() {
  if [[ -n "${ADMIN_PRINCIPAL_ARN:-}" ]]; then echo "$ADMIN_PRINCIPAL_ARN"; return; fi
  local arn; arn="$(aws sts get-caller-identity --query Arn --output text)"
  if [[ "$arn" == *":assumed-role/"* ]]; then
    # arn:aws:sts::123:assumed-role/RoleName/session -> arn:aws:iam::123:role/RoleName
    local part acct role
    part="$(cut -d: -f2 <<<"$arn")"; acct="$(cut -d: -f5 <<<"$arn")"; role="$(cut -d/ -f2 <<<"$arn")"
    echo "arn:${part}:iam::${acct}:role/${role}"
  else
    echo "$arn"
  fi
}

cdk() {
  (cd "$ROOT" && npx --no-install cdk "$@" \
    -c clusterName="$CLUSTER_NAME" \
    -c adminPrincipalArn="$(admin_principal_arn)")
}

stack_output() { # stack key
  aws cloudformation describe-stacks --stack-name "$1" \
    --query "Stacks[0].Outputs[?OutputKey=='$2'].OutputValue" --output text
}

load_confidential_outputs() {
  REPO_URI="$(stack_output "$CONFIDENTIAL_STACK" RepositoryUri)"
  SEALED_BUCKET="$(stack_output "$CONFIDENTIAL_STACK" BucketName)"
  KMS_KEY_ARN="$(stack_output "$CONFIDENTIAL_STACK" KeyArn)"
  PINNED_PCR17="$(stack_output "$CONFIDENTIAL_STACK" PinnedPcr17)"
  REGISTRY="${REPO_URI%%/*}"
  REPO_NAME="${REPO_URI#*/}"
  [[ -n "$REPO_URI" && "$REPO_URI" != "None" ]] || die "Stack $CONFIDENTIAL_STACK not deployed. Run: make deploy"
  export REPO_URI SEALED_BUCKET KMS_KEY_ARN PINNED_PCR17 REGISTRY REPO_NAME AWS_REGION
}

# Render a ${VAR} template. CEDAR_POLICY unset/empty => policy lines dropped.
render() { python3 "$ROOT/scripts/render.py" "$1"; }

# Run eks-nitro-sandbox-genpolicy on a rendered manifest.
#   generate_policy <manifest> <out-prefix> [extra genpolicy flags...]
# Writes <out-prefix>.policy.b64, <out-prefix>.pcr17, <out-prefix>.cedar (decoded, for review).
generate_policy() {
  local manifest="$1" prefix="$2"; shift 2
  log "Generating Cedar policy for $(basename "$manifest") $*"
  # No --image-architecture: the image is pushed as a single-platform manifest
  # (buildx --provenance=false), and genpolicy only accepts that flag for a
  # multi-arch image index ("specific architecture ... for a non-index image").
  if ! "$ROOT/scripts/genpolicy.sh" --profile confidential --with-pod-identity \
        "$@" "$manifest" >"$prefix.genpolicy.out" 2>"$prefix.genpolicy.err"; then
    cat "$prefix.genpolicy.err" >&2
    die "eks-nitro-sandbox-genpolicy failed"
  fi
  python3 "$ROOT/scripts/genpolicy_parse.py" "$prefix.genpolicy.out" "$prefix.genpolicy.err" "$prefix"
}

wait_for_pod_phase() { # ns selector timeout_s -> prints phase
  local ns="$1" sel="$2" deadline=$((SECONDS + $3)) phase=""
  while (( SECONDS < deadline )); do
    phase="$(k -n "$ns" get pod -l "$sel" -o jsonpath='{.items[0].status.phase}' 2>/dev/null || true)"
    [[ "$phase" == "Succeeded" || "$phase" == "Failed" ]] && break
    sleep 5
  done
  echo "$phase"
}
