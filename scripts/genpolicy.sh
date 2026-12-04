#!/usr/bin/env bash
# Run eks-nitro-sandbox-genpolicy with registry credentials for ECR.
#   scripts/genpolicy.sh [genpolicy flags...] <manifest under build/>
#
# - GENPOLICY=/path/to/eks-nitro-sandbox-genpolicy  use your own binary.
# - Linux: runs the verified binary from .tools/ (installed on demand).
# - macOS/other: the binary is Linux-only, so it runs in an Amazon Linux
#   container with build/ mounted at /work.
#
# genpolicy pulls the image config/layers to pin them, so it needs to read
# the private ECR repo. A throwaway DOCKER_CONFIG with an ECR token is made
# for each run (the usual docker-config lookup used by OCI clients).
. "$(dirname "$0")/lib.sh"

args=("$@")
manifest="${args[${#args[@]}-1]}"
[[ "$(cd "$(dirname "$manifest")" && pwd)" == "$BUILD" ]] || die "manifest must be inside $BUILD"

registry="${REGISTRY:-$(account_id).dkr.ecr.$AWS_REGION.amazonaws.com}"
cfg="$(mktemp -d)"; trap 'rm -rf "$cfg"' EXIT
token="$(aws ecr get-login-password --region "$AWS_REGION")"
python3 - "$cfg/config.json" "$registry" "$token" <<'EOF'
import base64, json, sys
path, registry, token = sys.argv[1:4]
auth = base64.b64encode(f"AWS:{token}".encode()).decode()
json.dump({"auths": {registry: {"auth": auth}, f"https://{registry}": {"auth": auth}}}, open(path, "w"))
EOF
chmod 600 "$cfg/config.json"

if [[ -n "${GENPOLICY:-}" ]]; then
  DOCKER_CONFIG="$cfg" REGISTRY_AUTH_FILE="$cfg/config.json" exec "$GENPOLICY" "${args[@]}"
fi

if [[ "$(uname -s)" == Linux ]]; then
  arch="$(uname -m)"; bin="$TOOLS/nitro-sandboxes-runtime/$arch/eks-nitro-sandbox-genpolicy"
  [[ -x "$bin" ]] || "$ROOT/scripts/install-genpolicy.sh" "$arch" >&2
  DOCKER_CONFIG="$cfg" REGISTRY_AUTH_FILE="$cfg/config.json" exec "$bin" "${args[@]}"
fi

need docker
arch="$(docker info --format '{{.Architecture}}' 2>/dev/null || echo x86_64)"
case "$arch" in arm64|aarch64) arch=aarch64 ;; *) arch=x86_64 ;; esac
bindir="$TOOLS/nitro-sandboxes-runtime/$arch"
[[ -x "$bindir/eks-nitro-sandbox-genpolicy" ]] || "$ROOT/scripts/install-genpolicy.sh" "$arch" >&2

args[${#args[@]}-1]="/work/$(basename "$manifest")"
exec docker run --rm -i \
  -v "$BUILD:/work" -v "$bindir:/opt/genpolicy:ro" -v "$cfg:/root/.docker:ro" \
  -e DOCKER_CONFIG=/root/.docker -e REGISTRY_AUTH_FILE=/root/.docker/config.json \
  -w /work public.ecr.aws/amazonlinux/amazonlinux:2023 \
  /opt/genpolicy/eks-nitro-sandbox-genpolicy "${args[@]}"
