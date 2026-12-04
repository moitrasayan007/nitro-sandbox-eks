#!/usr/bin/env bash
# Download + verify the Nitro Sandboxes runtime archive, which contains
# eks-nitro-sandbox-genpolicy. Follows "Download and verify the runtime binaries"
# in the EKS User Guide: signed SHA256SUM (P-384 key, SHA-384 digest) + checksums.
#
#   scripts/install-genpolicy.sh [x86_64|aarch64]   (default: this machine / docker's arch)
#   NITRO_SANDBOX_RUNTIME_VERSION=0.1.4274.0 to pin a release instead of "latest".
. "$(dirname "$0")/lib.sh"
need curl openssl tar

ARCH="${1:-$(uname -m)}"
case "$ARCH" in amd64|x86_64) ARCH=x86_64 ;; arm64|aarch64) ARCH=aarch64 ;; *) die "unsupported arch $ARCH" ;; esac
VERSION="${NITRO_SANDBOX_RUNTIME_VERSION:-latest}"
BASE="https://d1uvmbvklg8rt.cloudfront.net/$VERSION/$ARCH"
DEST="$TOOLS/nitro-sandboxes-runtime/$ARCH"

if [[ -x "$DEST/eks-nitro-sandbox-genpolicy" && "${FORCE:-0}" != 1 ]]; then
  log "genpolicy already installed at $DEST (FORCE=1 to reinstall)"; exit 0
fi

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
log "Downloading Nitro Sandboxes runtime ($VERSION, $ARCH)"
for f in nitro-sandboxes-runtime.tar.gz SHA256SUM SHA256SUM.sig; do curl -fsSLO "$BASE/$f"; done

cat > nitro-sandboxes-runtime-v1.pub <<'EOF'
-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAESqdVXO82n+Zh5+IFLh1xjmxZLkjjZWvf
DCS927SdVYjP0AZ92XCxS+ucrs9cjuNlTaDARTHov2XVfMVgau8TEPFKGDRmVZXJ
c25CVihKHLFK8T8hNMIL+fbGcvE2fwIO
-----END PUBLIC KEY-----
EOF

log "Verifying manifest signature"
openssl dgst -sha384 -verify nitro-sandboxes-runtime-v1.pub -signature SHA256SUM.sig SHA256SUM | grep -q 'Verified OK' \
  || die "SHA256SUM signature did not verify - do not use this download"

# Keep the downloaded (signed) manifest: the copy inside the archive is not the signed one.
cp SHA256SUM SHA256SUM.signed
tar -xzf nitro-sandboxes-runtime.tar.gz 2>/dev/null
cp SHA256SUM.signed SHA256SUM
log "Checking archive and binaries against the signed manifest"
sha256 -c SHA256SUM || die "checksum mismatch - do not use this download"

mkdir -p "$DEST"
cp eks-nitro-sandbox-genpolicy SHA256SUM SHA256SUM.sig "$DEST/"
chmod +x "$DEST/eks-nitro-sandbox-genpolicy"
ok "installed $DEST/eks-nitro-sandbox-genpolicy"
