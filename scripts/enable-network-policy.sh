#!/usr/bin/env bash
# Turn on the VPC CNI network policy controller (once per cluster) so the
# NetworkPolicy objects in manifests/ are enforced. Enforcement happens on the
# parent instance, outside every sandbox.
. "$(dirname "$0")/lib.sh"
need kubectl

if k -n kube-system get configmap amazon-vpc-cni >/dev/null 2>&1; then
  k -n kube-system patch configmap amazon-vpc-cni --type merge \
    -p '{"data":{"enable-network-policy-controller":"true"}}'
else
  k -n kube-system create configmap amazon-vpc-cni --from-literal=enable-network-policy-controller=true
fi
val="$(k -n kube-system get configmap amazon-vpc-cni -o jsonpath='{.data.enable-network-policy-controller}')"
[[ "$val" == "true" ]] && ok "network policy controller enabled" || die "could not enable network policy controller"
