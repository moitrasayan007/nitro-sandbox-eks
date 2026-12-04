# Nitro Sandboxes on EKS Auto Mode (AWS CDK)

An end-to-end project for [AWS Nitro Sandboxes](https://aws.amazon.com/blogs/compute/nitro-sandboxes-hardware-isolation-for-every-eks-pod-ecs-task-and-ec2-workload/). Each pod that opts in runs in its own hardware-isolated microVM, with its own kernel, on the Nitro hypervisor. The project uses an **EKS Auto Mode** cluster provisioned with **AWS CDK (TypeScript)** and covers both modes:

| Mode | RuntimeClass | Trust model | What this repo runs |
|---|---|---|---|
| **Isolated** | `isolated-sandbox` | Node is trusted; the *workload* is not | An untrusted-code runner, a kernel comparison, a privileged "escape attempt", and an offline (network-isolated) job |
| **Confidential** | `confidential-sandbox` | Even the node and cluster admins are untrusted | A signing service whose key KMS releases **only** to a sandbox running the exact attested Cedar policy, plus six positive and negative proofs |

```mermaid
flowchart LR
  subgraph CDK["AWS CDK"]
    direction TB
    C1["NitroSandbox-Cluster<br/>VPC · EKS Auto Mode (L1) · IAM · access entry"]
    C2["NitroSandbox-Confidential<br/>ECR (immutable) · S3 sealed secret ·<br/>KMS key gated on PCR17+PCR8 · Pod Identity"]
  end
  subgraph EKS["EKS Auto Mode cluster (k8s ≥ 1.36)"]
    direction TB
    N1["general-purpose node<br/>runc pods"]
    N2["sandbox-capable node (Nitro Enclaves on)<br/>┌ microVM: code-runner ┐ ┌ microVM: vault ┐"]
  end
  P["CI step: build → digest → eks-nitro-sandbox-genpolicy<br/>→ Cedar policy + PCR17"] -->|"-c pcr17=…"| C2
  P -->|"policy annotation"| N2
  N2 -->|"kms:Decrypt + Recipient(attestation doc)"| KMS[(KMS)]
  KMS -->|"CiphertextForRecipient<br/>(only if PCR17 & PCR8 match)"| N2
```

## Layout

```
bin/app.ts                     CDK app (two stacks)
lib/cluster-stack.ts           VPC + EKS Auto Mode cluster via CfnCluster (no kubectl Lambda)
lib/confidential-stack.ts      ECR, S3, attestation-gated KMS key, Pod Identity role/association
apps/vault/                    Confidential signing service (NSM attestation + KMS Recipient, stdlib CBOR/CMS)
manifests/isolated/            isolated-sandbox demos (kustomize)
manifests/confidential/        vault Deployment template + negative-test pod
scripts/                       deploy, policy generation, verification, teardown
test/                          CDK assertion tests
```

## Prerequisites

- An AWS account in a commercial Region, with credentials that can create VPC, EKS, IAM, KMS, S3, and ECR resources
- AWS CLI v2, Node.js 20+, kubectl 1.36+, Docker with `buildx`, Python 3.10+, `openssl`, `curl`
- To generate Cedar policies, `eks-nitro-sandbox-genpolicy` is downloaded and its signature checked automatically. It's a Linux binary: on Linux it runs natively, and on macOS it runs in an Amazon Linux container.

## Run it

```bash
export AWS_REGION=us-west-2
make install
make all            # or run the steps one at a time:
```

| Step | Command | Time | What happens |
|---|---|---|---|
| 1 | `make deploy` | ~15 min | Bootstraps CDK and deploys both stacks. Writes kubeconfig and waits for the `isolated-sandbox` and `confidential-sandbox` RuntimeClasses that Auto Mode ships. |
| 2 | `make enable-network-policy` | seconds | Turns on the VPC CNI network policy controller. Policies are enforced on the parent instance, outside every sandbox. |
| 3 | `make isolated` | ~3–5 min | Applies the isolated demos. The first sandbox pod makes Auto Mode launch a Nitro-Enclaves-enabled node. |
| 4 | `make verify-isolated` | ~2 min | Compares kernels and boot IDs, checks that the privileged pod can't see the kubelet, that the offline job has no network, and that the code runner can't reach the network. |
| 5 | `make confidential` | ~5 min | Builds the image, pins its digest, generates the Cedar policy, pins **PCR17** in the KMS key policy, seals a random key, and deploys the vault. |
| 6 | `make verify-confidential` | ~10 min | Runs the six attestation proofs (below). |
| — | `make destroy` | ~15 min | Removes everything. |

The only change a pod needs is one line:

```yaml
spec:
  runtimeClassName: isolated-sandbox   # or confidential-sandbox
```

## What `verify-confidential` proves

| # | Attempt | Expected | Enforced by |
|---|---|---|---|
| 1 | The attested vault pod signs a message | ✅ works, and its own PCR17 equals the pinned value | KMS `kms:RecipientAttestation:*` conditions |
| 2 | `kubectl exec` into the vault | ❌ denied | Cedar policy in the guest |
| 3 | **You**, the account admin, call `kms:Decrypt` | ❌ AccessDenied | Key policy `Deny` statements |
| 4 | Same service account and IAM role, from an *isolated* sandbox (no attestation) | ❌ AccessDenied | Key policy: the condition key is missing, so the Deny applies |
| 5 | Operator regenerates the policy with exec allowed | Pod runs and exec works, but ❌ KMS refuses because PCR17 changed | PCR17 pin |
| 6 | Operator points the pod at another bucket but keeps the old policy | ❌ the container never starts | Cedar admission pinning |

In short, holding the IAM role isn't enough, and neither is being a cluster admin. The key only reaches the exact pod spec that was measured.

## How the confidential pipeline fits together

The order matters, and it's why Kubernetes manifests aren't applied from CDK:

1. **Image → digest.** ECR tags are immutable, and the manifest references `repo@sha256:…`.
2. **Render the final pod spec, then generate the policy.** `eks-nitro-sandbox-genpolicy --profile confidential --with-pod-identity` pins the image digest, args, env, mounts, user, and capabilities. `--with-pod-identity` is required because the Pod Identity webhook adds its token volume *after* generation. The decoded policy is saved to `build/vault.cedar` for review.
3. **Pin PCR17.** The measurement is written to `cdk.context.json`, which you can commit in your own fork so the pinned value is versioned with your infrastructure. The script then runs `cdk deploy NitroSandbox-Confidential`. Until then, the key policy pins an all-zero placeholder, so it's fail-closed.
4. **Seal.** `openssl rand 32 | aws kms encrypt …` writes ciphertext to S3. The plaintext never touches disk.
5. **Deploy.** The pod generates an ephemeral RSA key and gets an attestation document from `/dev/nsm` that embeds the public key. It calls `kms:Decrypt` with `Recipient`, then unwraps the CMS envelope in memory (`apps/vault/attestation.py`).

Any change to the pod spec, including a new image, means repeating steps 2–5. `make confidential` is idempotent, so put it in CI.

**The key policy** (`lib/confidential-stack.ts`) has:
- an account statement for administration and `Encrypt`
- an `Allow` for the pod role, conditioned on `PCR17` and `PCR8:ServiceName = eks.amazonaws.com`
- two `Deny kms:Decrypt` for everyone using `StringNotEqualsIgnoreCase`. A request without attestation has no condition key, which makes the Deny match.
- `Deny kms:ReEncryptFrom`, so the secret can't be re-wrapped under a key you control

## Configuration

Settings go in `cdk.json` context, or `-c key=value` on the command line:

| Key | Default | Notes |
|---|---|---|
| `clusterName` | `nitro-sandbox` | Also used for the ECR repo and KMS alias names |
| `kubernetesVersion` | `1.36` | Synth fails below 1.36 |
| `natGateways` | `1` | Use one per AZ in production |
| `endpointPublicAccessCidrs` | `0.0.0.0/0` | Comma-separated. Lock this down. |
| `adminPrincipalArn` | derived from `aws sts get-caller-identity` | Override with `ADMIN_PRINCIPAL_ARN=…`. Use the IAM role ARN. |
| `pcr17` | written by `make confidential` | Stored in `cdk.context.json` |

## Cost

Nitro Sandboxes themselves cost nothing extra. You pay for the EKS control plane, the Auto Mode management fee on the nodes, the EC2 instances Auto Mode launches, one NAT gateway, and small amounts of KMS, S3, ECR, and CloudWatch Logs. Run `make destroy` when you're done.

## Sizing notes

- **Density:** total sandbox vCPUs can be at most 5× the node's vCPUs, and the number of sandboxes at most 5× vCPUs. Memory usually becomes the limit first.
- **SMT:** on Intel and AMD nodes, sandboxes get whole physical cores, so request CPU in multiples of 2. Graviton has one thread per core and isn't affected.
- `hostNetwork`, GPU passthrough, in-place resize, shared EBS, and in-tree volumes are unsupported. `emptyDir` usage reports as 0, so set `ephemeral-storage` requests and limits, as these manifests do.

## Hardening for production

- Pin the base image by digest and use exact `requirements.txt` versions, so rebuilds reproduce the same PCR17.
- Replace digest pinning with **AWS Signer**: `--require-any-signer <profile-arn>`. The pod role then needs `signer:GetRevocationStatus` and `signer:GetSigningProfile`.
- Protect the key policy itself, for example with an SCP that limits `kms:PutKeyPolicy` on this key to the pipeline role. Attestation is only as strong as whoever can edit the conditions.
- Make the API endpoint private, and use separate roles for platform admins and for the pipeline that pins PCR17.
- Even in isolated mode, attach a Cedar policy for guest-side controls. Without one, the built-in default allows everything.

## Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| Sandbox pod stuck `Pending` | Auto Mode won't provision for FIPS AMIs, GPU or Neuron instance types, multi-NUMA types, and (for now) `r5a`, `r5ad`, `m5ad`. Check `kubectl get nodeclaims` and the pod events. |
| `kubectl` returns Unauthorized after deploy | The access entry ARN must be the IAM *role* ARN. For SSO roles, set `ADMIN_PRINCIPAL_ARN` explicitly and redeploy. |
| Confidential pod denied at start | The spec was changed after policy generation, for example by a mutating webhook. Regenerate from the final spec. If kubelet-injected env vars are the issue, add `--allow-additional-env` (this weakens pinning). |
| `unseal failed … AccessDenied` | PCR17 doesn't match. Compare `curl :18080/attestation` with the `PinnedPcr17` stack output, then rerun `make confidential`. |
| SDK can't read `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE` | The policy was generated without `--with-pod-identity`. |
| `user requested specific architecture … for a non-index image` | Only pass `--image-architecture` for a multi-arch image index. This repo pushes a single-platform amd64 manifest, so it omits the flag. |
| `genpolicy_parse.py: missing …` | The genpolicy output format differs from what the parser expects. The raw output is in `build/*.genpolicy.{out,err}`; adjust the parser. |
| genpolicy can't pull from ECR | `scripts/genpolicy.sh` passes an ECR token through `DOCKER_CONFIG`. Set `GENPOLICY=/path/to/binary` to use your own setup. |

## Assumptions to know about

- **Untested here:** the project hasn't been deployed against a live account. The attestation, CBOR, and CMS code has offline unit tests (`make test`). The CDK tests and every script need `npm install` and AWS to run.
- **Guest-side NSM access** (`/dev/nsm`, ioctl `0xC0200A00`, CBOR `Attestation` request) isn't in the EKS guide. It follows the open-source Nitro Enclaves NSM API, as AWS's own [sample](https://github.com/aws-samples/sample-eks-nitro-sandbox) does.
- **genpolicy's output layout and registry-auth lookup** aren't fully documented. The parser and the auth wrapper are written to be tolerant, but those are the first places to look if step 5 fails.

## References

- Compute blog: [Nitro Sandboxes: hardware isolation for every EKS pod, ECS task, and EC2 workload](https://aws.amazon.com/blogs/compute/nitro-sandboxes-hardware-isolation-for-every-eks-pod-ecs-task-and-ec2-workload/)
- Containers blog: [Hardware-enforced workload isolation on Amazon EKS](https://aws.amazon.com/blogs/containers/aws-nitro-sandboxes-hardware-enforced-workload-isolation-on-amazon-eks/)
- EKS User Guide: [Sandboxing](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing.html), [isolated](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing-isolated-setup.html), [confidential](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing-confidential-setup.html), [considerations](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing-limitations.html), [binaries](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing-download-binaries.html)
- [Sandboxing blueprints](https://aws-samples.github.io/sample-eks-nitro-sandbox)
