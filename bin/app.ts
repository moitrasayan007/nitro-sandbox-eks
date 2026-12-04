#!/usr/bin/env node
import * as cdk from 'aws-cdk-lib';
import { ClusterStack } from '../lib/cluster-stack';
import { ConfidentialStack } from '../lib/confidential-stack';

const app = new cdk.App();

const ctx = (key: string): string | undefined => {
  const v = app.node.tryGetContext(key);
  return v === undefined || v === null || v === '' ? undefined : String(v);
};

const env = {
  account: process.env.CDK_DEFAULT_ACCOUNT,
  region: process.env.CDK_DEFAULT_REGION,
};

const clusterName = ctx('clusterName') ?? 'nitro-sandbox';

// Stack 1: VPC + EKS Auto Mode cluster. Nitro Sandbox support is built into
// Auto Mode: the isolated-sandbox and confidential-sandbox RuntimeClasses ship
// with every cluster on Kubernetes 1.36+, so there is no add-on or AMI to manage.
const clusterStack = new ClusterStack(app, 'NitroSandbox-Cluster', {
  env,
  clusterName,
  kubernetesVersion: ctx('kubernetesVersion') ?? '1.36',
  adminPrincipalArn: ctx('adminPrincipalArn'),
  natGateways: Number(ctx('natGateways') ?? '1'),
  endpointPublicAccessCidrs: (ctx('endpointPublicAccessCidrs') ?? '0.0.0.0/0')
    .split(',')
    .map((c) => c.trim())
    .filter(Boolean),
  description: 'Nitro Sandboxes on EKS Auto Mode - network and cluster',
});

// Stack 2: everything the confidential workload needs on the AWS side:
// ECR repo, the sealed-secret bucket, the attestation-gated KMS key, and the
// Pod Identity role/association. Re-deployed with -c pcr17=<value> each time
// the workload's Cedar policy changes, which only updates the key policy.
const confidential = new ConfidentialStack(app, 'NitroSandbox-Confidential', {
  env,
  clusterName,
  namespace: 'confidential',
  serviceAccount: 'vault',
  pcr17: ctx('pcr17'),
  description: 'Nitro Sandboxes on EKS Auto Mode - confidential workload (attested KMS)',
});
confidential.addDependency(clusterStack);

cdk.Tags.of(app).add('project', 'nitro-sandbox-eks');
