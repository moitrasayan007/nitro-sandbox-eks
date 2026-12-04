import * as cdk from 'aws-cdk-lib';
import { Match, Template } from 'aws-cdk-lib/assertions';
import { ClusterStack } from '../lib/cluster-stack';
import { ConfidentialStack, PCR17_PLACEHOLDER } from '../lib/confidential-stack';

const env = { account: '111122223333', region: 'us-west-2' };
const PCR = 'ab'.repeat(48);

describe('ClusterStack', () => {
  const app = new cdk.App();
  const stack = new ClusterStack(app, 'C', {
    env,
    clusterName: 'test',
    kubernetesVersion: '1.36',
    adminPrincipalArn: 'arn:aws:iam::111122223333:role/Admin',
  });
  const t = Template.fromStack(stack);

  test('cluster runs in Auto Mode on 1.36+', () => {
    t.hasResourceProperties('AWS::EKS::Cluster', {
      Version: '1.36',
      BootstrapSelfManagedAddons: false,
      ComputeConfig: { Enabled: true, NodePools: ['system', 'general-purpose'] },
      StorageConfig: { BlockStorage: { Enabled: true } },
      KubernetesNetworkConfig: { ElasticLoadBalancing: { Enabled: true } },
      AccessConfig: { AuthenticationMode: 'API' },
    });
  });

  test('admin access entry', () => {
    t.hasResourceProperties('AWS::EKS::AccessEntry', {
      PrincipalArn: 'arn:aws:iam::111122223333:role/Admin',
    });
  });

  test('rejects versions without sandbox support', () => {
    expect(
      () =>
        new ClusterStack(new cdk.App(), 'Old', {
          env,
          clusterName: 'old',
          kubernetesVersion: '1.35',
          adminPrincipalArn: 'arn:aws:iam::111122223333:role/Admin',
        }),
    ).toThrow(/1\.36/);
  });
});

describe('ConfidentialStack', () => {
  const build = (pcr17?: string) =>
    Template.fromStack(
      new ConfidentialStack(new cdk.App(), 'K', {
        env,
        clusterName: 'test',
        namespace: 'confidential',
        serviceAccount: 'vault',
        pcr17,
      }),
    );

  test('key policy denies decrypt unless PCR17 and PCR8 service match', () => {
    const t = build(PCR);
    t.hasResourceProperties('AWS::KMS::Key', {
      KeyPolicy: {
        Statement: Match.arrayWith([
          Match.objectLike({
            Effect: 'Deny',
            Action: 'kms:Decrypt',
            Condition: { StringNotEqualsIgnoreCase: { 'kms:RecipientAttestation:PCR17': PCR } },
          }),
          Match.objectLike({
            Effect: 'Deny',
            Action: 'kms:Decrypt',
            Condition: {
              StringNotEqualsIgnoreCase: { 'kms:RecipientAttestation:PCR8:ServiceName': 'eks.amazonaws.com' },
            },
          }),
          Match.objectLike({ Effect: 'Deny', Action: 'kms:ReEncryptFrom' }),
        ]),
      },
    });
  });

  test('defaults to a fail-closed placeholder', () => {
    build().hasOutput('PinnedPcr17', { Value: PCR17_PLACEHOLDER });
  });

  test('rejects malformed measurements', () => {
    expect(() => build('not-a-hash')).toThrow(/96 hex/);
  });

  test('pod identity association for the vault service account', () => {
    build(PCR).hasResourceProperties('AWS::EKS::PodIdentityAssociation', {
      ClusterName: 'test',
      Namespace: 'confidential',
      ServiceAccount: 'vault',
    });
  });
});
