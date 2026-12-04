import * as cdk from 'aws-cdk-lib';
import * as ecr from 'aws-cdk-lib/aws-ecr';
import * as eks from 'aws-cdk-lib/aws-eks';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as kms from 'aws-cdk-lib/aws-kms';
import * as s3 from 'aws-cdk-lib/aws-s3';
import { Construct } from 'constructs';

/**
 * Until the first Cedar policy is generated there is no PCR17 to pin, so the
 * key starts with an all-zero value that no sandbox can ever produce. That is
 * fail-closed: nothing can decrypt until you deploy with a real measurement.
 */
export const PCR17_PLACEHOLDER = '0'.repeat(96);

export interface ConfidentialStackProps extends cdk.StackProps {
  readonly clusterName: string;
  readonly namespace: string;
  readonly serviceAccount: string;
  /**
   * SHA-384 measurement of the pod's Cedar policy, as printed by
   * `eks-nitro-sandbox-genpolicy`. 96 hex characters.
   */
  readonly pcr17?: string;
}

export class ConfidentialStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props: ConfidentialStackProps) {
    super(scope, id, props);

    const pcr17 = (props.pcr17 ?? PCR17_PLACEHOLDER).trim().toLowerCase();
    if (!/^[0-9a-f]{96}$/.test(pcr17)) {
      throw new Error(`pcr17 must be 96 hex characters (SHA-384); got "${props.pcr17}"`);
    }

    // ------------------------------------------------------ image repository
    const repo = new ecr.Repository(this, 'VaultRepo', {
      repositoryName: `${props.clusterName}/vault`,
      // Immutable tags: the Cedar policy pins a digest anyway, but immutable
      // tags stop anyone silently repointing a tag at different bits.
      imageTagMutability: ecr.TagMutability.IMMUTABLE,
      imageScanOnPush: true,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
      emptyOnDelete: true,
    });

    // ---------------------------------------------- sealed secret storage (S3)
    // Holds only KMS ciphertext. Readable by the pod; useless without attestation.
    const bucket = new s3.Bucket(this, 'SealedSecrets', {
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      encryption: s3.BucketEncryption.S3_MANAGED,
      enforceSSL: true,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
      autoDeleteObjects: true,
    });

    // ------------------------------------------------- pod role (Pod Identity)
    const podRole = new iam.Role(this, 'VaultPodRole', {
      description: 'EKS Pod Identity role for the confidential vault pod',
      assumedBy: new iam.ServicePrincipal('pods.eks.amazonaws.com'),
    });
    podRole.assumeRolePolicy?.addStatements(
      new iam.PolicyStatement({
        actions: ['sts:TagSession'],
        principals: [new iam.ServicePrincipal('pods.eks.amazonaws.com')],
      }),
    );
    bucket.grantRead(podRole, 'vault/*');

    // ------------------------------------------- attestation-gated KMS key
    // L1 on purpose: the key policy below is the security boundary, so it is
    // written out in full instead of being merged with library defaults.
    const accountRoot = `arn:${cdk.Aws.PARTITION}:iam::${cdk.Aws.ACCOUNT_ID}:root`;
    const denyDecryptUnless = (sid: string, conditionKey: string, expected: string) => ({
      Sid: sid,
      Effect: 'Deny',
      Principal: { AWS: '*' },
      Action: 'kms:Decrypt',
      Resource: '*',
      // A missing condition key (no Recipient/attestation in the request)
      // makes StringNotEquals* evaluate to true, so plain Decrypt is denied too.
      Condition: { StringNotEqualsIgnoreCase: { [conditionKey]: expected } },
    });

    const key = new kms.CfnKey(this, 'VaultKey', {
      description: 'Releases plaintext only to an attested EKS confidential-sandbox pod with the pinned Cedar policy',
      enableKeyRotation: true,
      pendingWindowInDays: 7,
      keyPolicy: {
        Version: '2012-10-17',
        Statement: [
          {
            // Key administration + Encrypt for the account (used to seal secrets).
            // Decrypt is still blocked for everyone by the Deny statements below.
            Sid: 'AccountAdministration',
            Effect: 'Allow',
            Principal: { AWS: accountRoot },
            Action: 'kms:*',
            Resource: '*',
          },
          {
            Sid: 'AttestedDecryptOnly',
            Effect: 'Allow',
            Principal: { AWS: podRole.roleArn },
            Action: 'kms:Decrypt',
            Resource: '*',
            Condition: {
              StringEqualsIgnoreCase: {
                'kms:RecipientAttestation:PCR17': pcr17,
                'kms:RecipientAttestation:PCR8:ServiceName': 'eks.amazonaws.com',
              },
            },
          },
          // PCR17 = hash of the pod's Cedar policy (image digests, args, env, mounts...).
          denyDecryptUnless('DenyUnlessThePolicyMeasurementMatches', 'kms:RecipientAttestation:PCR17', pcr17),
          // PCR8:ServiceName = guest image signed by the EKS Nitro Sandbox service.
          // AWS recommends this over a raw PCR8 so it survives signing-cert rotation.
          denyDecryptUnless(
            'DenyUnlessTheAttestationComesFromAnEKSSandbox',
            'kms:RecipientAttestation:PCR8:ServiceName',
            'eks.amazonaws.com',
          ),
          {
            // ReEncrypt decrypts server-side; without this an admin could
            // re-encrypt the secret under a key they control and read it.
            Sid: 'DenyReEncryptOut',
            Effect: 'Deny',
            Principal: { AWS: '*' },
            Action: 'kms:ReEncryptFrom',
            Resource: '*',
          },
        ],
      },
    });
    key.applyRemovalPolicy(cdk.RemovalPolicy.DESTROY);

    const alias = new kms.CfnAlias(this, 'VaultKeyAlias', {
      aliasName: `alias/${props.clusterName}/vault`,
      targetKeyId: key.ref,
    });

    podRole.addToPolicy(
      new iam.PolicyStatement({
        actions: ['kms:Decrypt'],
        resources: [key.attrArn],
      }),
    );

    // ------------------------------------------- Pod Identity association
    // Built into Auto Mode (no agent add-on). Credentials reach the sandbox via
    // 169.254.170.23; the Cedar policy must be generated with --with-pod-identity.
    new eks.CfnPodIdentityAssociation(this, 'VaultPodIdentity', {
      clusterName: props.clusterName,
      namespace: props.namespace,
      serviceAccount: props.serviceAccount,
      roleArn: podRole.roleArn,
    });

    // --------------------------------------------------------------- outputs
    new cdk.CfnOutput(this, 'RepositoryUri', { value: repo.repositoryUri });
    new cdk.CfnOutput(this, 'BucketName', { value: bucket.bucketName });
    new cdk.CfnOutput(this, 'KeyArn', { value: key.attrArn });
    new cdk.CfnOutput(this, 'KeyAlias', { value: alias.aliasName });
    new cdk.CfnOutput(this, 'PodRoleArn', { value: podRole.roleArn });
    new cdk.CfnOutput(this, 'PinnedPcr17', {
      value: pcr17,
      description: pcr17 === PCR17_PLACEHOLDER ? 'PLACEHOLDER - no pod can decrypt yet' : 'Pinned Cedar policy measurement',
    });
  }
}
