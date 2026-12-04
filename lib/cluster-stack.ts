import * as cdk from 'aws-cdk-lib';
import * as ec2 from 'aws-cdk-lib/aws-ec2';
import * as eks from 'aws-cdk-lib/aws-eks';
import * as iam from 'aws-cdk-lib/aws-iam';
import { Construct } from 'constructs';

export interface ClusterStackProps extends cdk.StackProps {
  /** EKS cluster name. */
  readonly clusterName: string;
  /** Kubernetes version. Nitro Sandboxes require 1.36 or later. */
  readonly kubernetesVersion: string;
  /**
   * IAM role/user ARN that gets cluster-admin through an EKS access entry.
   * Use the IAM role ARN (not the sts assumed-role ARN). `make deploy` derives it.
   */
  readonly adminPrincipalArn?: string;
  /** NAT gateways for private subnets (1 keeps the demo cheap; use one per AZ in prod). */
  readonly natGateways?: number;
  /** CIDRs allowed to reach the public Kubernetes API endpoint. */
  readonly endpointPublicAccessCidrs?: string[];
}

/**
 * VPC + Amazon EKS Auto Mode cluster, built with the L1 (CloudFormation)
 * resources so there is no kubectl Lambda/custom resource in the deploy path.
 *
 * Auto Mode is what makes Nitro Sandboxes "one line": the isolated-sandbox and
 * confidential-sandbox RuntimeClasses ship with the cluster, and Auto Mode
 * launches a Nitro-Enclaves-enabled node on a supported instance type when a
 * pod asks for one of them.
 */
export class ClusterStack extends cdk.Stack {
  public readonly clusterName: string;
  public readonly vpc: ec2.Vpc;

  constructor(scope: Construct, id: string, props: ClusterStackProps) {
    super(scope, id, props);

    assertMinVersion(props.kubernetesVersion, 1, 36);
    if (!props.adminPrincipalArn) {
      throw new Error(
        'Missing context "adminPrincipalArn". Run `make deploy` (it derives it from `aws sts get-caller-identity`) ' +
          'or pass -c adminPrincipalArn=arn:aws:iam::<account>:role/<RoleName>.',
      );
    }

    // ---------------------------------------------------------------- network
    this.vpc = new ec2.Vpc(this, 'Vpc', {
      ipAddresses: ec2.IpAddresses.cidr('10.40.0.0/16'),
      maxAzs: 3,
      natGateways: props.natGateways ?? 1,
      subnetConfiguration: [
        { name: 'public', subnetType: ec2.SubnetType.PUBLIC, cidrMask: 24 },
        // Big private subnets: every sandboxed pod still gets a VPC IP via the VPC CNI.
        { name: 'private', subnetType: ec2.SubnetType.PRIVATE_WITH_EGRESS, cidrMask: 19 },
      ],
    });
    // Subnet discovery for Auto Mode's built-in load balancing.
    this.vpc.publicSubnets.forEach((s) => cdk.Tags.of(s).add('kubernetes.io/role/elb', '1'));
    this.vpc.privateSubnets.forEach((s) => cdk.Tags.of(s).add('kubernetes.io/role/internal-elb', '1'));

    // ------------------------------------------------------------------- IAM
    const clusterRole = new iam.Role(this, 'ClusterRole', {
      description: `EKS Auto Mode cluster role for ${props.clusterName}`,
      assumedBy: new iam.ServicePrincipal('eks.amazonaws.com'),
      managedPolicies: [
        'AmazonEKSClusterPolicy',
        'AmazonEKSComputePolicy',
        'AmazonEKSBlockStoragePolicy',
        'AmazonEKSLoadBalancingPolicy',
        'AmazonEKSNetworkingPolicy',
      ].map((n) => iam.ManagedPolicy.fromAwsManagedPolicyName(n)),
    });
    // Auto Mode requires sts:TagSession in the cluster role trust policy.
    clusterRole.assumeRolePolicy?.addStatements(
      new iam.PolicyStatement({
        actions: ['sts:TagSession'],
        principals: [new iam.ServicePrincipal('eks.amazonaws.com')],
      }),
    );

    const nodeRole = new iam.Role(this, 'NodeRole', {
      description: `EKS Auto Mode node role for ${props.clusterName}`,
      assumedBy: new iam.ServicePrincipal('ec2.amazonaws.com'),
      managedPolicies: ['AmazonEKSWorkerNodeMinimalPolicy', 'AmazonEC2ContainerRegistryPullOnly'].map((n) =>
        iam.ManagedPolicy.fromAwsManagedPolicyName(n),
      ),
    });

    // --------------------------------------------------------------- cluster
    const cluster = new eks.CfnCluster(this, 'Cluster', {
      name: props.clusterName,
      version: props.kubernetesVersion,
      roleArn: clusterRole.roleArn,
      resourcesVpcConfig: {
        // Nodes go to private subnets only; public subnets are found by tag for internet-facing LBs.
        subnetIds: this.vpc.privateSubnets.map((s) => s.subnetId),
        endpointPrivateAccess: true,
        endpointPublicAccess: true,
        publicAccessCidrs: props.endpointPublicAccessCidrs ?? ['0.0.0.0/0'],
      },
      accessConfig: {
        authenticationMode: 'API',
        // The "creator" here would be the CloudFormation execution role, not you,
        // so admin access is granted explicitly below instead.
        bootstrapClusterCreatorAdminPermissions: false,
      },
      // Auto Mode manages VPC CNI, kube-proxy, CoreDNS, EBS CSI, Pod Identity agent itself.
      bootstrapSelfManagedAddons: false,
      computeConfig: {
        enabled: true,
        nodePools: ['system', 'general-purpose'],
        nodeRoleArn: nodeRole.roleArn,
      },
      kubernetesNetworkConfig: {
        elasticLoadBalancing: { enabled: true },
      },
      storageConfig: {
        blockStorage: { enabled: true },
      },
      // Audit logs matter here: confidential mode is about distrusting operators,
      // so keep a record of what operators did against the API server.
      logging: {
        clusterLogging: {
          enabledTypes: [{ type: 'api' }, { type: 'audit' }, { type: 'authenticator' }],
        },
      },
      upgradePolicy: { supportType: 'STANDARD' },
    });
    this.clusterName = cluster.ref;

    new eks.CfnAccessEntry(this, 'AdminAccessEntry', {
      clusterName: cluster.ref,
      principalArn: props.adminPrincipalArn,
      type: 'STANDARD',
      accessPolicies: [
        {
          policyArn: `arn:${cdk.Aws.PARTITION}:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy`,
          accessScope: { type: 'cluster' },
        },
      ],
    });

    // --------------------------------------------------------------- outputs
    new cdk.CfnOutput(this, 'ClusterName', { value: cluster.ref });
    new cdk.CfnOutput(this, 'ClusterArn', { value: cluster.attrArn });
    new cdk.CfnOutput(this, 'Region', { value: cdk.Aws.REGION });
    new cdk.CfnOutput(this, 'VpcId', { value: this.vpc.vpcId });
    new cdk.CfnOutput(this, 'NodeRoleArn', { value: nodeRole.roleArn });
    new cdk.CfnOutput(this, 'UpdateKubeconfigCommand', {
      value: `aws eks update-kubeconfig --region ${cdk.Aws.REGION} --name ${cluster.ref} --alias ${props.clusterName}`,
    });
  }
}

function assertMinVersion(version: string, major: number, minor: number): void {
  const m = /^(\d+)\.(\d+)$/.exec(version);
  if (!m) throw new Error(`kubernetesVersion must look like "1.36", got "${version}"`);
  const [maj, min] = [Number(m[1]), Number(m[2])];
  if (maj < major || (maj === major && min < minor)) {
    throw new Error(`Nitro Sandboxes need Kubernetes ${major}.${minor}+; got ${version}`);
  }
}
