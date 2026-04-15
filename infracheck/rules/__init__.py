"""
Rule registry — all rules loaded and exposed as ALL_RULES.

Rule counts:
  General  : 8  (G001–G008)
  AWS S3   : 6  (AWS-S3-001 – AWS-S3-006)
  AWS EC2  : 4  (AWS-EC2-001 – AWS-EC2-004)
  AWS IAM  : 5  (AWS-IAM-001 – AWS-IAM-005)
  AWS RDS  : 5  (AWS-RDS-001 – AWS-RDS-005)
  AWS Net  : 5  (AWS-NET-001 – AWS-NET-005)
  AWS Log  : 6  (AWS-LOG-001 – AWS-LOG-006)
  Azure ST : 4  (AZ-ST-001  – AZ-ST-004)
  Azure Net: 4  (AZ-NET-001 – AZ-NET-004)
  Azure Com: 5  (AZ-COM-001 – AZ-COM-005)
  Azure DB : 5  (AZ-DB-001  – AZ-DB-003, AZ-MON-001–002)
  GCP      :13  (GCP-GCS, GCP-GCE, GCP-IAM, GCP-SQL)
  ─────────────────────────────────────
  Total    : 70
"""

from __future__ import annotations

from infracheck.rules.general import (
    HardcodedSecretsRule,
    MissingTagsRule,
    OversizedInstanceRule,
    ProviderVersionPinnedRule,
    RemoteStateRule,
    WildcardIAMRule,
    IgnoreChangesAllRule,
    CountZeroRule,
)

from infracheck.rules.aws.s3 import (
    S3PublicAclRule,
    S3PublicAccessBlockRule,
    S3EncryptionRule,
    S3VersioningRule,
    S3LoggingRule,
    S3TLSPolicyRule,
)
from infracheck.rules.aws.ec2 import (
    EC2IMDSv2Rule,
    EC2EBSEncryptedRule,
    SecurityGroupOpenIngressRule,
    SecurityGroupAllEgressRule,
)
from infracheck.rules.aws.iam import (
    IAMRoleWildcardRule,
    IAMAccessKeyRotationRule,
    IAMRoleAdminPolicyRule,
    IAMPasswordPolicyRule,
    IAMMFARule,
)
from infracheck.rules.aws.rds import (
    RDSBackupRule,
    RDSEncryptionRule,
    RDSPubliclyAccessibleRule,
    RDSDeletionProtectionRule,
    RDSMultiAZRule,
)
from infracheck.rules.aws.network import (
    EKSPublicEndpointRule,
    EKSLoggingRule,
    ALBAccessLogsRule,
    ALBHTTPSListenerRule,
    VPCFlowLogsRule,
)
from infracheck.rules.aws.logging import (
    CloudTrailEncryptionRule,
    CloudTrailMultiRegionRule,
    CloudTrailLogValidationRule,
    GuardDutyEnabledRule,
    KMSKeyRotationRule,
    LambdaXRayRule,
)

from infracheck.rules.azure.storage import (
    AzureStorageHTTPSRule,
    AzureStorageMinTLSRule,
    AzureStorageBlobPublicRule,
    AzureStorageNetworkDefaultDenyRule,
)
from infracheck.rules.azure.network import (
    NSGAllowAllRule,
    NSGOpenSSHRDPRule,
    AzureAppServiceHTTPSRule,
    AzureKeyVaultNetworkRule,
)
from infracheck.rules.azure.compute import (
    AKSRBACRule,
    AKSNetworkPolicyRule,
    AKSAuthorizedIPRule,
    KeyVaultSoftDeleteRule,
    VMDiskEncryptionRule,
)
from infracheck.rules.azure.database import (
    AzureSQLTLSRule,
    AzureSQLFirewallAllRule,
    PostgreSQLSSLRule,
    AzureMonitorLogProfileRule,
    AzureDefenderRule,
)

from infracheck.rules.gcp.rules import (
    GCSPublicBucketRule,
    GCSBucketLoggingRule,
    GCSVersioningRule,
    GCEOSLoginRule,
    GCEPublicIPRule,
    GCEDiskEncryptionRule,
    GCEShieldedVMRule,
    GCPIAMPrimitiveRolesRule,
    GCPServiceAccountAdminRule,
    GCPProjectAuditLogsRule,
    CloudSQLPublicIPRule,
    CloudSQLSSLRule,
    CloudSQLBackupRule,
)

ALL_RULES = [
    # ── General (8) ──────────────────────────────────────────────────────────
    HardcodedSecretsRule(),
    MissingTagsRule(),
    OversizedInstanceRule(),
    ProviderVersionPinnedRule(),
    RemoteStateRule(),
    WildcardIAMRule(),
    IgnoreChangesAllRule(),
    CountZeroRule(),

    # ── AWS S3 (6) ───────────────────────────────────────────────────────────
    S3PublicAclRule(),
    S3PublicAccessBlockRule(),
    S3EncryptionRule(),
    S3VersioningRule(),
    S3LoggingRule(),
    S3TLSPolicyRule(),

    # ── AWS EC2 / SG (4) ─────────────────────────────────────────────────────
    EC2IMDSv2Rule(),
    EC2EBSEncryptedRule(),
    SecurityGroupOpenIngressRule(),
    SecurityGroupAllEgressRule(),

    # ── AWS IAM (5) ──────────────────────────────────────────────────────────
    IAMRoleWildcardRule(),
    IAMAccessKeyRotationRule(),
    IAMRoleAdminPolicyRule(),
    IAMPasswordPolicyRule(),
    IAMMFARule(),

    # ── AWS RDS (5) ──────────────────────────────────────────────────────────
    RDSBackupRule(),
    RDSEncryptionRule(),
    RDSPubliclyAccessibleRule(),
    RDSDeletionProtectionRule(),
    RDSMultiAZRule(),

    # ── AWS Network / EKS / ALB (5) ──────────────────────────────────────────
    EKSPublicEndpointRule(),
    EKSLoggingRule(),
    ALBAccessLogsRule(),
    ALBHTTPSListenerRule(),
    VPCFlowLogsRule(),

    # ── AWS Logging / KMS / Lambda (6) ───────────────────────────────────────
    CloudTrailEncryptionRule(),
    CloudTrailMultiRegionRule(),
    CloudTrailLogValidationRule(),
    GuardDutyEnabledRule(),
    KMSKeyRotationRule(),
    LambdaXRayRule(),

    # ── Azure Storage (4) ────────────────────────────────────────────────────
    AzureStorageHTTPSRule(),
    AzureStorageMinTLSRule(),
    AzureStorageBlobPublicRule(),
    AzureStorageNetworkDefaultDenyRule(),

    # ── Azure Network (4) ────────────────────────────────────────────────────
    NSGAllowAllRule(),
    NSGOpenSSHRDPRule(),
    AzureAppServiceHTTPSRule(),
    AzureKeyVaultNetworkRule(),

    # ── Azure Compute / AKS / KV (5) ─────────────────────────────────────────
    AKSRBACRule(),
    AKSNetworkPolicyRule(),
    AKSAuthorizedIPRule(),
    KeyVaultSoftDeleteRule(),
    VMDiskEncryptionRule(),

    # ── Azure DB / Monitoring (5) ─────────────────────────────────────────────
    AzureSQLTLSRule(),
    AzureSQLFirewallAllRule(),
    PostgreSQLSSLRule(),
    AzureMonitorLogProfileRule(),
    AzureDefenderRule(),

    # ── GCP (13) ─────────────────────────────────────────────────────────────
    GCSPublicBucketRule(),
    GCSBucketLoggingRule(),
    GCSVersioningRule(),
    GCEOSLoginRule(),
    GCEPublicIPRule(),
    GCEDiskEncryptionRule(),
    GCEShieldedVMRule(),
    GCPIAMPrimitiveRolesRule(),
    GCPServiceAccountAdminRule(),
    GCPProjectAuditLogsRule(),
    CloudSQLPublicIPRule(),
    CloudSQLSSLRule(),
    CloudSQLBackupRule(),
]

# Index by id for fast lookup
RULES_BY_ID: dict[str, object] = {r.id: r for r in ALL_RULES}

__all__ = ["ALL_RULES", "RULES_BY_ID"]
