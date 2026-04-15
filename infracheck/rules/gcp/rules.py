"""GCP rules — Cloud Storage, Compute, IAM, Cloud SQL."""

from __future__ import annotations

import re

from infracheck.models import Category, Severity
from infracheck.parser import Block, resources
from infracheck.rules.base import Rule
from infracheck.config import InfracheckConfig


# ── GCS ──────────────────────────────────────────────────────────────────────

class GCSPublicBucketRule(Rule):
    id = "GCP-GCS-001"
    title = "GCS bucket is publicly accessible"
    description = (
        "Granting allUsers or allAuthenticatedUsers in a bucket IAM binding makes "
        "the bucket readable or writable by anyone on the internet. GCS data breaches "
        "from misconfigured public buckets are extremely common."
    )
    recommendation = (
        "Remove allUsers and allAuthenticatedUsers from google_storage_bucket_iam_binding "
        "and google_storage_bucket_iam_member. "
        "Use Signed URLs or Signed Policy Documents for temporary public access."
    )
    category = Category.SECURITY
    severity = Severity.CRITICAL
    references = ["https://cloud.google.com/storage/docs/access-control/making-data-public"]

    _PUBLIC_MEMBERS = re.compile(r'allUsers|allAuthenticatedUsers')

    def check(self, blocks, file_path, content, config):
        findings = []
        iam_types = {"google_storage_bucket_iam_binding", "google_storage_bucket_iam_member",
                     "google_storage_bucket_iam_policy"}
        for b in resources(blocks):
            if b.resource_type not in iam_types:
                continue
            if self._is_suppressed(b, config):
                continue
            if self._PUBLIC_MEMBERS.search(b.body):
                findings.append(self._finding(f"{b.resource_type}.{b.resource_name}", file_path, b.start_line))
        return findings


class GCSBucketLoggingRule(Rule):
    id = "GCP-GCS-002"
    title = "GCS bucket without access logging"
    description = (
        "Without logging enabled, there is no audit trail for bucket access operations. "
        "This impairs incident response and may violate data governance policies."
    )
    recommendation = (
        "Add a logging block to google_storage_bucket with log_bucket pointing to "
        "a dedicated logging bucket."
    )
    category = Category.COMPLIANCE
    severity = Severity.LOW

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "google_storage_bucket"):
            if self._is_suppressed(b, config):
                continue
            if not b.first_nested("logging"):
                findings.append(self._finding(f"google_storage_bucket.{b.resource_name}", file_path, b.start_line))
        return findings


class GCSVersioningRule(Rule):
    id = "GCP-GCS-003"
    title = "GCS bucket versioning not enabled"
    description = "Without versioning, object deletions and overwrites are permanent and unrecoverable."
    recommendation = "Add a versioning block with enabled = true to google_storage_bucket."
    category = Category.RELIABILITY
    severity = Severity.MEDIUM

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "google_storage_bucket"):
            if self._is_suppressed(b, config):
                continue
            ver = b.first_nested("versioning")
            if not ver or ver.attr_bool("enabled") is not True:
                findings.append(self._finding(f"google_storage_bucket.{b.resource_name}", file_path, b.start_line))
        return findings


# ── GCE ──────────────────────────────────────────────────────────────────────

class GCEOSLoginRule(Rule):
    id = "GCP-GCE-001"
    title = "GCE instance without OS Login enabled"
    description = (
        "Without OS Login, SSH key management is manual and error-prone. "
        "OS Login integrates SSH access with Google IAM, enabling centralized "
        "access control, MFA, and audit logging."
    )
    recommendation = (
        "Set metadata = { enable-oslogin = 'TRUE' } in google_compute_instance. "
        "Enable OS Login at project level via google_compute_project_metadata."
    )
    category = Category.SECURITY
    severity = Severity.MEDIUM

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "google_compute_instance"):
            if self._is_suppressed(b, config):
                continue
            # Check metadata block for enable-oslogin = TRUE
            meta = b.first_nested("metadata")
            has_oslogin = (
                meta is not None and
                re.search(r'enable-oslogin\s*=\s*["\']?TRUE["\']?', meta.body, re.IGNORECASE)
            ) or re.search(r'enable-oslogin\s*=\s*["\']?TRUE["\']?', b.body, re.IGNORECASE)
            if not has_oslogin:
                findings.append(self._finding(f"google_compute_instance.{b.resource_name}", file_path, b.start_line))
        return findings


class GCEPublicIPRule(Rule):
    id = "GCP-GCE-002"
    title = "GCE instance has a public IP address"
    description = (
        "Assigning a public IP to a compute instance exposes it directly to the internet. "
        "Even with firewall rules, this increases attack surface and risks misconfiguration."
    )
    recommendation = (
        "Remove access_config blocks from network_interface to avoid assigning public IPs. "
        "Use Cloud NAT for outbound internet access and IAP TCP tunneling for admin access."
    )
    category = Category.SECURITY
    severity = Severity.MEDIUM

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "google_compute_instance"):
            if self._is_suppressed(b, config):
                continue
            for nic in b.nested_blocks("network_interface"):
                if nic.first_nested("access_config") is not None:
                    findings.append(self._finding(f"google_compute_instance.{b.resource_name}", file_path, b.start_line))
                    break
        return findings


class GCEDiskEncryptionRule(Rule):
    id = "GCP-GCE-003"
    title = "GCE disk without customer-managed encryption key"
    description = (
        "Google-managed encryption is applied by default, but customer-managed keys (CMEK) "
        "give you control over key rotation, revocation, and compliance requirements "
        "(FIPS 140-2, ISO 27001, PCI DSS)."
    )
    recommendation = (
        "Add disk_encryption_key { kms_key_self_link = google_kms_crypto_key.key.self_link } "
        "to google_compute_disk and boot_disk in google_compute_instance."
    )
    category = Category.COMPLIANCE
    severity = Severity.LOW

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "google_compute_disk"):
            if self._is_suppressed(b, config):
                continue
            if not b.first_nested("disk_encryption_key"):
                findings.append(self._finding(f"google_compute_disk.{b.resource_name}", file_path, b.start_line))
        return findings


class GCEShieldedVMRule(Rule):
    id = "GCP-GCE-004"
    title = "GCE instance without Shielded VM features"
    description = (
        "Shielded VMs provide verifiable integrity of boot firmware, kernel, and OS. "
        "Without it, rootkits and bootkits can persist undetected."
    )
    recommendation = (
        "Add shielded_instance_config { enable_secure_boot = true "
        "enable_vtpm = true enable_integrity_monitoring = true } "
        "to google_compute_instance."
    )
    category = Category.SECURITY
    severity = Severity.LOW

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "google_compute_instance"):
            if self._is_suppressed(b, config):
                continue
            shielded = b.first_nested("shielded_instance_config")
            if not shielded:
                findings.append(self._finding(f"google_compute_instance.{b.resource_name}", file_path, b.start_line))
        return findings


# ── GCP IAM ───────────────────────────────────────────────────────────────────

class GCPIAMPrimitiveRolesRule(Rule):
    id = "GCP-IAM-001"
    title = "GCP primitive IAM role used (Owner/Editor/Viewer)"
    description = (
        "Primitive roles (roles/owner, roles/editor, roles/viewer) grant broad permissions "
        "across all GCP services in the project. They violate the principle of least privilege "
        "and are explicitly discouraged by Google's IAM best practices."
    )
    recommendation = (
        "Replace primitive roles with predefined or custom roles scoped to the "
        "minimum required permissions. Use roles/viewer only as a last resort. "
        "Never grant roles/owner programmatically."
    )
    category = Category.SECURITY
    severity = Severity.HIGH
    references = ["https://cloud.google.com/iam/docs/understanding-roles#basic"]

    _PRIMITIVE_ROLES = re.compile(r'roles/(owner|editor|viewer)\b', re.IGNORECASE)

    def check(self, blocks, file_path, content, config):
        findings = []
        iam_types = {
            "google_project_iam_binding", "google_project_iam_member",
            "google_folder_iam_binding", "google_folder_iam_member",
            "google_organization_iam_binding", "google_organization_iam_member",
        }
        for b in resources(blocks):
            if b.resource_type not in iam_types:
                continue
            if self._is_suppressed(b, config):
                continue
            role = b.attr("role")
            if self._PRIMITIVE_ROLES.search(role):
                findings.append(self._finding(f"{b.resource_type}.{b.resource_name}", file_path, b.start_line, f"role = {role}"))
        return findings


class GCPServiceAccountAdminRule(Rule):
    id = "GCP-IAM-002"
    title = "Service account with admin or editor role"
    description = (
        "Service accounts with admin or editor roles have excessive permissions. "
        "If the service account key or the workload is compromised, the attacker gains "
        "broad access to the project."
    )
    recommendation = (
        "Assign the minimum set of predefined roles or a custom role. "
        "Use Workload Identity Federation to avoid service account keys entirely."
    )
    category = Category.SECURITY
    severity = Severity.HIGH

    _ADMIN_ROLES = re.compile(r'roles/(owner|editor|.*Admin|.*admin)\b')

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "google_service_account_iam_binding"):
            if self._is_suppressed(b, config):
                continue
            role = b.attr("role")
            if self._ADMIN_ROLES.search(role):
                findings.append(self._finding(f"google_service_account_iam_binding.{b.resource_name}", file_path, b.start_line, f"role = {role}"))
        return findings


class GCPProjectAuditLogsRule(Rule):
    id = "GCP-IAM-003"
    title = "GCP project audit logs not configured"
    description = (
        "Without DATA_READ and DATA_WRITE audit logs enabled, there is no record of "
        "who read or modified data. Admin Activity logs are always on, but data access "
        "logs must be explicitly enabled."
    )
    recommendation = (
        "Add google_project_iam_audit_config with service = 'allServices' "
        "and audit_log_config for DATA_READ, DATA_WRITE, and ADMIN_READ."
    )
    category = Category.COMPLIANCE
    severity = Severity.MEDIUM

    def check(self, blocks, file_path, content, config):
        findings = []
        # Only flag if there's a google_project resource but no audit config
        has_project = any(b.resource_type == "google_project" for b in resources(blocks))
        has_audit = any(b.resource_type == "google_project_iam_audit_config" for b in resources(blocks))
        if has_project and not has_audit:
            for b in resources(blocks, "google_project"):
                findings.append(self._finding(f"google_project.{b.resource_name}", file_path, b.start_line))
        return findings


# ── Cloud SQL ─────────────────────────────────────────────────────────────────

class CloudSQLPublicIPRule(Rule):
    id = "GCP-SQL-001"
    title = "Cloud SQL instance with public IP"
    description = (
        "A Cloud SQL instance with ipv4_enabled = true has a public IP and is "
        "potentially reachable from the internet. Even with authorized networks, "
        "this dramatically increases the attack surface."
    )
    recommendation = (
        "Set ipv4_enabled = false in ip_configuration and use "
        "Private IP (private_network) instead. Connect via Cloud SQL Auth Proxy."
    )
    category = Category.SECURITY
    severity = Severity.HIGH
    fix_example = """resource "google_sql_database_instance" "main" {
  settings {
    ip_configuration {
      ipv4_enabled    = false
      private_network = google_compute_network.vpc.id
      require_ssl     = true
    }
  }
}"""

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "google_sql_database_instance"):
            if self._is_suppressed(b, config):
                continue
            settings = b.first_nested("settings")
            if not settings:
                continue
            ip_config = settings.first_nested("ip_configuration")
            if ip_config and ip_config.attr_bool("ipv4_enabled") is True:
                findings.append(self._finding(f"google_sql_database_instance.{b.resource_name}", file_path, b.start_line))
        return findings


class CloudSQLSSLRule(Rule):
    id = "GCP-SQL-002"
    title = "Cloud SQL instance without SSL required"
    description = "Without require_ssl = true, database connections can be made without TLS, exposing data in transit."
    recommendation = (
        "Set require_ssl = true in the ip_configuration block of google_sql_database_instance. "
        "For PostgreSQL, also set ssl_mode = 'ENCRYPTED_ONLY'."
    )
    category = Category.SECURITY
    severity = Severity.HIGH

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "google_sql_database_instance"):
            if self._is_suppressed(b, config):
                continue
            settings = b.first_nested("settings")
            if not settings:
                continue
            ip_config = settings.first_nested("ip_configuration")
            if ip_config and ip_config.attr_bool("require_ssl") is not True:
                findings.append(self._finding(f"google_sql_database_instance.{b.resource_name}", file_path, b.start_line))
        return findings


class CloudSQLBackupRule(Rule):
    id = "GCP-SQL-003"
    title = "Cloud SQL instance without automated backups"
    description = "Disabled automated backups leave the database without a recovery point in case of data loss or corruption."
    recommendation = (
        "Set backup_configuration { enabled = true binary_log_enabled = true (for MySQL) "
        "start_time = '03:00' } in google_sql_database_instance settings."
    )
    category = Category.RELIABILITY
    severity = Severity.HIGH

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "google_sql_database_instance"):
            if self._is_suppressed(b, config):
                continue
            settings = b.first_nested("settings")
            if not settings:
                continue
            backup = settings.first_nested("backup_configuration")
            if not backup or backup.attr_bool("enabled") is not True:
                findings.append(self._finding(f"google_sql_database_instance.{b.resource_name}", file_path, b.start_line))
        return findings
