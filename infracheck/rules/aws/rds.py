"""AWS RDS rules."""

from __future__ import annotations

from infracheck.models import Category, Severity
from infracheck.parser import Block, resources
from infracheck.rules.base import Rule
from infracheck.config import InfracheckConfig


_RDS_TYPES = {"aws_db_instance", "aws_rds_cluster"}


class RDSBackupRule(Rule):
    id = "AWS-RDS-001"
    title = "RDS without automated backups"
    description = (
        "backup_retention_period = 0 disables automated backups entirely. "
        "A single bad deployment, SQL error, or ransomware event can cause permanent "
        "data loss with no recovery path."
    )
    recommendation = (
        "Set backup_retention_period = 14 (or higher) for production workloads. "
        "Enable deletion_protection = true and multi_az = true for critical databases. "
        "Test restores quarterly."
    )
    category = Category.RELIABILITY
    severity = Severity.HIGH
    fix_example = """resource "aws_db_instance" "main" {
  backup_retention_period    = 14
  backup_window              = "03:00-04:00"
  deletion_protection        = true
  multi_az                   = true
  skip_final_snapshot        = false
  final_snapshot_identifier  = "${var.db_name}-final"
}"""

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks):
            if b.resource_type not in _RDS_TYPES:
                continue
            if self._is_suppressed(b, config):
                continue
            retention = b.attr_int("backup_retention_period")
            if retention is None:
                findings.append(self._finding(
                    f"{b.resource_type}.{b.resource_name}", file_path, b.start_line,
                    "backup_retention_period not set",
                    severity=Severity.LOW,
                ))
            elif retention == 0:
                findings.append(self._finding(
                    f"{b.resource_type}.{b.resource_name}", file_path, b.start_line,
                    "backup_retention_period = 0 (backups disabled)",
                ))
        return findings


class RDSEncryptionRule(Rule):
    id = "AWS-RDS-002"
    title = "RDS instance storage not encrypted"
    description = (
        "Unencrypted RDS storage exposes data if the underlying EBS volume is "
        "accessed directly or if a snapshot is shared. Encryption at rest is a "
        "CIS AWS Benchmark Level 1 requirement."
    )
    recommendation = (
        "Set storage_encrypted = true and specify a kms_key_id. "
        "Note: encryption can only be enabled at creation time; "
        "for existing unencrypted instances, snapshot and restore to an encrypted instance."
    )
    category = Category.SECURITY
    severity = Severity.HIGH

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks):
            if b.resource_type not in _RDS_TYPES:
                continue
            if self._is_suppressed(b, config):
                continue
            if b.attr_bool("storage_encrypted") is not True:
                findings.append(self._finding(f"{b.resource_type}.{b.resource_name}", file_path, b.start_line))
        return findings


class RDSPubliclyAccessibleRule(Rule):
    id = "AWS-RDS-003"
    title = "RDS instance publicly accessible"
    description = (
        "publicly_accessible = true places the RDS endpoint on a public subnet "
        "and allows connections from the internet (subject to security group rules). "
        "This dramatically increases the attack surface for database exploitation."
    )
    recommendation = (
        "Set publicly_accessible = false and place RDS in private subnets. "
        "Use a bastion host, AWS Systems Manager, or application-tier connection pooling "
        "for administrative access."
    )
    category = Category.SECURITY
    severity = Severity.CRITICAL

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks):
            if b.resource_type not in _RDS_TYPES:
                continue
            if self._is_suppressed(b, config):
                continue
            if b.attr_bool("publicly_accessible") is True:
                findings.append(self._finding(f"{b.resource_type}.{b.resource_name}", file_path, b.start_line))
        return findings


class RDSDeletionProtectionRule(Rule):
    id = "AWS-RDS-004"
    title = "RDS instance without deletion protection"
    description = (
        "Without deletion_protection = true, a terraform destroy or misconfigured "
        "automation can permanently delete the database and all its data."
    )
    recommendation = (
        "Set deletion_protection = true for all production databases. "
        "Also set skip_final_snapshot = false and final_snapshot_identifier."
    )
    category = Category.RELIABILITY
    severity = Severity.MEDIUM

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks):
            if b.resource_type not in _RDS_TYPES:
                continue
            if self._is_suppressed(b, config):
                continue
            if b.attr_bool("deletion_protection") is not True:
                findings.append(self._finding(f"{b.resource_type}.{b.resource_name}", file_path, b.start_line))
        return findings


class RDSMultiAZRule(Rule):
    id = "AWS-RDS-005"
    title = "RDS instance not configured for Multi-AZ"
    description = (
        "Single-AZ RDS instances have a single point of failure. An AZ outage or "
        "hardware failure causes downtime until AWS recovers the instance (typically 1–5 min "
        "but can be longer). Multi-AZ provides automatic failover in < 60 seconds."
    )
    recommendation = (
        "Set multi_az = true for production workloads. "
        "For Aurora, use at least 2 aurora replicas across AZs. "
        "For dev/staging, single-AZ is acceptable."
    )
    category = Category.RELIABILITY
    severity = Severity.MEDIUM

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "aws_db_instance"):
            if self._is_suppressed(b, config):
                continue
            if b.attr_bool("multi_az") is not True:
                findings.append(self._finding(f"aws_db_instance.{b.resource_name}", file_path, b.start_line))
        return findings
