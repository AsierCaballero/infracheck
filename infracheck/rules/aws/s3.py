"""AWS S3 rules."""

from __future__ import annotations

import re

from infracheck.models import Category, Severity
from infracheck.parser import Block, resources
from infracheck.rules.base import Rule
from infracheck.config import InfracheckConfig
from infracheck.models import Finding


def _s3_buckets(blocks: list[Block]) -> list[Block]:
    return [b for b in resources(blocks) if b.resource_type == "aws_s3_bucket"]


def _companion_resources(blocks: list[Block], companion_type: str) -> dict[str, list[Block]]:
    """Map bucket resource name → companion blocks (e.g. versioning, encryption)."""
    result: dict[str, list[Block]] = {}
    for b in resources(blocks):
        if b.resource_type == companion_type:
            bucket_ref = b.attr("bucket")
            # Extract name from aws_s3_bucket.NAME.id
            m = re.search(r'aws_s3_bucket\.(\w+)', bucket_ref)
            if m:
                name = m.group(1)
                result.setdefault(name, []).append(b)
    return result


class S3PublicAclRule(Rule):
    id = "AWS-S3-001"
    title = "S3 bucket with public ACL"
    description = (
        "A public ACL (public-read, public-read-write, authenticated-read) makes the "
        "bucket or its objects accessible from the internet. Public S3 buckets are among "
        "the most common causes of cloud data breaches."
    )
    recommendation = (
        "Set acl = 'private' (or remove the ACL attribute). "
        "Add an aws_s3_bucket_public_access_block resource with all four flags = true. "
        "If public access is intentional (static website), add explicit bucket policy "
        "restricting allowed operations."
    )
    category = Category.SECURITY
    severity = Severity.CRITICAL
    fix_example = """resource "aws_s3_bucket_public_access_block" "example" {
  bucket                  = aws_s3_bucket.example.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}"""
    references = ["https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"]

    _PUBLIC_ACLS = {"public-read", "public-read-write", "authenticated-read"}

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in _s3_buckets(blocks):
            if self._is_suppressed(b, config):
                continue
            acl = b.attr("acl")
            if acl in self._PUBLIC_ACLS:
                findings.append(self._finding(f"aws_s3_bucket.{b.resource_name}", file_path, b.start_line, f"acl = {acl}"))
        return findings


class S3PublicAccessBlockRule(Rule):
    id = "AWS-S3-002"
    title = "S3 bucket missing public access block"
    description = (
        "Without an aws_s3_bucket_public_access_block resource, individual object ACLs "
        "or bucket policies could make the bucket public even if not intended."
    )
    recommendation = (
        "Add aws_s3_bucket_public_access_block with "
        "block_public_acls, block_public_policy, ignore_public_acls, "
        "restrict_public_buckets all set to true."
    )
    category = Category.SECURITY
    severity = Severity.HIGH

    def check(self, blocks, file_path, content, config):
        findings = []
        pab = _companion_resources(blocks, "aws_s3_bucket_public_access_block")
        for b in _s3_buckets(blocks):
            if self._is_suppressed(b, config):
                continue
            if b.resource_name not in pab:
                findings.append(self._finding(f"aws_s3_bucket.{b.resource_name}", file_path, b.start_line))
        return findings


class S3EncryptionRule(Rule):
    id = "AWS-S3-003"
    title = "S3 bucket without server-side encryption"
    description = (
        "Unencrypted S3 buckets expose data at rest if access controls are "
        "misconfigured or credentials are compromised. AWS now enables SSE-S3 by "
        "default for new buckets, but explicit KMS encryption is best practice for "
        "sensitive data."
    )
    recommendation = (
        "Add aws_s3_bucket_server_side_encryption_configuration with SSE-KMS. "
        "Use a dedicated KMS key with rotation enabled."
    )
    category = Category.SECURITY
    severity = Severity.HIGH
    fix_example = """resource "aws_s3_bucket_server_side_encryption_configuration" "example" {
  bucket = aws_s3_bucket.example.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.s3.arn
    }
    bucket_key_enabled = true
  }
}"""

    def check(self, blocks, file_path, content, config):
        findings = []
        enc = _companion_resources(blocks, "aws_s3_bucket_server_side_encryption_configuration")
        for b in _s3_buckets(blocks):
            if self._is_suppressed(b, config):
                continue
            if b.resource_name not in enc:
                findings.append(self._finding(f"aws_s3_bucket.{b.resource_name}", file_path, b.start_line))
        return findings


class S3VersioningRule(Rule):
    id = "AWS-S3-004"
    title = "S3 bucket versioning not enabled"
    description = (
        "Without versioning, accidental deletions, ransomware overwrites, or "
        "application bugs can cause irreversible data loss. Versioning is mandatory "
        "for state files, backups, artifacts, and compliance data."
    )
    recommendation = (
        "Add aws_s3_bucket_versioning with status = 'Enabled'. "
        "Combine with a lifecycle rule to expire old versions and control costs."
    )
    category = Category.RELIABILITY
    severity = Severity.MEDIUM

    def check(self, blocks, file_path, content, config):
        findings = []
        ver_map = _companion_resources(blocks, "aws_s3_bucket_versioning")
        for b in _s3_buckets(blocks):
            if self._is_suppressed(b, config):
                continue
            if b.resource_name not in ver_map:
                findings.append(self._finding(f"aws_s3_bucket.{b.resource_name}", file_path, b.start_line))
            else:
                for ver in ver_map[b.resource_name]:
                    vc = ver.first_nested("versioning_configuration")
                    if vc and vc.attr("status").lower() not in ("enabled",):
                        findings.append(self._finding(f"aws_s3_bucket.{b.resource_name}", file_path, b.start_line, "status != Enabled"))
        return findings


class S3LoggingRule(Rule):
    id = "AWS-S3-005"
    title = "S3 bucket access logging not enabled"
    description = (
        "Without access logging, there is no audit trail for GetObject/PutObject/DeleteObject "
        "operations. This impairs incident response and may violate compliance requirements "
        "(PCI-DSS, HIPAA, SOC 2)."
    )
    recommendation = (
        "Add aws_s3_bucket_logging pointing to a dedicated logging bucket. "
        "Alternatively, use AWS CloudTrail data events for more detailed S3 auditing."
    )
    category = Category.COMPLIANCE
    severity = Severity.MEDIUM

    def check(self, blocks, file_path, content, config):
        findings = []
        log_map = _companion_resources(blocks, "aws_s3_bucket_logging")
        for b in _s3_buckets(blocks):
            if self._is_suppressed(b, config):
                continue
            if b.resource_name not in log_map:
                findings.append(self._finding(f"aws_s3_bucket.{b.resource_name}", file_path, b.start_line))
        return findings


class S3TLSPolicyRule(Rule):
    id = "AWS-S3-006"
    title = "S3 bucket policy does not enforce TLS"
    description = (
        "Without a bucket policy requiring aws:SecureTransport, clients can access "
        "the bucket over unencrypted HTTP connections."
    )
    recommendation = (
        "Add an aws_s3_bucket_policy with a Deny statement for "
        'Condition: { Bool: { "aws:SecureTransport": "false" } }.'
    )
    category = Category.SECURITY
    severity = Severity.MEDIUM
    fix_example = """{
  "Effect": "Deny",
  "Principal": "*",
  "Action": "s3:*",
  "Resource": ["arn:aws:s3:::BUCKET/*", "arn:aws:s3:::BUCKET"],
  "Condition": { "Bool": { "aws:SecureTransport": "false" } }
}"""

    _TLS_PATTERN = re.compile(r'aws:SecureTransport', re.IGNORECASE)

    def check(self, blocks, file_path, content, config):
        findings = []
        policy_buckets = set()
        for b in resources(blocks):
            if b.resource_type == "aws_s3_bucket_policy":
                bucket_ref = b.attr("bucket")
                m = re.search(r'aws_s3_bucket\.(\w+)', bucket_ref)
                if m and self._TLS_PATTERN.search(b.body):
                    policy_buckets.add(m.group(1))

        for b in _s3_buckets(blocks):
            if self._is_suppressed(b, config):
                continue
            if b.resource_name not in policy_buckets:
                findings.append(self._finding(f"aws_s3_bucket.{b.resource_name}", file_path, b.start_line))
        return findings
