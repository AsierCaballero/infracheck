"""AWS Logging, Monitoring and Security services rules."""

from __future__ import annotations

import re

from infracheck.models import Category, Severity
from infracheck.parser import Block, resources
from infracheck.rules.base import Rule
from infracheck.config import InfracheckConfig


class CloudTrailEncryptionRule(Rule):
    id = "AWS-LOG-001"
    title = "CloudTrail trail without KMS encryption"
    description = (
        "CloudTrail logs without encryption can be read by anyone with S3 access. "
        "Audit logs often contain sensitive API call details including request parameters."
    )
    recommendation = (
        "Set kms_key_id on aws_cloudtrail to encrypt logs with a dedicated KMS key. "
        "Ensure the key policy allows CloudTrail to use it."
    )
    category = Category.COMPLIANCE
    severity = Severity.MEDIUM

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "aws_cloudtrail"):
            if self._is_suppressed(b, config):
                continue
            if not b.attr("kms_key_id"):
                findings.append(self._finding(f"aws_cloudtrail.{b.resource_name}", file_path, b.start_line))
        return findings


class CloudTrailMultiRegionRule(Rule):
    id = "AWS-LOG-002"
    title = "CloudTrail not configured for multi-region logging"
    description = (
        "Single-region CloudTrail trails miss API activity in other regions. "
        "Attackers often pivot to other regions to avoid detection."
    )
    recommendation = (
        "Set is_multi_region_trail = true and include_global_service_events = true "
        "to capture all activity including IAM, STS, and CloudFront."
    )
    category = Category.COMPLIANCE
    severity = Severity.MEDIUM
    references = ["https://docs.aws.amazon.com/awscloudtrail/latest/userguide/receive-cloudtrail-log-files-from-multiple-regions.html"]

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "aws_cloudtrail"):
            if self._is_suppressed(b, config):
                continue
            issues = []
            if b.attr_bool("is_multi_region_trail") is not True:
                issues.append("is_multi_region_trail = false")
            if b.attr_bool("include_global_service_events") is not True:
                issues.append("include_global_service_events = false")
            if issues:
                findings.append(self._finding(f"aws_cloudtrail.{b.resource_name}", file_path, b.start_line, "; ".join(issues)))
        return findings


class CloudTrailLogValidationRule(Rule):
    id = "AWS-LOG-003"
    title = "CloudTrail log file validation disabled"
    description = (
        "Without log file validation, it's impossible to detect whether CloudTrail "
        "logs have been tampered with or deleted. This undermines forensic integrity."
    )
    recommendation = (
        "Set enable_log_file_validation = true. "
        "This creates a digest file signed with the AWS CloudTrail private key."
    )
    category = Category.COMPLIANCE
    severity = Severity.LOW

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "aws_cloudtrail"):
            if self._is_suppressed(b, config):
                continue
            if b.attr_bool("enable_log_file_validation") is not True:
                findings.append(self._finding(f"aws_cloudtrail.{b.resource_name}", file_path, b.start_line))
        return findings


class GuardDutyEnabledRule(Rule):
    id = "AWS-LOG-004"
    title = "GuardDuty detector disabled"
    description = (
        "GuardDuty provides threat detection for unusual API calls, potentially "
        "compromised instances, and malicious reconnaissance. A disabled detector "
        "provides zero runtime security visibility."
    )
    recommendation = (
        "Set enable = true on aws_guardduty_detector. "
        "Enable additional protection plans: S3, EKS, Malware Protection, RDS, Lambda."
    )
    category = Category.SECURITY
    severity = Severity.HIGH

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "aws_guardduty_detector"):
            if self._is_suppressed(b, config):
                continue
            if b.attr_bool("enable") is False:
                findings.append(self._finding(f"aws_guardduty_detector.{b.resource_name}", file_path, b.start_line))
        return findings


class KMSKeyRotationRule(Rule):
    id = "AWS-LOG-005"
    title = "KMS key without automatic rotation"
    description = (
        "Without automatic key rotation, a compromised KMS key remains usable indefinitely. "
        "AWS best practice and NIST recommend annual key rotation at minimum."
    )
    recommendation = (
        "Set enable_key_rotation = true on aws_kms_key. "
        "AWS rotates the key material annually while retaining old versions for decryption."
    )
    category = Category.SECURITY
    severity = Severity.MEDIUM

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "aws_kms_key"):
            if self._is_suppressed(b, config):
                continue
            if b.attr_bool("enable_key_rotation") is not True:
                findings.append(self._finding(f"aws_kms_key.{b.resource_name}", file_path, b.start_line))
        return findings


class LambdaXRayRule(Rule):
    id = "AWS-LOG-006"
    title = "Lambda function without X-Ray tracing"
    description = (
        "Lambda functions without X-Ray tracing have limited observability for "
        "performance issues, cold starts, and downstream service failures."
    )
    recommendation = (
        "Set tracing_config { mode = 'Active' } on aws_lambda_function. "
        "Also consider enabling CloudWatch Logs with an appropriate retention period."
    )
    category = Category.BEST_PRACTICE
    severity = Severity.LOW

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "aws_lambda_function"):
            if self._is_suppressed(b, config):
                continue
            tracing = b.first_nested("tracing_config")
            if not tracing or tracing.attr("mode").lower() not in ("active", "passthrough"):
                findings.append(self._finding(f"aws_lambda_function.{b.resource_name}", file_path, b.start_line))
        return findings
