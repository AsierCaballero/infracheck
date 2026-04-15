"""
General Terraform rules — apply regardless of cloud provider.
Rules: G001–G008
"""

from __future__ import annotations

import re

from infracheck.models import Category, Finding, Severity
from infracheck.parser import Block, resources, providers, terraform_block
from infracheck.rules.base import Rule
from infracheck.config import InfracheckConfig


# ── G001 — Hardcoded secrets ──────────────────────────────────────────────────

_SECRET_PATTERNS: list[tuple[str, str]] = [
    (r'(?i)(password|passwd)\s*=\s*"(?!.*\$\{)[^"]{4,}"', "Hardcoded password"),
    (r'(?i)(secret|secret_key|client_secret)\s*=\s*"(?!.*\$\{)[^"]{4,}"', "Hardcoded secret"),
    (r'(?i)(api_key|apikey)\s*=\s*"(?!.*\$\{)[^"]{4,}"', "Hardcoded API key"),
    (r'(?i)access_key\s*=\s*"(?!.*\$\{)[A-Z0-9]{16,}"', "Hardcoded access key"),
    (r'(?i)private_key\s*=\s*"-----BEGIN', "Hardcoded private key"),
    (r'(?i)token\s*=\s*"(?!.*\$\{)[a-zA-Z0-9_\-\.]{20,}"', "Hardcoded token"),
]

# These attribute values are safe (variable/data/local references)
_SAFE_VALUE_PATTERNS = re.compile(
    r'(var\.|data\.|local\.|module\.|random_|aws_secretsmanager|azurerm_key_vault_secret)',
    re.IGNORECASE,
)


class HardcodedSecretsRule(Rule):
    id = "G001"
    title = "Hardcoded sensitive value"
    description = (
        "A sensitive attribute (password, secret, API key, token, private key) "
        "contains a hardcoded plain-text value. This is a critical security risk "
        "as credentials committed to VCS are easily compromised."
    )
    recommendation = (
        "Use variable with sensitive = true, a secrets manager reference "
        "(var.db_password, data.aws_secretsmanager_secret_version.x.secret_string), "
        "or an environment variable. Never commit credentials to source control."
    )
    category = Category.SECURITY
    severity = Severity.CRITICAL
    fix_example = """# BAD
resource "aws_db_instance" "db" {
  password = "MySuperSecret123!"
}

# GOOD
variable "db_password" {
  type      = string
  sensitive = true
}

resource "aws_db_instance" "db" {
  password = var.db_password
}"""
    references = [
        "https://cwe.mitre.org/data/definitions/798.html",
        "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
    ]

    def check(self, blocks: list[Block], file_path: str, content: str, config: InfracheckConfig) -> list[Finding]:
        findings = []
        for pattern, label in _SECRET_PATTERNS:
            for m in re.finditer(pattern, content):
                if _SAFE_VALUE_PATTERNS.search(m.group(0)):
                    continue
                lineno = content[: m.start()].count("\n") + 1
                findings.append(self._finding("(global)", file_path, lineno, label))
        return findings


# ── G002 — Missing required tags ──────────────────────────────────────────────

_TAGGABLE_PREFIXES = ("aws_", "azurerm_", "google_")
_NON_TAGGABLE = {
    "aws_iam_policy_document", "aws_caller_identity", "aws_partition",
    "aws_region", "aws_availability_zones",
    "azurerm_resource_group",  # group itself holds tags
    "google_project_iam_binding", "google_project_iam_member",
}


class MissingTagsRule(Rule):
    id = "G002"
    title = "Missing required resource tags"
    description = (
        "Resources without standard tags hinder cost allocation, ownership tracking, "
        "and compliance reporting. Tags are mandatory for FinOps governance."
    )
    recommendation = (
        "Add a 'tags' (AWS/Azure) or 'labels' (GCP) block with at minimum: "
        "{required_tags}. Use a locals block with common tags to avoid repetition."
    )
    category = Category.BEST_PRACTICE
    severity = Severity.LOW
    fix_example = """locals {
  common_tags = {
    environment = "production"
    owner       = "platform-team"
    project     = "my-project"
  }
}

resource "aws_instance" "web" {
  # ...
  tags = merge(local.common_tags, { Name = "web-server" })
}"""

    def check(self, blocks: list[Block], file_path: str, content: str, config: InfracheckConfig) -> list[Finding]:
        findings = []
        required = set(t.lower() for t in config.required_tags)
        for block in resources(blocks):
            rtype = block.resource_type
            if not any(rtype.startswith(p) for p in _TAGGABLE_PREFIXES):
                continue
            if rtype in _NON_TAGGABLE:
                continue
            if self._is_suppressed(block, config):
                continue

            # Check for tags/labels attribute or block
            has_tags = (
                block.has_attr("tags")
                or block.has_attr("labels")
                or block.first_nested("tags") is not None
                or block.first_nested("labels") is not None
                or "local.common_tags" in block.body
                or "local.default_tags" in block.body
                or "merge(" in block.body
            )

            resource_addr = f"{rtype}.{block.resource_name}"

            if not has_tags:
                findings.append(self._finding(resource_addr, file_path, block.start_line))
            else:
                # Tags present — verify required keys
                tag_body = block.attr("tags") + " " + block.body
                missing = {t for t in required if t not in tag_body.lower()}
                if missing and "merge(" not in block.body and "local." not in block.body:
                    findings.append(
                        self._finding(
                            resource_addr, file_path, block.start_line,
                            f"missing keys: {', '.join(sorted(missing))}",
                        )
                    )
        return findings


# ── G003 — Oversized instance ─────────────────────────────────────────────────

_LARGE_FAMILIES = {
    # AWS
    "m5.12xlarge", "m5.16xlarge", "m5.24xlarge", "m6i.12xlarge", "m6i.16xlarge",
    "r5.8xlarge", "r5.12xlarge", "r5.16xlarge", "r5.24xlarge",
    "c5.18xlarge", "c5.24xlarge", "c6i.24xlarge",
    "x1.16xlarge", "x1.32xlarge", "x1e.xlarge",
    # Azure
    "Standard_D64s_v3", "Standard_D96s_v5", "Standard_E64s_v3", "Standard_E96s_v5",
    # GCP
    "n2-highmem-64", "n2-highcpu-96", "n1-ultramem-160",
}


class OversizedInstanceRule(Rule):
    id = "G003"
    title = "Potentially oversized instance type"
    description = (
        "Very large instance types carry significant cost. Without proof of utilisation, "
        "they indicate over-provisioning. CRITICAL path: most AWS/Azure/GCP workloads "
        "use < 25% of 12xlarge+ resources on average."
    )
    recommendation = (
        "Right-size based on 2+ weeks of CloudWatch/Azure Monitor/Cloud Monitoring data. "
        "Use Reserved Instances or Savings Plans once the correct size is validated. "
        "Add a comment with the justification if the large size is intentional."
    )
    category = Category.FINOPS
    severity = Severity.MEDIUM

    def check(self, blocks: list[Block], file_path: str, content: str, config: InfracheckConfig) -> list[Finding]:
        findings = []
        large = _LARGE_FAMILIES | set(config.large_instance_families)
        for block in resources(blocks):
            if self._is_suppressed(block, config):
                continue
            itype = block.attr("instance_type") or block.attr("vm_size") or block.attr("machine_type")
            if itype and itype in large:
                resource_addr = f"{block.resource_type}.{block.resource_name}"
                findings.append(self._finding(resource_addr, file_path, block.start_line, itype))
        return findings


# ── G004 — Provider version not pinned ───────────────────────────────────────


class ProviderVersionPinnedRule(Rule):
    id = "G004"
    title = "Provider version not pinned"
    description = (
        "Unpinned provider versions can cause silent breaking changes when new provider "
        "versions are released. This leads to plan drift across environments and "
        "unreproducible deployments."
    )
    recommendation = (
        "Pin provider versions in the terraform.required_providers block: "
        'version = "~> 5.0". Also set required_version for the Terraform binary.'
    )
    category = Category.BEST_PRACTICE
    severity = Severity.LOW
    fix_example = """terraform {
  required_version = "~> 1.7"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.40"
    }
  }
}"""

    def check(self, blocks: list[Block], file_path: str, content: str, config: InfracheckConfig) -> list[Finding]:
        findings = []
        tf = terraform_block(blocks)
        if not tf:
            return findings

        # Check required_version
        if not tf.has_attr("required_version") and "required_version" not in tf.body:
            findings.append(self._finding("terraform", file_path, tf.start_line, "required_version not set"))

        # Check each provider entry in required_providers
        req_providers = tf.first_nested("required_providers")
        if not req_providers:
            # No required_providers block at all — check for loose provider blocks
            for p in providers(blocks):
                pname = p.labels[0] if p.labels else "unknown"
                if not p.has_attr("version"):
                    findings.append(self._finding(f"provider.{pname}", file_path, p.start_line, "version not pinned"))
        else:
            # required_providers block — verify each provider has a version
            for line in req_providers.body.splitlines():
                if "=" in line and "source" not in line and "version" not in line:
                    # This is a provider entry without version
                    pass  # complex to parse inline, skip for now

        return findings


# ── G005 — Remote state not configured ───────────────────────────────────────


class RemoteStateRule(Rule):
    id = "G005"
    title = "No remote backend configured"
    description = (
        "Without a remote backend, Terraform state is stored locally. This prevents "
        "team collaboration, loses state on machine failure, and has no state locking."
    )
    recommendation = (
        "Configure a remote backend (S3+DynamoDB, Azure Blob, GCS, Terraform Cloud). "
        "Enable state encryption and access control."
    )
    category = Category.RELIABILITY
    severity = Severity.MEDIUM
    fix_example = """terraform {
  backend "s3" {
    bucket         = "my-tf-state"
    key            = "prod/terraform.tfstate"
    region         = "eu-west-1"
    encrypt        = true
    dynamodb_table = "tf-state-lock"
  }
}"""

    def check(self, blocks: list[Block], file_path: str, content: str, config: InfracheckConfig) -> list[Finding]:
        tf = terraform_block(blocks)
        if not tf:
            return []
        has_backend = tf.first_nested("backend") is not None or "backend" in tf.body
        if has_backend:
            return []
        return [self._finding("terraform", file_path, tf.start_line)]


# ── G006 — Wildcard IAM permissions ──────────────────────────────────────────

_WILDCARD_PATTERN = re.compile(
    r'(?i)(actions|effect|not_actions)\s*=\s*\[([^\]]*\*[^\]]*)\]'
)
_ALLOW_ALL_EFFECT = re.compile(r'effect\s*=\s*"Allow"', re.IGNORECASE)


class WildcardIAMRule(Rule):
    id = "G006"
    title = "Wildcard (*) IAM/IAP action in policy"
    description = (
        "Using '*' in IAM policy actions or resources grants excessive permissions. "
        "This violates the principle of least privilege and is a frequent source of "
        "privilege escalation vulnerabilities."
    )
    recommendation = (
        "Enumerate only the specific actions required by the workload. "
        "Use IAM Access Analyzer to generate least-privilege policies from access logs."
    )
    category = Category.SECURITY
    severity = Severity.HIGH
    references = ["https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html"]

    def check(self, blocks: list[Block], file_path: str, content: str, config: InfracheckConfig) -> list[Finding]:
        findings = []
        iam_resources = [
            b for b in resources(blocks)
            if "iam" in b.resource_type or "role" in b.resource_type
            or "policy" in b.resource_type
        ]
        for block in iam_resources:
            if self._is_suppressed(block, config):
                continue
            if _WILDCARD_PATTERN.search(block.body) and _ALLOW_ALL_EFFECT.search(block.body):
                resource_addr = f"{block.resource_type}.{block.resource_name}"
                findings.append(self._finding(resource_addr, file_path, block.start_line))
        return findings


# ── G007 — Deprecated lifecycle ignore_changes = all ─────────────────────────


class IgnoreChangesAllRule(Rule):
    id = "G007"
    title = "lifecycle ignore_changes = all detected"
    description = (
        "ignore_changes = all tells Terraform to never update the resource after creation. "
        "This silently ignores configuration drift and can mask security misconfigurations."
    )
    recommendation = (
        "Enumerate specific attributes to ignore instead of using 'all'. "
        "If the resource is managed outside Terraform, consider importing it or "
        "using a data source instead."
    )
    category = Category.BEST_PRACTICE
    severity = Severity.LOW

    _PATTERN = re.compile(r'ignore_changes\s*=\s*all', re.IGNORECASE)

    def check(self, blocks: list[Block], file_path: str, content: str, config: InfracheckConfig) -> list[Finding]:
        findings = []
        for block in resources(blocks):
            if self._PATTERN.search(block.body):
                resource_addr = f"{block.resource_type}.{block.resource_name}"
                findings.append(self._finding(resource_addr, file_path, block.start_line))
        return findings


# ── G008 — count/for_each on security-sensitive resources ────────────────────


class CountZeroRule(Rule):
    id = "G008"
    title = "Resource may be conditionally disabled (count = 0)"
    description = (
        "Using count = 0 on security resources (encryption, backup, audit logging) "
        "means the resource is never created, silently disabling the protection."
    )
    recommendation = (
        "Replace count-based conditionals on security resources with explicit "
        "boolean flags and document why the control is disabled in non-production. "
        "Consider using var.environment == 'production' ? 1 : 1 to always create."
    )
    category = Category.SECURITY
    severity = Severity.MEDIUM

    _SECURITY_TYPES = {
        "aws_cloudtrail", "aws_config_configuration_recorder",
        "aws_guardduty_detector", "aws_securityhub_account",
        "azurerm_monitor_diagnostic_setting", "azurerm_security_center_subscription_pricing",
        "google_logging_project_sink",
    }

    def check(self, blocks: list[Block], file_path: str, content: str, config: InfracheckConfig) -> list[Finding]:
        findings = []
        for block in resources(blocks):
            if block.resource_type not in self._SECURITY_TYPES:
                continue
            count_val = block.attr("count")
            if count_val == "0":
                resource_addr = f"{block.resource_type}.{block.resource_name}"
                findings.append(self._finding(resource_addr, file_path, block.start_line))
        return findings
