"""AWS IAM rules."""

from __future__ import annotations

import re

from infracheck.models import Category, Severity
from infracheck.parser import Block, resources
from infracheck.rules.base import Rule
from infracheck.config import InfracheckConfig


class IAMRoleWildcardRule(Rule):
    id = "AWS-IAM-001"
    title = "IAM role/policy uses wildcard action or resource"
    description = (
        "IAM policies with Action: '*' or Resource: '*' grant full administrative "
        "or broad permissions that violate the principle of least privilege. "
        "This is a high-severity finding per CIS AWS Benchmark."
    )
    recommendation = (
        "Enumerate specific actions and resources. Use IAM Access Analyzer to generate "
        "least-privilege policies from CloudTrail. Apply permission boundaries for "
        "developer roles."
    )
    category = Category.SECURITY
    severity = Severity.HIGH
    references = [
        "https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html",
        "https://www.cisecurity.org/benchmark/amazon_web_services",
    ]

    _WILDCARD = re.compile(r'"[Aa]ctions?"\s*:\s*\[?\s*"\*"', re.DOTALL)
    _EFFECT_ALLOW = re.compile(r'"[Ee]ffect"\s*:\s*"Allow"')

    def check(self, blocks, file_path, content, config):
        findings = []
        iam_types = {"aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"}
        for b in resources(blocks):
            if b.resource_type not in iam_types:
                continue
            if self._is_suppressed(b, config):
                continue
            policy_body = b.attr("policy") + b.body
            if self._WILDCARD.search(policy_body) and self._EFFECT_ALLOW.search(policy_body):
                findings.append(self._finding(f"{b.resource_type}.{b.resource_name}", file_path, b.start_line))
        return findings


class IAMAccessKeyRotationRule(Rule):
    id = "AWS-IAM-002"
    title = "IAM user access key defined in Terraform"
    description = (
        "Defining IAM access keys in Terraform stores the secret access key in state "
        "files. Long-lived access keys are a primary target for credential theft and "
        "should be avoided in favour of role-based access."
    )
    recommendation = (
        "Use IAM roles with instance profiles, ECS task roles, or Lambda execution roles "
        "instead of long-lived access keys. If keys are unavoidable, rotate them at least "
        "every 90 days and use AWS Secrets Manager to store them."
    )
    category = Category.SECURITY
    severity = Severity.HIGH

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "aws_iam_access_key"):
            if self._is_suppressed(b, config):
                continue
            findings.append(self._finding(f"aws_iam_access_key.{b.resource_name}", file_path, b.start_line))
        return findings


class IAMRoleAdminPolicyRule(Rule):
    id = "AWS-IAM-003"
    title = "IAM role attached to AdministratorAccess managed policy"
    description = (
        "Attaching the AWS-managed AdministratorAccess policy grants full account access. "
        "This should be limited to break-glass emergency roles with MFA enforcement."
    )
    recommendation = (
        "Replace AdministratorAccess with a scoped custom policy. "
        "If admin access is needed, require MFA via a condition in the trust policy "
        "and enable CloudTrail logging."
    )
    category = Category.SECURITY
    severity = Severity.HIGH

    _ADMIN_POLICY = re.compile(r'AdministratorAccess', re.IGNORECASE)

    def check(self, blocks, file_path, content, config):
        findings = []
        attach_types = {"aws_iam_role_policy_attachment", "aws_iam_user_policy_attachment", "aws_iam_group_policy_attachment"}
        for b in resources(blocks):
            if b.resource_type not in attach_types:
                continue
            if self._is_suppressed(b, config):
                continue
            if self._ADMIN_POLICY.search(b.attr("policy_arn") or b.body):
                findings.append(self._finding(f"{b.resource_type}.{b.resource_name}", file_path, b.start_line))
        return findings


class IAMPasswordPolicyRule(Rule):
    id = "AWS-IAM-004"
    title = "IAM account password policy not configured or too weak"
    description = (
        "Without a strong password policy, IAM console users are susceptible to "
        "brute-force and credential stuffing. CIS AWS Benchmark requires: "
        "min length 14, uppercase, lowercase, numbers, symbols, max age 90."
    )
    recommendation = (
        "Define aws_iam_account_password_policy with: "
        "minimum_password_length = 14, require_uppercase/lowercase/numbers/symbols = true, "
        "max_password_age = 90, password_reuse_prevention = 24."
    )
    category = Category.SECURITY
    severity = Severity.MEDIUM
    references = ["https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_passwords_account-policy.html"]

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "aws_iam_account_password_policy"):
            if self._is_suppressed(b, config):
                continue
            issues = []
            if (b.attr_int("minimum_password_length") or 0) < 14:
                issues.append("minimum_password_length < 14")
            if b.attr_bool("require_uppercase_characters") is False:
                issues.append("uppercase not required")
            if b.attr_bool("require_lowercase_characters") is False:
                issues.append("lowercase not required")
            if b.attr_bool("require_numbers") is False:
                issues.append("numbers not required")
            if b.attr_bool("require_symbols") is False:
                issues.append("symbols not required")
            if (b.attr_int("max_password_age") or 999) > 90:
                issues.append("max_password_age > 90 days")
            if issues:
                findings.append(self._finding(
                    "aws_iam_account_password_policy", file_path, b.start_line,
                    "; ".join(issues),
                ))
        return findings


class IAMMFARule(Rule):
    id = "AWS-IAM-005"
    title = "IAM user without MFA device defined"
    description = (
        "IAM console users without MFA can be compromised by password theft alone. "
        "MFA is a critical control for privileged accounts."
    )
    recommendation = (
        "Define aws_iam_virtual_mfa_device and aws_iam_user_login_profile for each "
        "human IAM user, or enforce MFA via an IAM policy condition: "
        'Condition: { BoolIfExists: { "aws:MultiFactorAuthPresent": "true" } }.'
    )
    category = Category.SECURITY
    severity = Severity.MEDIUM

    def check(self, blocks, file_path, content, config):
        findings = []
        users_with_login = set()
        users_with_mfa = set()

        for b in resources(blocks):
            if b.resource_type == "aws_iam_user_login_profile":
                user_ref = b.attr("user")
                m = re.search(r'aws_iam_user\.(\w+)', user_ref)
                if m:
                    users_with_login.add(m.group(1))
            if b.resource_type == "aws_iam_virtual_mfa_device":
                users_with_mfa.add(b.resource_name)

        for b in resources(blocks, "aws_iam_user"):
            if self._is_suppressed(b, config):
                continue
            if b.resource_name in users_with_login and b.resource_name not in users_with_mfa:
                findings.append(self._finding(f"aws_iam_user.{b.resource_name}", file_path, b.start_line))
        return findings
