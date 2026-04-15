"""Tests for general rules G001–G008."""

import pytest
from tests.conftest import check, assert_finding, assert_no_findings
from infracheck.rules.general import (
    HardcodedSecretsRule, MissingTagsRule, OversizedInstanceRule,
    ProviderVersionPinnedRule, RemoteStateRule, WildcardIAMRule,
    IgnoreChangesAllRule, CountZeroRule,
)
from infracheck.models import Severity


# ── G001 ──────────────────────────────────────────────────────────────────────

class TestG001HardcodedSecrets:
    rule = HardcodedSecretsRule()

    def test_detects_hardcoded_password(self):
        assert_finding(self.rule, 'password = "MySuperSecret123!"', severity=Severity.CRITICAL)

    def test_detects_hardcoded_secret(self):
        assert_finding(self.rule, 'secret = "abc123defghij456"')

    def test_detects_api_key(self):
        assert_finding(self.rule, 'api_key = "AKIAIOSFODNN7EXAMPLE"')

    def test_detects_private_key(self):
        assert_finding(self.rule, 'private_key = "-----BEGIN RSA PRIVATE KEY-----"')

    def test_ignores_var_reference(self):
        assert_no_findings(self.rule, 'password = var.db_password')

    def test_ignores_data_source(self):
        assert_no_findings(self.rule, 'password = data.aws_secretsmanager.x.secret_string')

    def test_ignores_local_reference(self):
        assert_no_findings(self.rule, 'password = local.db_pass')

    def test_short_value_not_flagged(self):
        # 3-char value should not trigger (too short for real credentials)
        assert_no_findings(self.rule, 'api_key = "abc"')


# ── G002 ──────────────────────────────────────────────────────────────────────

class TestG002MissingTags:
    rule = MissingTagsRule()

    def test_flags_aws_resource_without_tags(self):
        tf = '''
resource "aws_instance" "x" {
  ami           = "ami-1"
  instance_type = "t3.micro"
}'''
        assert_finding(self.rule, tf)

    def test_passes_with_required_tags(self):
        tf = '''
resource "aws_instance" "x" {
  ami           = "ami-1"
  instance_type = "t3.micro"
  tags = {
    environment = "production"
    owner       = "platform"
    project     = "demo"
  }
}'''
        assert_no_findings(self.rule, tf)

    def test_passes_with_local_common_tags(self):
        tf = '''
resource "aws_instance" "x" {
  ami           = "ami-1"
  instance_type = "t3.micro"
  tags = local.common_tags
}'''
        assert_no_findings(self.rule, tf)

    def test_passes_with_merge(self):
        tf = '''
resource "aws_instance" "x" {
  ami           = "ami-1"
  instance_type = "t3.micro"
  tags = merge(local.common_tags, { Name = "web" })
}'''
        assert_no_findings(self.rule, tf)

    def test_skips_non_taggable_resource(self):
        tf = '''
resource "aws_iam_policy_document" "x" {
  statement { effect = "Allow" }
}'''
        assert_no_findings(self.rule, tf)


# ── G003 ──────────────────────────────────────────────────────────────────────

class TestG003OversizedInstance:
    rule = OversizedInstanceRule()

    def test_flags_large_instance(self):
        tf = '''
resource "aws_instance" "x" {
  ami           = "ami-1"
  instance_type = "m5.12xlarge"
}'''
        assert_finding(self.rule, tf, severity=Severity.MEDIUM)

    def test_passes_small_instance(self):
        tf = '''
resource "aws_instance" "x" {
  ami           = "ami-1"
  instance_type = "t3.micro"
}'''
        assert_no_findings(self.rule, tf)


# ── G004 ──────────────────────────────────────────────────────────────────────

class TestG004ProviderVersion:
    rule = ProviderVersionPinnedRule()

    def test_flags_terraform_block_without_required_version(self):
        tf = '''
terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}'''
        findings = check(self.rule, tf)
        assert any("required_version" in f.title.lower() or "required_version" in f.recommendation for f in findings)

    def test_passes_with_pinned_version(self):
        tf = '''
terraform {
  required_version = "~> 1.7"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}'''
        # May still flag provider.aws if it checks loose provider blocks
        # The terraform block itself is fine
        findings = check(self.rule, tf)
        version_findings = [f for f in findings if "required_version" in f.title.lower()]
        assert len(version_findings) == 0


# ── G005 ──────────────────────────────────────────────────────────────────────

class TestG005RemoteState:
    rule = RemoteStateRule()

    def test_flags_no_backend(self):
        tf = 'terraform { required_version = "~> 1.7" }'
        assert_finding(self.rule, tf)

    def test_passes_with_s3_backend(self):
        tf = '''
terraform {
  backend "s3" {
    bucket = "my-state"
    key    = "prod/terraform.tfstate"
  }
}'''
        assert_no_findings(self.rule, tf)

    def test_passes_with_gcs_backend(self):
        tf = '''
terraform {
  backend "gcs" {
    bucket = "my-state"
    prefix = "terraform/state"
  }
}'''
        assert_no_findings(self.rule, tf)

    def test_no_finding_when_no_terraform_block(self):
        tf = 'resource "aws_instance" "x" { ami = "ami-1" instance_type = "t3.micro" }'
        assert_no_findings(self.rule, tf)


# ── G006 ──────────────────────────────────────────────────────────────────────

class TestG006WildcardIAM:
    rule = WildcardIAMRule()

    def test_flags_wildcard_action(self):
        tf = '''
resource "aws_iam_policy" "bad" {
  name   = "bad"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      "Effect"   = "Allow"
      "Actions"  = ["*"]
      "Resource" = "*"
    }]
  })
}'''
        assert_finding(self.rule, tf, severity=Severity.HIGH)

    def test_passes_scoped_policy(self):
        tf = '''
resource "aws_iam_policy" "ok" {
  name   = "ok"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      "Effect"   = "Allow"
      "Actions"  = ["s3:GetObject"]
      "Resource" = "arn:aws:s3:::my-bucket/*"
    }]
  })
}'''
        assert_no_findings(self.rule, tf)


# ── G007 ──────────────────────────────────────────────────────────────────────

class TestG007IgnoreChanges:
    rule = IgnoreChangesAllRule()

    def test_flags_ignore_changes_all(self):
        tf = '''
resource "aws_instance" "x" {
  ami           = "ami-1"
  instance_type = "t3.micro"
  lifecycle {
    ignore_changes = all
  }
}'''
        assert_finding(self.rule, tf)

    def test_passes_specific_ignore_changes(self):
        tf = '''
resource "aws_instance" "x" {
  ami           = "ami-1"
  instance_type = "t3.micro"
  lifecycle {
    ignore_changes = [ami]
  }
}'''
        assert_no_findings(self.rule, tf)


# ── G008 ──────────────────────────────────────────────────────────────────────

class TestG008CountZero:
    rule = CountZeroRule()

    def test_flags_cloudtrail_count_zero(self):
        tf = '''
resource "aws_cloudtrail" "disabled" {
  name           = "trail"
  s3_bucket_name = "bucket"
  count          = 0
}'''
        assert_finding(self.rule, tf)

    def test_passes_count_one(self):
        tf = '''
resource "aws_cloudtrail" "enabled" {
  name           = "trail"
  s3_bucket_name = "bucket"
  count          = 1
}'''
        assert_no_findings(self.rule, tf)

    def test_passes_non_security_resource(self):
        tf = '''
resource "aws_s3_bucket" "x" {
  bucket = "my-bucket"
  count  = 0
}'''
        assert_no_findings(self.rule, tf)
