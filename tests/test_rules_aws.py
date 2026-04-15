"""Tests for AWS rules."""

import pytest
from tests.conftest import check, assert_finding, assert_no_findings
from infracheck.rules.aws.s3 import (
    S3PublicAclRule, S3PublicAccessBlockRule, S3EncryptionRule,
    S3VersioningRule, S3LoggingRule, S3TLSPolicyRule,
)
from infracheck.rules.aws.ec2 import (
    EC2IMDSv2Rule, EC2EBSEncryptedRule,
    SecurityGroupOpenIngressRule, SecurityGroupAllEgressRule,
)
from infracheck.rules.aws.iam import (
    IAMRoleWildcardRule, IAMAccessKeyRotationRule,
    IAMRoleAdminPolicyRule, IAMPasswordPolicyRule,
)
from infracheck.rules.aws.rds import (
    RDSBackupRule, RDSEncryptionRule, RDSPubliclyAccessibleRule,
    RDSDeletionProtectionRule, RDSMultiAZRule,
)
from infracheck.rules.aws.network import (
    EKSPublicEndpointRule, ALBAccessLogsRule, ALBHTTPSListenerRule, VPCFlowLogsRule,
)
from infracheck.rules.aws.logging import (
    CloudTrailEncryptionRule, CloudTrailMultiRegionRule,
    GuardDutyEnabledRule, KMSKeyRotationRule, LambdaXRayRule,
)
from infracheck.models import Severity


# ── S3 ────────────────────────────────────────────────────────────────────────

class TestS3PublicAcl:
    rule = S3PublicAclRule()

    def test_flags_public_read(self):
        tf = 'resource "aws_s3_bucket" "b" { bucket = "x" acl = "public-read" }'
        assert_finding(self.rule, tf, severity=Severity.CRITICAL)

    def test_flags_public_read_write(self):
        tf = 'resource "aws_s3_bucket" "b" { bucket = "x" acl = "public-read-write" }'
        assert_finding(self.rule, tf, severity=Severity.CRITICAL)

    def test_passes_private(self):
        tf = 'resource "aws_s3_bucket" "b" { bucket = "x" acl = "private" }'
        assert_no_findings(self.rule, tf)

    def test_passes_no_acl(self):
        tf = 'resource "aws_s3_bucket" "b" { bucket = "x" }'
        assert_no_findings(self.rule, tf)


class TestS3PublicAccessBlock:
    rule = S3PublicAccessBlockRule()

    def test_flags_missing_block(self):
        tf = 'resource "aws_s3_bucket" "b" { bucket = "x" }'
        assert_finding(self.rule, tf, severity=Severity.HIGH)

    def test_passes_with_block(self):
        tf = '''
resource "aws_s3_bucket" "b" { bucket = "x" }
resource "aws_s3_bucket_public_access_block" "b" {
  bucket                  = aws_s3_bucket.b.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}'''
        assert_no_findings(self.rule, tf)


class TestS3Encryption:
    rule = S3EncryptionRule()

    def test_flags_missing_encryption(self):
        tf = 'resource "aws_s3_bucket" "b" { bucket = "x" }'
        assert_finding(self.rule, tf, severity=Severity.HIGH)

    def test_passes_with_encryption(self):
        tf = '''
resource "aws_s3_bucket" "b" { bucket = "x" }
resource "aws_s3_bucket_server_side_encryption_configuration" "b" {
  bucket = aws_s3_bucket.b.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}'''
        assert_no_findings(self.rule, tf)


class TestS3Versioning:
    rule = S3VersioningRule()

    def test_flags_no_versioning(self):
        tf = 'resource "aws_s3_bucket" "b" { bucket = "x" }'
        assert_finding(self.rule, tf)

    def test_passes_versioning_enabled(self):
        tf = '''
resource "aws_s3_bucket" "b" { bucket = "x" }
resource "aws_s3_bucket_versioning" "b" {
  bucket = aws_s3_bucket.b.id
  versioning_configuration { status = "Enabled" }
}'''
        assert_no_findings(self.rule, tf)

    def test_flags_versioning_suspended(self):
        tf = '''
resource "aws_s3_bucket" "b" { bucket = "x" }
resource "aws_s3_bucket_versioning" "b" {
  bucket = aws_s3_bucket.b.id
  versioning_configuration { status = "Suspended" }
}'''
        assert_finding(self.rule, tf)


# ── EC2 ───────────────────────────────────────────────────────────────────────

class TestEC2IMDSv2:
    rule = EC2IMDSv2Rule()

    def test_flags_no_metadata_options(self):
        tf = 'resource "aws_instance" "x" { ami = "ami-1" instance_type = "t3.micro" }'
        assert_finding(self.rule, tf, severity=Severity.HIGH)

    def test_flags_imdsv1_tokens_optional(self):
        tf = '''
resource "aws_instance" "x" {
  ami           = "ami-1"
  instance_type = "t3.micro"
  metadata_options {
    http_tokens = "optional"
  }
}'''
        assert_finding(self.rule, tf)

    def test_passes_imdsv2_required(self):
        tf = '''
resource "aws_instance" "x" {
  ami           = "ami-1"
  instance_type = "t3.micro"
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }
}'''
        assert_no_findings(self.rule, tf)


class TestEC2EBSEncrypted:
    rule = EC2EBSEncryptedRule()

    def test_flags_unencrypted_root_disk(self):
        tf = '''
resource "aws_instance" "x" {
  ami           = "ami-1"
  instance_type = "t3.micro"
  root_block_device {
    volume_size = 20
    encrypted   = false
  }
}'''
        assert_finding(self.rule, tf, severity=Severity.HIGH)

    def test_passes_encrypted_root_disk(self):
        tf = '''
resource "aws_instance" "x" {
  ami           = "ami-1"
  instance_type = "t3.micro"
  root_block_device {
    volume_size = 20
    encrypted   = true
  }
}'''
        assert_no_findings(self.rule, tf)


class TestSecurityGroupOpenIngress:
    rule = SecurityGroupOpenIngressRule()

    def test_flags_open_ssh(self):
        tf = '''
resource "aws_security_group" "bad" {
  name   = "bad"
  vpc_id = "vpc-1"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}'''
        assert_finding(self.rule, tf, severity=Severity.CRITICAL)

    def test_flags_open_rdp(self):
        tf = '''
resource "aws_security_group" "bad" {
  name   = "bad"
  vpc_id = "vpc-1"
  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}'''
        assert_finding(self.rule, tf, severity=Severity.CRITICAL)

    def test_flags_open_mysql(self):
        tf = '''
resource "aws_security_group" "bad" {
  name   = "bad"
  vpc_id = "vpc-1"
  ingress {
    from_port   = 3306
    to_port     = 3306
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}'''
        assert_finding(self.rule, tf, severity=Severity.CRITICAL)

    def test_passes_restricted_ssh(self):
        tf = '''
resource "aws_security_group" "good" {
  name   = "good"
  vpc_id = "vpc-1"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}'''
        assert_no_findings(self.rule, tf)

    def test_passes_https_open(self):
        tf = '''
resource "aws_security_group" "good" {
  name   = "good"
  vpc_id = "vpc-1"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}'''
        assert_no_findings(self.rule, tf)


# ── RDS ───────────────────────────────────────────────────────────────────────

class TestRDSBackup:
    rule = RDSBackupRule()

    def test_flags_backup_disabled(self):
        tf = '''
resource "aws_db_instance" "db" {
  engine = "mysql" instance_class = "db.t3.micro"
  username = "admin" password = var.pass
  backup_retention_period = 0
}'''
        findings = check(self.rule, tf)
        high = [f for f in findings if f.severity == Severity.HIGH]
        assert len(high) == 1

    def test_flags_retention_not_set(self):
        tf = '''
resource "aws_db_instance" "db" {
  engine = "mysql" instance_class = "db.t3.micro"
  username = "admin" password = var.pass
}'''
        findings = check(self.rule, tf)
        low = [f for f in findings if f.severity == Severity.LOW]
        assert len(low) == 1

    def test_passes_with_retention(self):
        tf = '''
resource "aws_db_instance" "db" {
  engine = "mysql" instance_class = "db.t3.micro"
  username = "admin" password = var.pass
  backup_retention_period = 14
}'''
        findings = check(self.rule, tf)
        high = [f for f in findings if f.severity == Severity.HIGH]
        assert len(high) == 0


class TestRDSPublic:
    rule = RDSPubliclyAccessibleRule()

    def test_flags_publicly_accessible(self):
        tf = '''
resource "aws_db_instance" "db" {
  engine = "mysql" instance_class = "db.t3.micro"
  username = "admin" password = var.pass
  publicly_accessible = true
}'''
        assert_finding(self.rule, tf, severity=Severity.CRITICAL)

    def test_passes_private(self):
        tf = '''
resource "aws_db_instance" "db" {
  engine = "mysql" instance_class = "db.t3.micro"
  username = "admin" password = var.pass
  publicly_accessible = false
}'''
        assert_no_findings(self.rule, tf)


class TestRDSEncryption:
    rule = RDSEncryptionRule()

    def test_flags_unencrypted(self):
        tf = '''
resource "aws_db_instance" "db" {
  engine = "mysql" instance_class = "db.t3.micro"
  username = "admin" password = var.pass
  storage_encrypted = false
}'''
        assert_finding(self.rule, tf, severity=Severity.HIGH)

    def test_passes_encrypted(self):
        tf = '''
resource "aws_db_instance" "db" {
  engine = "mysql" instance_class = "db.t3.micro"
  username = "admin" password = var.pass
  storage_encrypted = true
}'''
        assert_no_findings(self.rule, tf)


# ── IAM ───────────────────────────────────────────────────────────────────────

class TestIAMAccessKey:
    rule = IAMAccessKeyRotationRule()

    def test_flags_any_access_key(self):
        tf = 'resource "aws_iam_access_key" "k" { user = "svc-user" }'
        assert_finding(self.rule, tf, severity=Severity.HIGH)


class TestIAMAdminPolicy:
    rule = IAMRoleAdminPolicyRule()

    def test_flags_administrator_access(self):
        tf = '''
resource "aws_iam_role_policy_attachment" "bad" {
  role       = "my-role"
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}'''
        assert_finding(self.rule, tf, severity=Severity.HIGH)

    def test_passes_scoped_policy(self):
        tf = '''
resource "aws_iam_role_policy_attachment" "ok" {
  role       = "my-role"
  policy_arn = "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"
}'''
        assert_no_findings(self.rule, tf)


# ── CloudTrail ────────────────────────────────────────────────────────────────

class TestCloudTrailEncryption:
    rule = CloudTrailEncryptionRule()

    def test_flags_no_kms(self):
        tf = '''
resource "aws_cloudtrail" "t" {
  name           = "trail"
  s3_bucket_name = "bucket"
}'''
        assert_finding(self.rule, tf)

    def test_passes_with_kms(self):
        tf = '''
resource "aws_cloudtrail" "t" {
  name           = "trail"
  s3_bucket_name = "bucket"
  kms_key_id     = aws_kms_key.trail.arn
}'''
        assert_no_findings(self.rule, tf)


class TestCloudTrailMultiRegion:
    rule = CloudTrailMultiRegionRule()

    def test_flags_single_region(self):
        tf = '''
resource "aws_cloudtrail" "t" {
  name                          = "trail"
  s3_bucket_name                = "bucket"
  is_multi_region_trail         = false
  include_global_service_events = false
}'''
        assert_finding(self.rule, tf)

    def test_passes_multi_region(self):
        tf = '''
resource "aws_cloudtrail" "t" {
  name                          = "trail"
  s3_bucket_name                = "bucket"
  is_multi_region_trail         = true
  include_global_service_events = true
}'''
        assert_no_findings(self.rule, tf)


class TestGuardDuty:
    rule = GuardDutyEnabledRule()

    def test_flags_disabled(self):
        tf = 'resource "aws_guardduty_detector" "gd" { enable = false }'
        assert_finding(self.rule, tf, severity=Severity.HIGH)

    def test_passes_enabled(self):
        tf = 'resource "aws_guardduty_detector" "gd" { enable = true }'
        assert_no_findings(self.rule, tf)


class TestKMSRotation:
    rule = KMSKeyRotationRule()

    def test_flags_no_rotation(self):
        tf = 'resource "aws_kms_key" "k" { description = "key" enable_key_rotation = false }'
        assert_finding(self.rule, tf)

    def test_passes_rotation_enabled(self):
        tf = 'resource "aws_kms_key" "k" { description = "key" enable_key_rotation = true }'
        assert_no_findings(self.rule, tf)


class TestLambdaXRay:
    rule = LambdaXRayRule()

    def test_flags_no_tracing(self):
        tf = '''
resource "aws_lambda_function" "fn" {
  function_name = "fn"
  role          = "role-arn"
  handler       = "index.handler"
  runtime       = "python3.12"
  filename      = "fn.zip"
}'''
        assert_finding(self.rule, tf)

    def test_passes_active_tracing(self):
        tf = '''
resource "aws_lambda_function" "fn" {
  function_name = "fn"
  role          = "role-arn"
  handler       = "index.handler"
  runtime       = "python3.12"
  filename      = "fn.zip"
  tracing_config { mode = "Active" }
}'''
        assert_no_findings(self.rule, tf)


# ── EKS ───────────────────────────────────────────────────────────────────────

class TestEKSPublicEndpoint:
    rule = EKSPublicEndpointRule()

    def test_flags_unrestricted_public(self):
        tf = '''
resource "aws_eks_cluster" "k" {
  name     = "k"
  role_arn = "arn"
  vpc_config {
    subnet_ids             = ["s-1"]
    endpoint_public_access = true
  }
}'''
        assert_finding(self.rule, tf, severity=Severity.HIGH)

    def test_passes_private_only(self):
        tf = '''
resource "aws_eks_cluster" "k" {
  name     = "k"
  role_arn = "arn"
  vpc_config {
    subnet_ids              = ["s-1"]
    endpoint_public_access  = false
    endpoint_private_access = true
  }
}'''
        assert_no_findings(self.rule, tf)


# ── ALB ───────────────────────────────────────────────────────────────────────

class TestALBHTTPS:
    rule = ALBHTTPSListenerRule()

    def test_flags_http_forward(self):
        tf = '''
resource "aws_lb_listener" "http" {
  load_balancer_arn = "arn"
  port              = "80"
  protocol          = "HTTP"
  default_action {
    type             = "forward"
    target_group_arn = "tg-arn"
  }
}'''
        assert_finding(self.rule, tf, severity=Severity.HIGH)

    def test_passes_http_redirect(self):
        tf = '''
resource "aws_lb_listener" "redirect" {
  load_balancer_arn = "arn"
  port              = "80"
  protocol          = "HTTP"
  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}'''
        assert_no_findings(self.rule, tf)

    def test_passes_https_listener(self):
        tf = '''
resource "aws_lb_listener" "https" {
  load_balancer_arn = "arn"
  port              = "443"
  protocol          = "HTTPS"
  certificate_arn   = "cert-arn"
  default_action {
    type             = "forward"
    target_group_arn = "tg-arn"
  }
}'''
        assert_no_findings(self.rule, tf)


# ── VPC Flow Logs ─────────────────────────────────────────────────────────────

class TestVPCFlowLogs:
    rule = VPCFlowLogsRule()

    def test_flags_vpc_without_flow_logs(self):
        tf = 'resource "aws_vpc" "v" { cidr_block = "10.0.0.0/16" }'
        assert_finding(self.rule, tf)

    def test_passes_vpc_with_flow_logs(self):
        tf = '''
resource "aws_vpc" "v" { cidr_block = "10.0.0.0/16" }
resource "aws_flow_log" "fl" {
  vpc_id          = aws_vpc.v.id
  traffic_type    = "ALL"
  iam_role_arn    = "arn"
  log_destination = "cw-arn"
}'''
        assert_no_findings(self.rule, tf)
