# ============================================================
# BAD EXAMPLE — AWS  (DO NOT use in production)
# Triggers: G001, G002, G004, AWS-S3-001..006, AWS-EC2-001..004,
#           AWS-IAM-001..003, AWS-RDS-001..005, AWS-NET-001..005,
#           AWS-LOG-001..006
# ============================================================

terraform {
  required_version = ">= 1.0"
  # G004: no required_providers version pinning
}

provider "aws" {
  region = "eu-west-1"
  # G004: no version
}

# ── S3 ──────────────────────────────────────────────────────

# AWS-S3-001: public ACL
resource "aws_s3_bucket" "bad_public" {
  bucket = "my-public-bucket"
  acl    = "public-read"
  # G002: no tags
}

# AWS-S3-002: no public access block
# AWS-S3-003: no encryption config
# AWS-S3-004: no versioning
# AWS-S3-005: no logging
# AWS-S3-006: no TLS policy
resource "aws_s3_bucket" "bad_bare" {
  bucket = "my-bare-bucket"
  tags = {
    Name = "bare"
    # G002: missing environment/owner/project
  }
}

# ── EC2 ──────────────────────────────────────────────────────

# AWS-EC2-001: no IMDSv2
# AWS-EC2-002: no EBS encryption
# G002: no tags
resource "aws_instance" "bad_web" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.micro"
  root_block_device {
    volume_size = 20
    encrypted   = false
  }
}

# AWS-EC2-003: SSH open to internet
# AWS-EC2-004: all egress allowed
resource "aws_security_group" "bad_sg" {
  name        = "bad-sg"
  description = "Bad security group"
  vpc_id      = "vpc-12345678"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ── IAM ──────────────────────────────────────────────────────

# AWS-IAM-001: wildcard actions
resource "aws_iam_role_policy" "bad_policy" {
  name = "bad-policy"
  role = "my-role"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["*"]
      Resource = "*"
    }]
  })
}

# AWS-IAM-002: access key in TF
resource "aws_iam_access_key" "bad_key" {
  user = "svc-account"
}

# AWS-IAM-003: AdministratorAccess attached
resource "aws_iam_role_policy_attachment" "bad_admin" {
  role       = "my-role"
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

# G001: hardcoded password
resource "aws_db_instance" "bad_rds" {
  engine               = "mysql"
  instance_class       = "db.t3.micro"
  username             = "admin"
  password             = "SuperSecret123!"
  allocated_storage    = 20
  # AWS-RDS-001: backup disabled
  backup_retention_period = 0
  # AWS-RDS-002: no encryption
  storage_encrypted    = false
  # AWS-RDS-003: publicly accessible
  publicly_accessible  = true
  # AWS-RDS-004: no deletion protection
  # AWS-RDS-005: no multi_az
}

# ── EKS ──────────────────────────────────────────────────────

# AWS-NET-001: public endpoint unrestricted
# AWS-NET-002: no control plane logs
resource "aws_eks_cluster" "bad_eks" {
  name     = "bad-eks"
  role_arn = "arn:aws:iam::123456789012:role/eks-role"

  vpc_config {
    subnet_ids              = ["subnet-1", "subnet-2"]
    endpoint_public_access  = true
    endpoint_private_access = false
  }
  # enabled_cluster_log_types not set
}

# ── ALB ──────────────────────────────────────────────────────

# AWS-NET-003: no access logs
resource "aws_lb" "bad_alb" {
  name               = "bad-alb"
  load_balancer_type = "application"
  subnets            = ["subnet-1", "subnet-2"]
  # no access_logs block
}

# AWS-NET-004: HTTP listener without redirect
resource "aws_lb_listener" "bad_http" {
  load_balancer_arn = aws_lb.bad_alb.arn
  port              = "80"
  protocol          = "HTTP"
  default_action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:..."
  }
}

# ── VPC ──────────────────────────────────────────────────────

# AWS-NET-005: no flow logs
resource "aws_vpc" "bad_vpc" {
  cidr_block = "10.0.0.0/16"
}

# ── CloudTrail ───────────────────────────────────────────────

# AWS-LOG-001: no KMS
# AWS-LOG-002: single region
# AWS-LOG-003: no log validation
resource "aws_cloudtrail" "bad_trail" {
  name                          = "bad-trail"
  s3_bucket_name                = "my-trail-bucket"
  is_multi_region_trail         = false
  include_global_service_events = false
  enable_log_file_validation    = false
}

# AWS-LOG-004: GuardDuty disabled
resource "aws_guardduty_detector" "bad" {
  enable = false
}

# AWS-LOG-005: KMS without rotation
resource "aws_kms_key" "bad_key" {
  description         = "bad key"
  enable_key_rotation = false
}

# AWS-LOG-006: Lambda without X-Ray
resource "aws_lambda_function" "bad_lambda" {
  function_name = "bad-lambda"
  role          = "arn:aws:iam::123:role/lambda"
  handler       = "index.handler"
  runtime       = "python3.12"
  filename      = "lambda.zip"
  # no tracing_config
}
