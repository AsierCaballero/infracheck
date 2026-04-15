# ============================================================
# GOOD EXAMPLE — compliant across AWS · Azure · GCP
# This file should produce ZERO critical/high findings.
# ============================================================

terraform {
  required_version = "~> 1.7"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.40"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.90"
    }
    google = {
      source  = "hashicorp/google"
      version = "~> 5.20"
    }
  }

  backend "s3" {
    bucket         = "my-tf-state"
    key            = "prod/terraform.tfstate"
    region         = "eu-west-1"
    encrypt        = true
    dynamodb_table = "tf-state-lock"
  }
}

# ── Common tags ───────────────────────────────────────────────

locals {
  common_tags = {
    environment = "production"
    owner       = "platform-team"
    project     = "infracheck-demo"
  }
}

# ============================================================
# AWS
# ============================================================

provider "aws" { region = "eu-west-1" }

# ── S3 ──────────────────────────────────────────────────────

resource "aws_s3_bucket" "assets" {
  bucket = "my-private-assets"
  tags   = local.common_tags
}

resource "aws_s3_bucket_public_access_block" "assets" {
  bucket                  = aws_s3_bucket.assets.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "assets" {
  bucket = aws_s3_bucket.assets.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.s3.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_versioning" "assets" {
  bucket = aws_s3_bucket.assets.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_logging" "assets" {
  bucket        = aws_s3_bucket.assets.id
  target_bucket = aws_s3_bucket.logs.id
  target_prefix = "s3-access-logs/"
}

resource "aws_s3_bucket" "logs" {
  bucket = "my-access-logs"
  tags   = merge(local.common_tags, { Name = "access-logs" })
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "aws:kms" }
  }
}

resource "aws_s3_bucket_logging" "logs" {
  bucket        = aws_s3_bucket.logs.id
  target_bucket = aws_s3_bucket.logs.id
  target_prefix = "self/"
}

# ── EC2 ──────────────────────────────────────────────────────

resource "aws_instance" "web" {
  ami           = data.aws_ami.al2.id
  instance_type = "t3.small"

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_size = 20
    encrypted   = true
    kms_key_id  = aws_kms_key.ebs.arn
  }

  tags = merge(local.common_tags, { Name = "web-server" })
}

data "aws_ami" "al2" {
  most_recent = true
  owners      = ["amazon"]
  filter {
    name   = "name"
    values = ["amzn2-ami-hvm-*-x86_64-gp2"]
  }
}

# ── KMS ──────────────────────────────────────────────────────

resource "aws_kms_key" "s3" {
  description             = "S3 encryption key"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  tags                    = local.common_tags
}

resource "aws_kms_key" "ebs" {
  description             = "EBS encryption key"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  tags                    = local.common_tags
}

# ── Security Group ────────────────────────────────────────────

resource "aws_security_group" "web" {
  name        = "web-sg"
  description = "HTTPS from internet, SSH from VPN only"
  vpc_id      = aws_vpc.main.id

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
    description = "HTTPS"
  }

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
    description = "SSH from corporate VPN"
  }

  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
    description = "HTTPS out"
  }

  tags = local.common_tags
}

# ── RDS ──────────────────────────────────────────────────────

resource "aws_db_instance" "main" {
  engine               = "mysql"
  engine_version       = "8.0"
  instance_class       = "db.t3.micro"
  identifier           = "prod-db"
  username             = "admin"
  password             = var.db_password
  allocated_storage    = 20
  storage_encrypted    = true
  kms_key_id           = aws_kms_key.ebs.arn

  backup_retention_period   = 14
  backup_window             = "03:00-04:00"
  maintenance_window        = "Mon:04:00-Mon:05:00"
  deletion_protection       = true
  multi_az                  = true
  skip_final_snapshot       = false
  final_snapshot_identifier = "prod-db-final"
  publicly_accessible       = false

  tags = local.common_tags
}

variable "db_password" { type = string; sensitive = true }

# ── VPC + Flow Logs ───────────────────────────────────────────

resource "aws_vpc" "main" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = merge(local.common_tags, { Name = "main-vpc" })
}

resource "aws_flow_log" "main" {
  vpc_id          = aws_vpc.main.id
  traffic_type    = "ALL"
  iam_role_arn    = aws_iam_role.flow_log.arn
  log_destination = aws_cloudwatch_log_group.flow_log.arn
  tags            = local.common_tags
}

resource "aws_cloudwatch_log_group" "flow_log" {
  name              = "/aws/vpc/flow-log"
  retention_in_days = 90
  tags              = local.common_tags
}

resource "aws_iam_role" "flow_log" {
  name = "flow-log-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = local.common_tags
}

# ── CloudTrail ────────────────────────────────────────────────

resource "aws_cloudtrail" "main" {
  name                          = "main-trail"
  s3_bucket_name                = aws_s3_bucket.logs.id
  kms_key_id                    = aws_kms_key.s3.arn
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  tags                          = local.common_tags
}

# ── GuardDuty ────────────────────────────────────────────────

resource "aws_guardduty_detector" "main" {
  enable = true
  tags   = local.common_tags
}

# ── Lambda ────────────────────────────────────────────────────

resource "aws_lambda_function" "processor" {
  function_name = "data-processor"
  role          = aws_iam_role.flow_log.arn
  handler       = "index.handler"
  runtime       = "python3.12"
  filename      = "lambda.zip"

  tracing_config { mode = "Active" }

  tags = local.common_tags
}

# ============================================================
# Azure (minimal — full config in azure.tf)
# ============================================================

provider "azurerm" { features {} }

resource "azurerm_storage_account" "good" {
  name                      = "mygoodstorage"
  resource_group_name       = "rg-prod"
  location                  = "westeurope"
  account_tier              = "Standard"
  account_replication_type  = "ZRS"
  enable_https_traffic_only = true
  min_tls_version           = "TLS1_2"
  allow_blob_public_access  = false

  network_rules {
    default_action             = "Deny"
    ip_rules                   = ["10.0.0.0/8"]
    virtual_network_subnet_ids = []
    bypass                     = ["AzureServices"]
  }

  tags = local.common_tags
}

# ============================================================
# GCP (minimal — full config in gcp.tf)
# ============================================================

provider "google" { project = "my-project"; region = "europe-west1" }

resource "google_storage_bucket" "good" {
  name     = "my-secure-bucket"
  location = "EU"

  versioning { enabled = true }
  logging {
    log_bucket = "my-log-bucket"
    log_object_prefix = "storage-logs/"
  }

  labels = {
    environment = "production"
    owner       = "platform-team"
    project     = "infracheck-demo"
  }
}
