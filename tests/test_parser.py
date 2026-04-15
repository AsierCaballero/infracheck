"""Tests for the HCL parser."""

import pytest
from infracheck.parser import parse_file, resources, providers, terraform_block, locals_block


TF_SIMPLE = '''
terraform {
  required_version = "~> 1.7"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
  backend "s3" {
    bucket = "my-state"
  }
}

provider "aws" {
  region = "eu-west-1"
}

locals {
  env = "production"
}

resource "aws_s3_bucket" "example" {
  bucket = "my-bucket"
  tags = {
    Name = "example"
  }
}

resource "aws_instance" "web" {
  ami           = "ami-123"
  instance_type = "t3.micro"

  metadata_options {
    http_tokens = "required"
  }

  root_block_device {
    volume_size = 20
    encrypted   = true
  }
}
'''


def test_parse_returns_blocks():
    blocks = parse_file(TF_SIMPLE)
    assert len(blocks) >= 4  # terraform, provider, locals, 2x resource


def test_terraform_block_found():
    blocks = parse_file(TF_SIMPLE)
    tf = terraform_block(blocks)
    assert tf is not None
    assert tf.block_type == "terraform"


def test_providers_filter():
    blocks = parse_file(TF_SIMPLE)
    provs = providers(blocks, "aws")
    assert len(provs) == 1
    assert provs[0].labels[0] == "aws"


def test_resources_filter():
    blocks = parse_file(TF_SIMPLE)
    res = resources(blocks, "aws_s3_bucket")
    assert len(res) == 1
    assert res[0].resource_name == "example"


def test_resource_attributes():
    blocks = parse_file(TF_SIMPLE)
    s3 = resources(blocks, "aws_s3_bucket")[0]
    assert s3.attr("bucket") == "my-bucket"


def test_nested_blocks():
    blocks = parse_file(TF_SIMPLE)
    ec2 = resources(blocks, "aws_instance")[0]
    meta = ec2.first_nested("metadata_options")
    assert meta is not None
    assert meta.attr("http_tokens") == "required"


def test_nested_bool_attr():
    blocks = parse_file(TF_SIMPLE)
    ec2 = resources(blocks, "aws_instance")[0]
    root = ec2.first_nested("root_block_device")
    assert root is not None
    assert root.attr_bool("encrypted") is True


def test_nested_int_attr():
    blocks = parse_file(TF_SIMPLE)
    ec2 = resources(blocks, "aws_instance")[0]
    root = ec2.first_nested("root_block_device")
    assert root.attr_int("volume_size") == 20


def test_locals_block():
    blocks = parse_file(TF_SIMPLE)
    loc = locals_block(blocks)
    assert "env" in loc
    assert loc["env"] == "production"


def test_block_address():
    blocks = parse_file(TF_SIMPLE)
    res = resources(blocks, "aws_s3_bucket")[0]
    assert res.address == "resource.aws_s3_bucket.example"


def test_block_line_numbers():
    blocks = parse_file(TF_SIMPLE)
    res = resources(blocks, "aws_s3_bucket")[0]
    assert res.start_line > 0


def test_strip_comments():
    tf = '''
resource "aws_s3_bucket" "x" {
  bucket = "test"  # inline comment
  // another comment
}
'''
    blocks = parse_file(tf)
    assert len(resources(blocks, "aws_s3_bucket")) == 1


def test_multiple_resources_same_type():
    tf = '''
resource "aws_s3_bucket" "a" { bucket = "bucket-a" }
resource "aws_s3_bucket" "b" { bucket = "bucket-b" }
resource "aws_s3_bucket" "c" { bucket = "bucket-c" }
'''
    blocks = parse_file(tf)
    res = resources(blocks, "aws_s3_bucket")
    assert len(res) == 3
    names = {r.resource_name for r in res}
    assert names == {"a", "b", "c"}


def test_has_attr():
    blocks = parse_file(TF_SIMPLE)
    s3 = resources(blocks, "aws_s3_bucket")[0]
    assert s3.has_attr("bucket")
    assert not s3.has_attr("nonexistent_attr")


def test_contains():
    blocks = parse_file(TF_SIMPLE)
    s3 = resources(blocks, "aws_s3_bucket")[0]
    assert s3.contains("Name")
    assert not s3.contains("nonexistent_string_xyz")
