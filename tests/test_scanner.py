"""Integration tests for the Scanner."""

import tempfile
import pytest
from pathlib import Path

from infracheck.scanner import Scanner
from infracheck.config import InfracheckConfig
from infracheck.models import Severity


def write_tf(tmp_path: Path, name: str, content: str) -> Path:
    f = tmp_path / name
    f.write_text(content, encoding="utf-8")
    return f


class TestScanner:
    def test_scan_single_file(self, tmp_path):
        f = write_tf(tmp_path, "main.tf", 'resource "aws_instance" "x" { ami = "ami-1" instance_type = "t3.micro" }')
        scanner = Scanner()
        result = scanner.scan(f)
        assert result.files_scanned == 1
        assert len(result.findings) > 0

    def test_scan_directory_recursive(self, tmp_path):
        subdir = tmp_path / "modules" / "network"
        subdir.mkdir(parents=True)
        write_tf(tmp_path, "main.tf", 'resource "aws_vpc" "v" { cidr_block = "10.0.0.0/16" }')
        write_tf(subdir, "sg.tf", 'resource "aws_security_group" "s" { name = "sg" ingress { from_port = 22 to_port = 22 protocol = "tcp" cidr_blocks = ["0.0.0.0/0"] } }')
        scanner = Scanner()
        result = scanner.scan(tmp_path)
        assert result.files_scanned == 2

    def test_scan_computes_score(self, tmp_path):
        f = write_tf(tmp_path, "main.tf", 'resource "aws_db_instance" "db" { engine = "mysql" instance_class = "db.t3.micro" username = "admin" password = var.p publicly_accessible = true }')
        scanner = Scanner()
        result = scanner.scan(f)
        assert result.score < 100

    def test_scan_empty_dir(self, tmp_path):
        scanner = Scanner()
        result = scanner.scan(tmp_path)
        assert result.files_scanned == 0
        assert result.score == 100

    def test_scan_ignores_terraform_dir(self, tmp_path):
        tf_dir = tmp_path / ".terraform" / "modules"
        tf_dir.mkdir(parents=True)
        write_tf(tf_dir, "main.tf", 'resource "aws_s3_bucket" "b" { bucket = "x" acl = "public-read" }')
        write_tf(tmp_path, "main.tf", 'resource "aws_vpc" "v" { cidr_block = "10.0.0.0/16" }')
        scanner = Scanner()
        result = scanner.scan(tmp_path)
        # Only the main.tf should be scanned, not the .terraform module
        assert result.files_scanned == 1

    def test_scan_with_disabled_rule(self, tmp_path):
        f = write_tf(tmp_path, "main.tf", 'resource "aws_instance" "x" { ami = "ami-1" instance_type = "t3.micro" }')
        cfg = InfracheckConfig()
        cfg.disabled_rules = ["AWS-EC2-001"]  # disable IMDSv2 check
        scanner = Scanner(config=cfg)
        result = scanner.scan(f)
        imds_findings = [f for f in result.findings if f.rule_id == "AWS-EC2-001"]
        assert len(imds_findings) == 0

    def test_scan_duration_recorded(self, tmp_path):
        f = write_tf(tmp_path, "main.tf", 'resource "aws_vpc" "v" { cidr_block = "10.0.0.0/16" }')
        scanner = Scanner()
        result = scanner.scan(f)
        assert result.duration_ms > 0

    def test_scan_bad_file_doesnt_crash(self, tmp_path):
        f = tmp_path / "bad.tf"
        f.write_bytes(b"\xff\xfe bad utf-8")
        f2 = write_tf(tmp_path, "good.tf", 'resource "aws_vpc" "v" { cidr_block = "10.0.0.0/16" }')
        scanner = Scanner()
        result = scanner.scan(tmp_path)
        # Should not raise, should scan the good file
        assert result.files_scanned >= 1


class TestScannerWithBaseline:
    def test_baseline_suppresses_existing(self, tmp_path):
        from infracheck.baseline import BaselineManager
        f = write_tf(tmp_path, "main.tf", 'resource "aws_instance" "x" { ami = "ami-1" instance_type = "t3.micro" }')
        scanner = Scanner()

        # First scan — save baseline
        result1 = scanner.scan(f)
        bm = BaselineManager(str(tmp_path / "baseline.json"))
        bm.save(result1)

        # Second scan — use baseline
        bm2 = BaselineManager(str(tmp_path / "baseline.json"))
        bm2.load()
        result2 = scanner.scan(f, baseline=bm2)

        assert result2.suppressed == len(result1.findings)
        assert len(result2.findings) == 0
