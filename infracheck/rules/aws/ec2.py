"""AWS EC2 and Security Group rules."""

from __future__ import annotations

import re

from infracheck.models import Category, Severity
from infracheck.parser import Block, resources
from infracheck.rules.base import Rule
from infracheck.config import InfracheckConfig


class EC2IMDSv2Rule(Rule):
    id = "AWS-EC2-001"
    title = "EC2 instance does not enforce IMDSv2"
    description = (
        "IMDSv1 is vulnerable to SSRF (Server-Side Request Forgery) attacks that can "
        "expose the instance IAM role credentials to an attacker. IMDSv2 requires "
        "session-oriented authentication, mitigating this attack vector."
    )
    recommendation = (
        "Add metadata_options { http_tokens = 'required' http_endpoint = 'enabled' "
        "http_put_response_hop_limit = 1 } to all aws_instance resources. "
        "For IMDSv2 compliance at account level, use aws_ec2_instance_metadata_defaults."
    )
    category = Category.SECURITY
    severity = Severity.HIGH
    fix_example = """resource "aws_instance" "web" {
  ami           = data.aws_ami.amazon_linux.id
  instance_type = "t3.micro"

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
}"""
    references = ["https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html"]

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "aws_instance"):
            if self._is_suppressed(b, config):
                continue
            meta = b.first_nested("metadata_options")
            has_imdsv2 = meta is not None and meta.attr("http_tokens") == "required"
            if not has_imdsv2:
                findings.append(self._finding(f"aws_instance.{b.resource_name}", file_path, b.start_line))
        return findings


class EC2EBSEncryptedRule(Rule):
    id = "AWS-EC2-002"
    title = "EC2 EBS root volume not encrypted"
    description = (
        "Unencrypted EBS volumes expose data at rest. If a snapshot is shared "
        "accidentally or credentials are compromised, data can be accessed in plaintext."
    )
    recommendation = (
        "Set encrypted = true on the root_block_device and all ebs_block_device blocks. "
        "Enable account-level EBS encryption by default via aws_ebs_encryption_by_default."
    )
    category = Category.SECURITY
    severity = Severity.HIGH
    fix_example = """resource "aws_instance" "web" {
  root_block_device {
    volume_size = 20
    encrypted   = true
    kms_key_id  = aws_kms_key.ebs.arn
  }
}"""

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "aws_instance"):
            if self._is_suppressed(b, config):
                continue
            for block_name in ("root_block_device", "ebs_block_device"):
                for nested in b.nested_blocks(block_name):
                    if nested.attr_bool("encrypted") is not True:
                        findings.append(
                            self._finding(
                                f"aws_instance.{b.resource_name}",
                                file_path, b.start_line,
                                f"{block_name} not encrypted",
                            )
                        )
        return findings


class SecurityGroupOpenIngressRule(Rule):
    id = "AWS-EC2-003"
    title = "Security group allows unrestricted inbound access"
    description = (
        "An inbound rule allowing 0.0.0.0/0 (IPv4) or ::/0 (IPv6) on sensitive ports "
        "(22/SSH, 3389/RDP, 1433/MSSQL, 3306/MySQL, 5432/PostgreSQL, 27017/MongoDB) "
        "exposes the resource to internet scanning and brute-force attacks."
    )
    recommendation = (
        "Restrict cidr_blocks to known VPN/office IP ranges. "
        "For SSH access, prefer AWS Systems Manager Session Manager (no open port needed). "
        "For databases, use VPC security groups and private subnets."
    )
    category = Category.SECURITY
    severity = Severity.CRITICAL
    references = [
        "https://docs.aws.amazon.com/vpc/latest/userguide/VPC_SecurityGroups.html",
        "https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html",
    ]

    _SENSITIVE_PORTS = {22, 3389, 1433, 3306, 5432, 5433, 27017, 27018, 6379, 9200, 9300}
    _OPEN_CIDRS = {"0.0.0.0/0", "::/0"}

    def check(self, blocks, file_path, content, config):
        findings = []
        sg_types = {"aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule"}
        for b in resources(blocks):
            if b.resource_type not in sg_types:
                continue
            if self._is_suppressed(b, config):
                continue

            # aws_security_group: parse ingress nested blocks
            if b.resource_type == "aws_security_group":
                for ingress in b.nested_blocks("ingress"):
                    self._check_ingress_block(ingress, b, file_path, findings)

            # aws_security_group_rule: direction = ingress
            elif b.resource_type == "aws_security_group_rule":
                if b.attr("type") == "ingress":
                    self._check_rule_block(b, file_path, findings)

            # aws_vpc_security_group_ingress_rule (new-style)
            elif b.resource_type == "aws_vpc_security_group_ingress_rule":
                self._check_rule_block(b, file_path, findings)

        return findings

    def _check_ingress_block(self, ingress: Block, parent: Block, file_path: str, findings: list):
        from_port = ingress.attr_int("from_port") or 0
        to_port = ingress.attr_int("to_port") or 0
        cidrs = ingress.attr("cidr_blocks") + " " + ingress.attr("ipv6_cidr_blocks")

        if not any(c in cidrs for c in self._OPEN_CIDRS):
            return

        if from_port == 0 and to_port == 0:
            # All traffic
            findings.append(self._finding(
                f"aws_security_group.{parent.resource_name}", file_path, parent.start_line,
                "all ports open to internet",
            ))
            return

        for port in range(from_port, min(to_port + 1, from_port + 100)):
            if port in self._SENSITIVE_PORTS:
                findings.append(self._finding(
                    f"aws_security_group.{parent.resource_name}", file_path, parent.start_line,
                    f"port {port} open to internet",
                ))
                break

    def _check_rule_block(self, b: Block, file_path: str, findings: list):
        from_port = b.attr_int("from_port") or 0
        to_port = b.attr_int("to_port") or 0
        cidrs = b.attr("cidr_blocks") + " " + b.attr("cidr_ipv4") + " " + b.attr("cidr_ipv6")
        if not any(c in cidrs for c in self._OPEN_CIDRS):
            return
        for port in range(from_port, min(to_port + 1, from_port + 100)):
            if port in self._SENSITIVE_PORTS:
                findings.append(self._finding(
                    f"{b.resource_type}.{b.resource_name}", file_path, b.start_line,
                    f"port {port} open to internet",
                ))
                break


class SecurityGroupAllEgressRule(Rule):
    id = "AWS-EC2-004"
    title = "Security group allows all outbound traffic"
    description = (
        "Unrestricted egress allows a compromised instance to exfiltrate data, "
        "participate in DDoS attacks, or reach C2 servers. Restrictive egress rules "
        "are a critical defence-in-depth control."
    )
    recommendation = (
        "Restrict egress to only required destinations and ports. "
        "At minimum, deny port 25 (SMTP) to prevent spam relay."
    )
    category = Category.SECURITY
    severity = Severity.LOW

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "aws_security_group"):
            if self._is_suppressed(b, config):
                continue
            for egress in b.nested_blocks("egress"):
                from_port = egress.attr_int("from_port")
                to_port = egress.attr_int("to_port")
                protocol = egress.attr("protocol")
                cidrs = egress.attr("cidr_blocks")
                if from_port == 0 and to_port == 0 and protocol == "-1" and "0.0.0.0/0" in cidrs:
                    findings.append(self._finding(f"aws_security_group.{b.resource_name}", file_path, b.start_line))
                    break
        return findings
