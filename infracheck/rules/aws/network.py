"""AWS Networking rules — VPC, ELB, EKS."""

from __future__ import annotations

import re

from infracheck.models import Category, Severity
from infracheck.parser import Block, resources
from infracheck.rules.base import Rule
from infracheck.config import InfracheckConfig


class EKSPublicEndpointRule(Rule):
    id = "AWS-NET-001"
    title = "EKS cluster API server endpoint publicly accessible"
    description = (
        "An EKS cluster with endpoint_public_access = true exposes the Kubernetes API "
        "to the internet. Even with auth requirements, this increases the attack surface "
        "significantly and is a common target for automated scanners."
    )
    recommendation = (
        "Set endpoint_public_access = false and endpoint_private_access = true. "
        "Access the API via VPN, Direct Connect, or AWS Systems Manager. "
        "If public access is required, restrict it with public_access_cidrs."
    )
    category = Category.SECURITY
    severity = Severity.HIGH
    references = ["https://docs.aws.amazon.com/eks/latest/userguide/cluster-endpoint.html"]

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "aws_eks_cluster"):
            if self._is_suppressed(b, config):
                continue
            vpc = b.first_nested("vpc_config")
            if not vpc:
                continue
            is_public = vpc.attr_bool("endpoint_public_access")
            pub_cidrs = vpc.attr("public_access_cidrs") or ""

            if is_public is not False:
                # Public is enabled; check if restricted to known CIDRs
                if "0.0.0.0/0" in pub_cidrs or not pub_cidrs:
                    findings.append(self._finding(
                        f"aws_eks_cluster.{b.resource_name}", file_path, b.start_line,
                        "unrestricted public endpoint",
                    ))
        return findings


class EKSLoggingRule(Rule):
    id = "AWS-NET-002"
    title = "EKS cluster control plane logging not enabled"
    description = (
        "Without control plane logs (api, audit, authenticator, controllerManager, scheduler), "
        "it's impossible to investigate security incidents or API abuse on the cluster."
    )
    recommendation = (
        "Set enabled_cluster_log_types = "
        '["api", "audit", "authenticator", "controllerManager", "scheduler"] '
        "in aws_eks_cluster."
    )
    category = Category.COMPLIANCE
    severity = Severity.MEDIUM

    _REQUIRED_LOG_TYPES = {"api", "audit", "authenticator", "controllermanager", "scheduler"}

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "aws_eks_cluster"):
            if self._is_suppressed(b, config):
                continue
            log_types = b.attr("enabled_cluster_log_types").lower()
            missing = self._REQUIRED_LOG_TYPES - set(re.findall(r'[a-z]+', log_types))
            if missing:
                findings.append(self._finding(
                    f"aws_eks_cluster.{b.resource_name}", file_path, b.start_line,
                    f"missing log types: {', '.join(sorted(missing))}",
                ))
        return findings


class ALBAccessLogsRule(Rule):
    id = "AWS-NET-003"
    title = "ALB/ELB without access logs enabled"
    description = (
        "Load balancer access logs capture request details including source IP, "
        "response codes, and latencies. Without them, incident response and "
        "performance analysis are severely impaired."
    )
    recommendation = (
        "Add access_logs { bucket = aws_s3_bucket.logs.id enabled = true } "
        "to all aws_lb and aws_alb resources."
    )
    category = Category.COMPLIANCE
    severity = Severity.LOW

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks):
            if b.resource_type not in ("aws_lb", "aws_alb"):
                continue
            if self._is_suppressed(b, config):
                continue
            access_logs = b.first_nested("access_logs")
            if not access_logs or access_logs.attr_bool("enabled") is not True:
                findings.append(self._finding(f"{b.resource_type}.{b.resource_name}", file_path, b.start_line))
        return findings


class ALBHTTPSListenerRule(Rule):
    id = "AWS-NET-004"
    title = "ALB listener using HTTP (not HTTPS)"
    description = (
        "An HTTP listener (port 80 without redirect) transmits traffic in plaintext. "
        "Sensitive cookies, authentication tokens, and user data are exposed to "
        "man-in-the-middle attacks."
    )
    recommendation = (
        "Change protocol to HTTPS and attach an ACM certificate. "
        "Add a separate HTTP listener that redirects to HTTPS."
    )
    category = Category.SECURITY
    severity = Severity.HIGH
    fix_example = """resource "aws_lb_listener" "http_redirect" {
  load_balancer_arn = aws_lb.main.arn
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
}"""

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "aws_lb_listener"):
            if self._is_suppressed(b, config):
                continue
            protocol = b.attr("protocol").upper()
            port = b.attr_int("port") or 0
            if protocol == "HTTP":
                # Check if it's a redirect listener
                default_action = b.first_nested("default_action")
                if not default_action or default_action.attr("type") != "redirect":
                    findings.append(self._finding(f"aws_lb_listener.{b.resource_name}", file_path, b.start_line, f"port {port}"))
        return findings


class VPCFlowLogsRule(Rule):
    id = "AWS-NET-005"
    title = "VPC without flow logs"
    description = (
        "VPC Flow Logs record IP traffic to and from network interfaces. Without them, "
        "network-level forensics, anomaly detection, and compliance reporting are impossible."
    )
    recommendation = (
        "Create aws_flow_log resources for all VPCs, targeting CloudWatch Logs or S3. "
        "Enable ALL traffic (not just REJECT) for full visibility."
    )
    category = Category.COMPLIANCE
    severity = Severity.MEDIUM

    def check(self, blocks, file_path, content, config):
        findings = []
        vpc_names = set()
        for b in resources(blocks, "aws_vpc"):
            vpc_names.add(b.resource_name)

        flow_logged_vpcs = set()
        for b in resources(blocks, "aws_flow_log"):
            ref = b.attr("vpc_id")
            m = re.search(r'aws_vpc\.(\w+)', ref)
            if m:
                flow_logged_vpcs.add(m.group(1))

        for vpc in vpc_names - flow_logged_vpcs:
            lineno = 0
            for b in resources(blocks, "aws_vpc"):
                if b.resource_name == vpc:
                    lineno = b.start_line
                    break
            findings.append(self._finding(f"aws_vpc.{vpc}", file_path, lineno))
        return findings
