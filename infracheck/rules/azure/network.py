"""Azure Networking rules — NSG, Firewall, Private Endpoints."""

from __future__ import annotations

import re

from infracheck.models import Category, Severity
from infracheck.parser import Block, resources
from infracheck.rules.base import Rule
from infracheck.config import InfracheckConfig


class NSGAllowAllRule(Rule):
    id = "AZ-NET-001"
    title = "NSG rule allows all inbound traffic"
    description = (
        "A network security rule with source_address_prefix = '*' and "
        "destination_port_range = '*' is equivalent to having no firewall. "
        "This exposes all resources behind the NSG to the internet."
    )
    recommendation = (
        "Replace wildcard rules with specific port/protocol/source combinations. "
        "Apply the principle of least privilege. "
        "Use Azure Firewall or Application Gateway WAF for internet-facing workloads."
    )
    category = Category.SECURITY
    severity = Severity.CRITICAL

    def check(self, blocks, file_path, content, config):
        findings = []
        nsg_types = {"azurerm_network_security_group", "azurerm_network_security_rule"}
        for b in resources(blocks):
            if b.resource_type not in nsg_types:
                continue
            if self._is_suppressed(b, config):
                continue

            # Check inline security_rules in NSG
            for rule in b.nested_blocks("security_rule"):
                if self._is_open_rule(rule):
                    findings.append(self._finding(f"{b.resource_type}.{b.resource_name}", file_path, b.start_line))
                    break

            # Check standalone azurerm_network_security_rule
            if b.resource_type == "azurerm_network_security_rule" and self._is_open_rule_attrs(b):
                findings.append(self._finding(f"{b.resource_type}.{b.resource_name}", file_path, b.start_line))

        return findings

    def _is_open_rule(self, rule: Block) -> bool:
        return (
            rule.attr("access").lower() == "allow"
            and rule.attr("direction").lower() == "inbound"
            and rule.attr("source_address_prefix") == "*"
            and rule.attr("destination_port_range") == "*"
        )

    def _is_open_rule_attrs(self, b: Block) -> bool:
        return (
            b.attr("access").lower() == "allow"
            and b.attr("direction").lower() == "inbound"
            and b.attr("source_address_prefix") == "*"
            and b.attr("destination_port_range") == "*"
        )


class NSGOpenSSHRDPRule(Rule):
    id = "AZ-NET-002"
    title = "NSG allows SSH/RDP from internet"
    description = (
        "NSG rules permitting port 22 (SSH) or 3389 (RDP) from any source "
        "expose virtual machines to brute-force, credential stuffing, and "
        "exploitation of remote desktop vulnerabilities (BlueKeep, etc.)."
    )
    recommendation = (
        "Restrict source_address_prefix to specific IP ranges. "
        "Prefer Azure Bastion for secure RDP/SSH without exposing ports to internet. "
        "Use Just-in-Time VM Access for on-demand port opening."
    )
    category = Category.SECURITY
    severity = Severity.CRITICAL
    references = ["https://docs.microsoft.com/en-us/azure/security-center/just-in-time-explained"]

    _SENSITIVE_PORTS = {"22", "3389", "1433", "3306", "5432"}
    _OPEN_SOURCES = {"*", "Internet", "Any"}

    def check(self, blocks, file_path, content, config):
        findings = []
        nsg_types = {"azurerm_network_security_group", "azurerm_network_security_rule"}
        for b in resources(blocks):
            if b.resource_type not in nsg_types:
                continue
            if self._is_suppressed(b, config):
                continue

            rules_to_check = b.nested_blocks("security_rule") if b.resource_type == "azurerm_network_security_group" else [b]
            for rule in rules_to_check:
                if rule.attr("access").lower() != "allow":
                    continue
                if rule.attr("direction").lower() != "inbound":
                    continue
                src = rule.attr("source_address_prefix")
                if src not in self._OPEN_SOURCES:
                    continue
                dest_port = rule.attr("destination_port_range")
                if dest_port in self._SENSITIVE_PORTS or dest_port == "*":
                    findings.append(self._finding(f"{b.resource_type}.{b.resource_name}", file_path, b.start_line, f"port {dest_port} from internet"))
                    break

        return findings


class AzureAppServiceHTTPSRule(Rule):
    id = "AZ-NET-003"
    title = "App Service does not enforce HTTPS"
    description = (
        "Without https_only = true, Azure App Service accepts HTTP connections "
        "which transmit data in plaintext."
    )
    recommendation = "Set https_only = true in azurerm_app_service or azurerm_linux/windows_web_app."
    category = Category.SECURITY
    severity = Severity.HIGH

    def check(self, blocks, file_path, content, config):
        findings = []
        app_types = {
            "azurerm_app_service", "azurerm_linux_web_app",
            "azurerm_windows_web_app", "azurerm_function_app",
            "azurerm_linux_function_app", "azurerm_windows_function_app",
        }
        for b in resources(blocks):
            if b.resource_type not in app_types:
                continue
            if self._is_suppressed(b, config):
                continue
            if b.attr_bool("https_only") is not True:
                findings.append(self._finding(f"{b.resource_type}.{b.resource_name}", file_path, b.start_line))
        return findings


class AzureKeyVaultNetworkRule(Rule):
    id = "AZ-NET-004"
    title = "Key Vault network access not restricted"
    description = (
        "A Key Vault accessible from all networks increases the attack surface "
        "for secret exfiltration if authentication is compromised."
    )
    recommendation = (
        "Add network_acls { default_action = 'Deny' bypass = ['AzureServices'] "
        "ip_rules = [...] virtual_network_subnet_ids = [...] } "
        "to azurerm_key_vault."
    )
    category = Category.SECURITY
    severity = Severity.MEDIUM

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "azurerm_key_vault"):
            if self._is_suppressed(b, config):
                continue
            net_acls = b.first_nested("network_acls")
            if not net_acls:
                findings.append(self._finding(f"azurerm_key_vault.{b.resource_name}", file_path, b.start_line, "no network_acls block"))
            elif net_acls.attr("default_action").lower() != "deny":
                findings.append(self._finding(f"azurerm_key_vault.{b.resource_name}", file_path, b.start_line, "default_action != Deny"))
        return findings
