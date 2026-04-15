"""Azure Storage Account rules."""

from __future__ import annotations

from infracheck.models import Category, Severity
from infracheck.parser import Block, resources
from infracheck.rules.base import Rule
from infracheck.config import InfracheckConfig


class AzureStorageHTTPSRule(Rule):
    id = "AZ-ST-001"
    title = "Storage Account does not enforce HTTPS"
    description = (
        "Without enable_https_traffic_only = true, data can be transmitted over "
        "unencrypted HTTP. This exposes data in transit to interception."
    )
    recommendation = "Set enable_https_traffic_only = true in azurerm_storage_account."
    category = Category.SECURITY
    severity = Severity.HIGH

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "azurerm_storage_account"):
            if self._is_suppressed(b, config):
                continue
            if b.attr_bool("enable_https_traffic_only") is not True:
                findings.append(self._finding(f"azurerm_storage_account.{b.resource_name}", file_path, b.start_line))
        return findings


class AzureStorageMinTLSRule(Rule):
    id = "AZ-ST-002"
    title = "Storage Account minimum TLS version below 1.2"
    description = (
        "TLS 1.0 and 1.1 have known cryptographic weaknesses. "
        "Microsoft requires TLS 1.2+ as of November 2024 for all Storage Accounts."
    )
    recommendation = "Set min_tls_version = 'TLS1_2' in azurerm_storage_account."
    category = Category.SECURITY
    severity = Severity.MEDIUM

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "azurerm_storage_account"):
            if self._is_suppressed(b, config):
                continue
            tls = b.attr("min_tls_version")
            if not tls or tls in ("TLS1_0", "TLS1_1"):
                findings.append(self._finding(f"azurerm_storage_account.{b.resource_name}", file_path, b.start_line, f"min_tls_version = {tls or 'not set'}"))
        return findings


class AzureStorageBlobPublicRule(Rule):
    id = "AZ-ST-003"
    title = "Storage Account allows public blob access"
    description = (
        "allow_blob_public_access = true permits containers to be configured with "
        "anonymous read access. This is a common misconfiguration leading to data exposure."
    )
    recommendation = (
        "Set allow_blob_public_access = false (or allow_nested_items_to_be_public = false "
        "for newer provider versions). "
        "Use SAS tokens or Azure AD for external access instead."
    )
    category = Category.SECURITY
    severity = Severity.HIGH

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "azurerm_storage_account"):
            if self._is_suppressed(b, config):
                continue
            # allow_blob_public_access or allow_nested_items_to_be_public
            if b.attr_bool("allow_blob_public_access") is True or b.attr_bool("allow_nested_items_to_be_public") is True:
                findings.append(self._finding(f"azurerm_storage_account.{b.resource_name}", file_path, b.start_line))
        return findings


class AzureStorageNetworkDefaultDenyRule(Rule):
    id = "AZ-ST-004"
    title = "Storage Account network access not restricted"
    description = (
        "Without a network rule with default_action = 'Deny', the storage account "
        "is reachable from any public IP. This exposes data to internet access."
    )
    recommendation = (
        "Add a network_rules block with default_action = 'Deny' and explicitly "
        "allow required virtual network subnets and IP ranges."
    )
    category = Category.SECURITY
    severity = Severity.MEDIUM
    fix_example = """resource "azurerm_storage_account" "example" {
  network_rules {
    default_action             = "Deny"
    ip_rules                   = ["10.0.0.0/24"]
    virtual_network_subnet_ids = [azurerm_subnet.example.id]
    bypass                     = ["AzureServices"]
  }
}"""

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "azurerm_storage_account"):
            if self._is_suppressed(b, config):
                continue
            net_rules = b.first_nested("network_rules")
            if not net_rules:
                findings.append(self._finding(f"azurerm_storage_account.{b.resource_name}", file_path, b.start_line, "no network_rules block"))
            elif net_rules.attr("default_action").lower() != "deny":
                findings.append(self._finding(f"azurerm_storage_account.{b.resource_name}", file_path, b.start_line, "default_action != Deny"))
        return findings
