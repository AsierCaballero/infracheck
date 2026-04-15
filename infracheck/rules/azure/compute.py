"""Azure Compute and Key Vault rules."""

from __future__ import annotations

from infracheck.models import Category, Severity
from infracheck.parser import Block, resources
from infracheck.rules.base import Rule
from infracheck.config import InfracheckConfig


class AKSRBACRule(Rule):
    id = "AZ-COM-001"
    title = "AKS cluster without RBAC enabled"
    description = (
        "Disabling Kubernetes RBAC removes fine-grained access controls and effectively "
        "grants all authenticated users cluster-admin privileges."
    )
    recommendation = (
        "Set role_based_access_control_enabled = true (default in recent provider versions). "
        "Add azure_active_directory_role_based_access_control for AAD-integrated RBAC. "
        "Enable local_account_disabled = true to force AAD authentication."
    )
    category = Category.SECURITY
    severity = Severity.HIGH

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "azurerm_kubernetes_cluster"):
            if self._is_suppressed(b, config):
                continue
            if b.attr_bool("role_based_access_control_enabled") is False:
                findings.append(self._finding(f"azurerm_kubernetes_cluster.{b.resource_name}", file_path, b.start_line))
        return findings


class AKSNetworkPolicyRule(Rule):
    id = "AZ-COM-002"
    title = "AKS cluster without network policy"
    description = (
        "Without a Kubernetes NetworkPolicy, all pods can communicate with each other "
        "by default. A compromised pod can reach any service in the cluster, enabling "
        "lateral movement."
    )
    recommendation = (
        "Set network_profile { network_policy = 'azure' } or 'calico'. "
        "Then define Kubernetes NetworkPolicy resources to restrict pod-to-pod traffic."
    )
    category = Category.SECURITY
    severity = Severity.MEDIUM

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "azurerm_kubernetes_cluster"):
            if self._is_suppressed(b, config):
                continue
            net_profile = b.first_nested("network_profile")
            if not net_profile or not net_profile.attr("network_policy"):
                findings.append(self._finding(f"azurerm_kubernetes_cluster.{b.resource_name}", file_path, b.start_line))
        return findings


class AKSAuthorizedIPRule(Rule):
    id = "AZ-COM-003"
    title = "AKS API server not restricted to authorized IPs"
    description = (
        "Without api_server_authorized_ip_ranges, the Kubernetes API server is "
        "accessible from any IP. Even with auth, this creates unnecessary attack surface."
    )
    recommendation = (
        "Set api_server_authorized_ip_ranges in the api_server_access_profile block "
        "to restrict to VPN/office IP ranges."
    )
    category = Category.SECURITY
    severity = Severity.MEDIUM

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "azurerm_kubernetes_cluster"):
            if self._is_suppressed(b, config):
                continue
            api_profile = b.first_nested("api_server_access_profile")
            if api_profile:
                cidrs = api_profile.attr("authorized_ip_ranges")
                if not cidrs or "0.0.0.0/0" in cidrs:
                    findings.append(self._finding(f"azurerm_kubernetes_cluster.{b.resource_name}", file_path, b.start_line, "unrestricted API server"))
            else:
                # legacy: check direct attribute
                cidrs = b.attr("api_server_authorized_ip_ranges")
                if not cidrs:
                    findings.append(self._finding(f"azurerm_kubernetes_cluster.{b.resource_name}", file_path, b.start_line))
        return findings


class KeyVaultSoftDeleteRule(Rule):
    id = "AZ-COM-004"
    title = "Key Vault without purge protection"
    description = (
        "Without purge_protection_enabled = true, a Key Vault and all its secrets/keys "
        "can be permanently purged after soft-deletion. This can cause application outages "
        "and compliance violations if cryptographic keys are irrecoverably lost."
    )
    recommendation = (
        "Set purge_protection_enabled = true and soft_delete_retention_days = 90 "
        "on azurerm_key_vault."
    )
    category = Category.RELIABILITY
    severity = Severity.MEDIUM

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "azurerm_key_vault"):
            if self._is_suppressed(b, config):
                continue
            issues = []
            if b.attr_bool("purge_protection_enabled") is not True:
                issues.append("purge_protection_enabled not set")
            retention = b.attr_int("soft_delete_retention_days") or 0
            if retention < 7:
                issues.append(f"soft_delete_retention_days = {retention} (min 7)")
            if issues:
                findings.append(self._finding(f"azurerm_key_vault.{b.resource_name}", file_path, b.start_line, "; ".join(issues)))
        return findings


class VMDiskEncryptionRule(Rule):
    id = "AZ-COM-005"
    title = "Azure VM OS disk without encryption"
    description = (
        "Virtual machine disks without encryption at rest expose data if the "
        "underlying storage is accessed directly."
    )
    recommendation = (
        "Add an azurerm_managed_disk_encryption resource or enable "
        "encryption at host using os_profile_linux_config. "
        "Use Azure Disk Encryption (ADE) for full-disk encryption with Key Vault."
    )
    category = Category.SECURITY
    severity = Severity.HIGH

    def check(self, blocks, file_path, content, config):
        findings = []
        vm_types = {"azurerm_linux_virtual_machine", "azurerm_windows_virtual_machine"}
        for b in resources(blocks):
            if b.resource_type not in vm_types:
                continue
            if self._is_suppressed(b, config):
                continue
            os_disk = b.first_nested("os_disk")
            if not os_disk:
                continue
            has_encryption = (
                os_disk.attr("disk_encryption_set_id")
                or os_disk.attr_bool("encryption_at_host_enabled") is True
            )
            if not has_encryption:
                findings.append(self._finding(f"{b.resource_type}.{b.resource_name}", file_path, b.start_line))
        return findings
