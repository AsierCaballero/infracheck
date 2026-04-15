"""Azure Database and Monitoring rules."""

from __future__ import annotations

from infracheck.models import Category, Severity
from infracheck.parser import Block, resources
from infracheck.rules.base import Rule
from infracheck.config import InfracheckConfig


# ── Database rules ────────────────────────────────────────────────────────────

class AzureSQLTLSRule(Rule):
    id = "AZ-DB-001"
    title = "Azure SQL Server minimum TLS version below 1.2"
    description = (
        "SQL Server connections over TLS < 1.2 are vulnerable to known protocol downgrade "
        "attacks. Microsoft deprecated TLS 1.0/1.1 for Azure SQL in 2022."
    )
    recommendation = "Set minimum_tls_version = '1.2' in azurerm_sql_server or azurerm_mssql_server."
    category = Category.SECURITY
    severity = Severity.MEDIUM

    def check(self, blocks, file_path, content, config):
        findings = []
        sql_types = {"azurerm_sql_server", "azurerm_mssql_server"}
        for b in resources(blocks):
            if b.resource_type not in sql_types:
                continue
            if self._is_suppressed(b, config):
                continue
            tls = b.attr("minimum_tls_version")
            if not tls or tls in ("1.0", "1.1"):
                findings.append(self._finding(f"{b.resource_type}.{b.resource_name}", file_path, b.start_line, f"minimum_tls_version = {tls or 'not set'}"))
        return findings


class AzureSQLFirewallAllRule(Rule):
    id = "AZ-DB-002"
    title = "SQL Server firewall rule allows all Azure IPs or internet"
    description = (
        "A firewall rule with start_ip = 0.0.0.0 and end_ip = 255.255.255.255 "
        "(or 0.0.0.0/0.0.0.0 pattern) exposes the SQL Server to the entire internet."
    )
    recommendation = (
        "Restrict firewall rules to specific IP ranges. "
        "Use Private Endpoints to eliminate public network access entirely."
    )
    category = Category.SECURITY
    severity = Severity.CRITICAL

    def check(self, blocks, file_path, content, config):
        findings = []
        fw_types = {"azurerm_sql_firewall_rule", "azurerm_mssql_firewall_rule"}
        for b in resources(blocks):
            if b.resource_type not in fw_types:
                continue
            if self._is_suppressed(b, config):
                continue
            start_ip = b.attr("start_ip_address")
            end_ip = b.attr("end_ip_address")
            is_open = (start_ip == "0.0.0.0" and end_ip in ("255.255.255.255", "0.0.0.0")) or \
                      (start_ip == "0.0.0.0" and end_ip == "0.0.0.0")
            if is_open:
                findings.append(self._finding(f"{b.resource_type}.{b.resource_name}", file_path, b.start_line))
        return findings


class PostgreSQLSSLRule(Rule):
    id = "AZ-DB-003"
    title = "Azure PostgreSQL server without SSL enforcement"
    description = (
        "ssl_enforcement_enabled = false allows unencrypted database connections. "
        "Client data, credentials, and query results travel in plaintext."
    )
    recommendation = (
        "Set ssl_enforcement_enabled = true and ssl_minimal_tls_version_enforced = 'TLS1_2' "
        "in azurerm_postgresql_server."
    )
    category = Category.SECURITY
    severity = Severity.HIGH

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "azurerm_postgresql_server"):
            if self._is_suppressed(b, config):
                continue
            if b.attr_bool("ssl_enforcement_enabled") is not True:
                findings.append(self._finding(f"azurerm_postgresql_server.{b.resource_name}", file_path, b.start_line))
        return findings


# ── Monitoring rules ──────────────────────────────────────────────────────────

class AzureMonitorLogProfileRule(Rule):
    id = "AZ-MON-001"
    title = "Azure Monitor Activity Log retention below 365 days"
    description = (
        "Activity logs retained for less than 1 year may not satisfy regulatory "
        "requirements (PCI DSS, HIPAA, ISO 27001) and hinder long-term forensic analysis."
    )
    recommendation = (
        "Set retention_policy { enabled = true days = 365 } "
        "in azurerm_monitor_log_profile."
    )
    category = Category.COMPLIANCE
    severity = Severity.MEDIUM

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "azurerm_monitor_log_profile"):
            if self._is_suppressed(b, config):
                continue
            retention = b.first_nested("retention_policy")
            if not retention:
                findings.append(self._finding(f"azurerm_monitor_log_profile.{b.resource_name}", file_path, b.start_line, "no retention_policy block"))
            elif retention.attr_bool("enabled") is not True:
                findings.append(self._finding(f"azurerm_monitor_log_profile.{b.resource_name}", file_path, b.start_line, "retention not enabled"))
            elif (retention.attr_int("days") or 0) < 365:
                findings.append(self._finding(f"azurerm_monitor_log_profile.{b.resource_name}", file_path, b.start_line, f"retention_days = {retention.attr('days')} < 365"))
        return findings


class AzureDefenderRule(Rule):
    id = "AZ-MON-002"
    title = "Microsoft Defender for Cloud not enabled for resource type"
    description = (
        "Azure Security Center / Defender for Cloud provides threat detection, "
        "vulnerability assessment, and compliance monitoring. Disabling it or "
        "using the free tier removes critical security telemetry."
    )
    recommendation = (
        "Set tier = 'Standard' in azurerm_security_center_subscription_pricing "
        "for resource_type: VirtualMachines, SqlServers, AppServices, StorageAccounts, "
        "KubernetesService, ContainerRegistry, KeyVaults."
    )
    category = Category.SECURITY
    severity = Severity.MEDIUM

    def check(self, blocks, file_path, content, config):
        findings = []
        for b in resources(blocks, "azurerm_security_center_subscription_pricing"):
            if self._is_suppressed(b, config):
                continue
            if b.attr("tier").lower() == "free":
                findings.append(self._finding(
                    f"azurerm_security_center_subscription_pricing.{b.resource_name}",
                    file_path, b.start_line,
                    f"tier = Free for {b.attr('resource_type') or 'unknown'}",
                ))
        return findings
