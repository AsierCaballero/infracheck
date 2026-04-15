"""Tests for Azure and GCP rules."""

import pytest
from tests.conftest import check, assert_finding, assert_no_findings
from infracheck.rules.azure.storage import (
    AzureStorageHTTPSRule, AzureStorageMinTLSRule,
    AzureStorageBlobPublicRule, AzureStorageNetworkDefaultDenyRule,
)
from infracheck.rules.azure.network import (
    NSGAllowAllRule, NSGOpenSSHRDPRule, AzureAppServiceHTTPSRule,
)
from infracheck.rules.azure.compute import (
    AKSRBACRule, AKSNetworkPolicyRule, KeyVaultSoftDeleteRule,
)
from infracheck.rules.azure.database import (
    AzureSQLTLSRule, AzureSQLFirewallAllRule,
    PostgreSQLSSLRule, AzureMonitorLogProfileRule,
)
from infracheck.rules.gcp.rules import (
    GCSPublicBucketRule, GCSVersioningRule, GCSBucketLoggingRule,
    GCEPublicIPRule, GCPIAMPrimitiveRolesRule,
    CloudSQLPublicIPRule, CloudSQLSSLRule, CloudSQLBackupRule,
)
from infracheck.models import Severity


# ── Azure Storage ─────────────────────────────────────────────────────────────

class TestAzureStorageHTTPS:
    rule = AzureStorageHTTPSRule()

    def test_flags_missing_https(self):
        tf = '''
resource "azurerm_storage_account" "s" {
  name = "mystorage" resource_group_name = "rg"
  location = "westeurope" account_tier = "Standard"
  account_replication_type = "LRS"
}'''
        assert_finding(self.rule, tf, severity=Severity.HIGH)

    def test_passes_https_enabled(self):
        tf = '''
resource "azurerm_storage_account" "s" {
  name = "mystorage" resource_group_name = "rg"
  location = "westeurope" account_tier = "Standard"
  account_replication_type = "LRS"
  enable_https_traffic_only = true
}'''
        assert_no_findings(self.rule, tf)


class TestAzureStorageMinTLS:
    rule = AzureStorageMinTLSRule()

    def test_flags_tls10(self):
        tf = '''
resource "azurerm_storage_account" "s" {
  name = "mystorage" resource_group_name = "rg"
  location = "westeurope" account_tier = "Standard"
  account_replication_type = "LRS"
  min_tls_version = "TLS1_0"
}'''
        assert_finding(self.rule, tf)

    def test_flags_tls11(self):
        tf = '''
resource "azurerm_storage_account" "s" {
  name = "mystorage" resource_group_name = "rg"
  location = "westeurope" account_tier = "Standard"
  account_replication_type = "LRS"
  min_tls_version = "TLS1_1"
}'''
        assert_finding(self.rule, tf)

    def test_passes_tls12(self):
        tf = '''
resource "azurerm_storage_account" "s" {
  name = "mystorage" resource_group_name = "rg"
  location = "westeurope" account_tier = "Standard"
  account_replication_type = "LRS"
  min_tls_version = "TLS1_2"
}'''
        assert_no_findings(self.rule, tf)


class TestAzureStorageBlobPublic:
    rule = AzureStorageBlobPublicRule()

    def test_flags_public_blob(self):
        tf = '''
resource "azurerm_storage_account" "s" {
  name = "mystorage" resource_group_name = "rg"
  location = "westeurope" account_tier = "Standard"
  account_replication_type = "LRS"
  allow_blob_public_access = true
}'''
        assert_finding(self.rule, tf)

    def test_passes_private_blob(self):
        tf = '''
resource "azurerm_storage_account" "s" {
  name = "mystorage" resource_group_name = "rg"
  location = "westeurope" account_tier = "Standard"
  account_replication_type = "LRS"
  allow_blob_public_access = false
}'''
        assert_no_findings(self.rule, tf)


class TestAzureStorageNetworkDeny:
    rule = AzureStorageNetworkDefaultDenyRule()

    def test_flags_no_network_rules(self):
        tf = '''
resource "azurerm_storage_account" "s" {
  name = "mystorage" resource_group_name = "rg"
  location = "westeurope" account_tier = "Standard"
  account_replication_type = "LRS"
}'''
        assert_finding(self.rule, tf)

    def test_passes_deny_default(self):
        tf = '''
resource "azurerm_storage_account" "s" {
  name = "mystorage" resource_group_name = "rg"
  location = "westeurope" account_tier = "Standard"
  account_replication_type = "LRS"
  network_rules {
    default_action = "Deny"
    bypass         = ["AzureServices"]
  }
}'''
        assert_no_findings(self.rule, tf)


# ── Azure Network ─────────────────────────────────────────────────────────────

class TestNSGAllowAll:
    rule = NSGAllowAllRule()

    def test_flags_allow_all(self):
        tf = '''
resource "azurerm_network_security_group" "nsg" {
  name = "bad" location = "westeurope" resource_group_name = "rg"
  security_rule {
    name                       = "AllowAll"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}'''
        assert_finding(self.rule, tf, severity=Severity.CRITICAL)

    def test_passes_restricted_rule(self):
        tf = '''
resource "azurerm_network_security_group" "nsg" {
  name = "good" location = "westeurope" resource_group_name = "rg"
  security_rule {
    name                       = "AllowHTTPS"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "10.0.0.0/8"
    destination_address_prefix = "*"
  }
}'''
        assert_no_findings(self.rule, tf)


class TestNSGOpenSSH:
    rule = NSGOpenSSHRDPRule()

    def test_flags_ssh_from_any(self):
        tf = '''
resource "azurerm_network_security_group" "nsg" {
  name = "bad" location = "westeurope" resource_group_name = "rg"
  security_rule {
    name                       = "AllowSSH"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}'''
        assert_finding(self.rule, tf, severity=Severity.CRITICAL)


class TestAzureAppHTTPS:
    rule = AzureAppServiceHTTPSRule()

    def test_flags_https_false(self):
        tf = '''
resource "azurerm_linux_web_app" "app" {
  name = "app" resource_group_name = "rg"
  location = "westeurope" service_plan_id = "plan"
  https_only = false
  site_config {}
}'''
        assert_finding(self.rule, tf)

    def test_passes_https_true(self):
        tf = '''
resource "azurerm_linux_web_app" "app" {
  name = "app" resource_group_name = "rg"
  location = "westeurope" service_plan_id = "plan"
  https_only = true
  site_config {}
}'''
        assert_no_findings(self.rule, tf)


# ── Azure Compute ─────────────────────────────────────────────────────────────

class TestAKSRBAC:
    rule = AKSRBACRule()

    def test_flags_rbac_disabled(self):
        tf = '''
resource "azurerm_kubernetes_cluster" "aks" {
  name = "aks" location = "westeurope" resource_group_name = "rg"
  dns_prefix = "aks"
  default_node_pool { name = "default" node_count = 1 vm_size = "Standard_D2_v2" }
  identity { type = "SystemAssigned" }
  role_based_access_control_enabled = false
}'''
        assert_finding(self.rule, tf, severity=Severity.HIGH)

    def test_passes_rbac_enabled(self):
        tf = '''
resource "azurerm_kubernetes_cluster" "aks" {
  name = "aks" location = "westeurope" resource_group_name = "rg"
  dns_prefix = "aks"
  default_node_pool { name = "default" node_count = 1 vm_size = "Standard_D2_v2" }
  identity { type = "SystemAssigned" }
  role_based_access_control_enabled = true
}'''
        assert_no_findings(self.rule, tf)


class TestKeyVaultSoftDelete:
    rule = KeyVaultSoftDeleteRule()

    def test_flags_no_purge_protection(self):
        tf = '''
resource "azurerm_key_vault" "kv" {
  name = "kv" location = "westeurope" resource_group_name = "rg"
  tenant_id = "00000000-0000-0000-0000-000000000000" sku_name = "standard"
  purge_protection_enabled   = false
  soft_delete_retention_days = 0
}'''
        assert_finding(self.rule, tf)

    def test_passes_full_protection(self):
        tf = '''
resource "azurerm_key_vault" "kv" {
  name = "kv" location = "westeurope" resource_group_name = "rg"
  tenant_id = "00000000-0000-0000-0000-000000000000" sku_name = "standard"
  purge_protection_enabled   = true
  soft_delete_retention_days = 90
}'''
        assert_no_findings(self.rule, tf)


# ── Azure Database ────────────────────────────────────────────────────────────

class TestAzureSQLTLS:
    rule = AzureSQLTLSRule()

    def test_flags_tls10(self):
        tf = '''
resource "azurerm_mssql_server" "s" {
  name = "sql" resource_group_name = "rg" location = "westeurope"
  version = "12.0" administrator_login = "admin"
  administrator_login_password = var.pass
  minimum_tls_version = "1.0"
}'''
        assert_finding(self.rule, tf)

    def test_passes_tls12(self):
        tf = '''
resource "azurerm_mssql_server" "s" {
  name = "sql" resource_group_name = "rg" location = "westeurope"
  version = "12.0" administrator_login = "admin"
  administrator_login_password = var.pass
  minimum_tls_version = "1.2"
}'''
        assert_no_findings(self.rule, tf)


class TestAzureSQLFirewall:
    rule = AzureSQLFirewallAllRule()

    def test_flags_open_firewall(self):
        tf = '''
resource "azurerm_mssql_firewall_rule" "r" {
  name             = "AllowAll"
  server_id        = "server-id"
  start_ip_address = "0.0.0.0"
  end_ip_address   = "255.255.255.255"
}'''
        assert_finding(self.rule, tf, severity=Severity.CRITICAL)

    def test_passes_restricted_firewall(self):
        tf = '''
resource "azurerm_mssql_firewall_rule" "r" {
  name             = "AllowOffice"
  server_id        = "server-id"
  start_ip_address = "1.2.3.4"
  end_ip_address   = "1.2.3.4"
}'''
        assert_no_findings(self.rule, tf)


# ── GCP Storage ───────────────────────────────────────────────────────────────

class TestGCSPublicBucket:
    rule = GCSPublicBucketRule()

    def test_flags_all_users(self):
        tf = '''
resource "google_storage_bucket_iam_member" "public" {
  bucket = "my-bucket"
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}'''
        assert_finding(self.rule, tf, severity=Severity.CRITICAL)

    def test_flags_all_authenticated_users(self):
        tf = '''
resource "google_storage_bucket_iam_member" "public" {
  bucket = "my-bucket"
  role   = "roles/storage.objectViewer"
  member = "allAuthenticatedUsers"
}'''
        assert_finding(self.rule, tf, severity=Severity.CRITICAL)

    def test_passes_specific_sa(self):
        tf = '''
resource "google_storage_bucket_iam_member" "ok" {
  bucket = "my-bucket"
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:sa@project.iam.gserviceaccount.com"
}'''
        assert_no_findings(self.rule, tf)


class TestGCSVersioning:
    rule = GCSVersioningRule()

    def test_flags_no_versioning(self):
        tf = 'resource "google_storage_bucket" "b" { name = "b" location = "EU" }'
        assert_finding(self.rule, tf)

    def test_passes_versioning_enabled(self):
        tf = '''
resource "google_storage_bucket" "b" {
  name     = "b"
  location = "EU"
  versioning { enabled = true }
}'''
        assert_no_findings(self.rule, tf)


class TestGCSLogging:
    rule = GCSBucketLoggingRule()

    def test_flags_no_logging(self):
        tf = 'resource "google_storage_bucket" "b" { name = "b" location = "EU" }'
        assert_finding(self.rule, tf)

    def test_passes_logging_configured(self):
        tf = '''
resource "google_storage_bucket" "b" {
  name     = "b"
  location = "EU"
  logging { log_bucket = "log-bucket" }
}'''
        assert_no_findings(self.rule, tf)


class TestGCPIAMPrimitive:
    rule = GCPIAMPrimitiveRolesRule()

    def test_flags_editor_role(self):
        tf = '''
resource "google_project_iam_member" "bad" {
  project = "my-project"
  role    = "roles/editor"
  member  = "serviceAccount:sa@project.iam.gserviceaccount.com"
}'''
        assert_finding(self.rule, tf, severity=Severity.HIGH)

    def test_flags_owner_role(self):
        tf = '''
resource "google_project_iam_member" "bad" {
  project = "my-project"
  role    = "roles/owner"
  member  = "user:admin@example.com"
}'''
        assert_finding(self.rule, tf, severity=Severity.HIGH)

    def test_passes_predefined_role(self):
        tf = '''
resource "google_project_iam_member" "ok" {
  project = "my-project"
  role    = "roles/storage.objectViewer"
  member  = "serviceAccount:sa@project.iam.gserviceaccount.com"
}'''
        assert_no_findings(self.rule, tf)


# ── Cloud SQL ─────────────────────────────────────────────────────────────────

class TestCloudSQLPublicIP:
    rule = CloudSQLPublicIPRule()

    def test_flags_public_ip(self):
        tf = '''
resource "google_sql_database_instance" "db" {
  name             = "db"
  database_version = "POSTGRES_14"
  settings {
    tier = "db-f1-micro"
    ip_configuration {
      ipv4_enabled = true
    }
  }
}'''
        assert_finding(self.rule, tf, severity=Severity.HIGH)

    def test_passes_private_only(self):
        tf = '''
resource "google_sql_database_instance" "db" {
  name             = "db"
  database_version = "POSTGRES_14"
  settings {
    tier = "db-f1-micro"
    ip_configuration {
      ipv4_enabled    = false
      private_network = "vpc-id"
    }
  }
}'''
        assert_no_findings(self.rule, tf)


class TestCloudSQLSSL:
    rule = CloudSQLSSLRule()

    def test_flags_ssl_false(self):
        tf = '''
resource "google_sql_database_instance" "db" {
  name = "db" database_version = "POSTGRES_14"
  settings {
    tier = "db-f1-micro"
    ip_configuration { require_ssl = false }
  }
}'''
        assert_finding(self.rule, tf, severity=Severity.HIGH)

    def test_passes_ssl_true(self):
        tf = '''
resource "google_sql_database_instance" "db" {
  name = "db" database_version = "POSTGRES_14"
  settings {
    tier = "db-f1-micro"
    ip_configuration { require_ssl = true }
  }
}'''
        assert_no_findings(self.rule, tf)


class TestCloudSQLBackup:
    rule = CloudSQLBackupRule()

    def test_flags_backup_disabled(self):
        tf = '''
resource "google_sql_database_instance" "db" {
  name = "db" database_version = "POSTGRES_14"
  settings {
    tier = "db-f1-micro"
    backup_configuration { enabled = false }
  }
}'''
        assert_finding(self.rule, tf, severity=Severity.HIGH)

    def test_passes_backup_enabled(self):
        tf = '''
resource "google_sql_database_instance" "db" {
  name = "db" database_version = "POSTGRES_14"
  settings {
    tier = "db-f1-micro"
    backup_configuration { enabled = true start_time = "03:00" }
  }
}'''
        assert_no_findings(self.rule, tf)
