# ============================================================
# BAD EXAMPLE — Azure  (DO NOT use in production)
# ============================================================

provider "azurerm" {
  features {}
}

# AZ-ST-001: no HTTPS enforcement
# AZ-ST-002: TLS 1.0
# AZ-ST-003: public blob access
# AZ-ST-004: no network_rules
resource "azurerm_storage_account" "bad" {
  name                     = "mybadstorage"
  resource_group_name      = "rg-prod"
  location                 = "westeurope"
  account_tier             = "Standard"
  account_replication_type = "LRS"
  min_tls_version          = "TLS1_0"
  allow_blob_public_access = true
  # enable_https_traffic_only not set
}

# AZ-NET-001: allow-all NSG
resource "azurerm_network_security_group" "bad" {
  name                = "bad-nsg"
  location            = "westeurope"
  resource_group_name = "rg-prod"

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
}

# AZ-NET-002: SSH from internet
resource "azurerm_network_security_rule" "bad_ssh" {
  name                        = "AllowSSH"
  priority                    = 110
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "22"
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
  resource_group_name         = "rg-prod"
  network_security_group_name = azurerm_network_security_group.bad.name
}

# AZ-NET-003: App Service without HTTPS
resource "azurerm_linux_web_app" "bad" {
  name                = "bad-webapp"
  resource_group_name = "rg-prod"
  location            = "westeurope"
  service_plan_id     = "plan-id"
  https_only          = false

  site_config {}
}

# AZ-COM-001: AKS without RBAC
# AZ-COM-002: no network policy
# AZ-COM-003: no authorized IPs
resource "azurerm_kubernetes_cluster" "bad" {
  name                = "bad-aks"
  location            = "westeurope"
  resource_group_name = "rg-prod"
  dns_prefix          = "badaks"

  default_node_pool {
    name       = "default"
    node_count = 1
    vm_size    = "Standard_D2_v2"
  }

  identity { type = "SystemAssigned" }

  role_based_access_control_enabled = false
  # no network_profile
  # no api_server_authorized_ip_ranges
}

# AZ-COM-004: Key Vault without purge protection
# AZ-NET-004: no network_acls
resource "azurerm_key_vault" "bad" {
  name                = "bad-keyvault"
  location            = "westeurope"
  resource_group_name = "rg-prod"
  tenant_id           = "00000000-0000-0000-0000-000000000000"
  sku_name            = "standard"

  purge_protection_enabled    = false
  soft_delete_retention_days  = 0
  # no network_acls
}

# AZ-COM-005: VM without disk encryption
resource "azurerm_linux_virtual_machine" "bad" {
  name                = "bad-vm"
  resource_group_name = "rg-prod"
  location            = "westeurope"
  size                = "Standard_B2s"
  admin_username      = "adminuser"

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
    # no encryption_at_host_enabled or disk_encryption_set_id
  }

  network_interface_ids = ["nic-id"]
  source_image_reference {
    publisher = "Canonical"
    offer     = "0001-com-ubuntu-server-focal"
    sku       = "20_04-lts"
    version   = "latest"
  }
}

# AZ-DB-001: SQL Server TLS 1.0
resource "azurerm_mssql_server" "bad" {
  name                         = "bad-sqlserver"
  resource_group_name          = "rg-prod"
  location                     = "westeurope"
  version                      = "12.0"
  administrator_login          = "sqladmin"
  administrator_login_password = var.sql_password
  minimum_tls_version          = "1.0"
}

# AZ-DB-002: SQL firewall all IPs
resource "azurerm_mssql_firewall_rule" "bad" {
  name             = "AllowAll"
  server_id        = azurerm_mssql_server.bad.id
  start_ip_address = "0.0.0.0"
  end_ip_address   = "255.255.255.255"
}

# AZ-DB-003: PostgreSQL without SSL
resource "azurerm_postgresql_server" "bad" {
  name                = "bad-psql"
  location            = "westeurope"
  resource_group_name = "rg-prod"
  sku_name            = "B_Gen5_1"
  version             = "11"
  storage_mb          = 5120

  administrator_login          = "psqladmin"
  administrator_login_password = var.psql_password

  ssl_enforcement_enabled = false
}

# AZ-MON-001: low retention
resource "azurerm_monitor_log_profile" "bad" {
  name       = "bad-log-profile"
  categories = ["Action", "Delete", "Write"]
  locations  = ["global"]

  storage_account_id = "storage-id"

  retention_policy {
    enabled = true
    days    = 30
  }
}

# AZ-MON-002: Defender on Free tier
resource "azurerm_security_center_subscription_pricing" "bad" {
  tier          = "Free"
  resource_type = "VirtualMachines"
}

variable "sql_password" { type = string; sensitive = true }
variable "psql_password" { type = string; sensitive = true }
