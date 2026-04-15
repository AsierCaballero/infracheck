# ============================================================
# BAD EXAMPLE — GCP  (DO NOT use in production)
# ============================================================

provider "google" {
  project = "my-project"
  region  = "europe-west1"
}

# GCP-GCS-001: public bucket
resource "google_storage_bucket_iam_member" "bad_public" {
  bucket = "my-bucket"
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}

# GCP-GCS-002: no logging
# GCP-GCS-003: no versioning
resource "google_storage_bucket" "bad" {
  name     = "my-bad-bucket"
  location = "EU"
  # no versioning block
  # no logging block
}

# GCP-GCE-001: no OS Login
# GCP-GCE-002: public IP
# GCP-GCE-004: no Shielded VM
resource "google_compute_instance" "bad" {
  name         = "bad-instance"
  machine_type = "e2-medium"
  zone         = "europe-west1-b"

  boot_disk {
    initialize_params { image = "debian-cloud/debian-11" }
  }

  network_interface {
    network = "default"
    access_config {}  # GCP-GCE-002: assigns public IP
  }
  # no metadata.enable-oslogin
  # no shielded_instance_config
}

# GCP-GCE-003: disk without CMEK
resource "google_compute_disk" "bad" {
  name = "bad-disk"
  zone = "europe-west1-b"
  size = 50
  # no disk_encryption_key
}

# GCP-IAM-001: primitive role (editor)
resource "google_project_iam_member" "bad_editor" {
  project = "my-project"
  role    = "roles/editor"
  member  = "serviceAccount:sa@my-project.iam.gserviceaccount.com"
}

# GCP-IAM-002: service account admin role
resource "google_service_account_iam_binding" "bad_admin" {
  service_account_id = "projects/my-project/serviceAccounts/sa@my-project.iam.gserviceaccount.com"
  role               = "roles/iam.serviceAccountAdmin"
  members            = ["user:bad@example.com"]
}

# GCP-IAM-003: no audit log config (google_project present but no audit config)
resource "google_project" "main" {
  name       = "my-project"
  project_id = "my-project"
  org_id     = "123456789"
}

# GCP-SQL-001: public IP
# GCP-SQL-002: SSL not required
# GCP-SQL-003: no backups
resource "google_sql_database_instance" "bad" {
  name             = "bad-db"
  database_version = "POSTGRES_14"
  region           = "europe-west1"

  settings {
    tier = "db-f1-micro"

    ip_configuration {
      ipv4_enabled = true  # GCP-SQL-001
      require_ssl  = false # GCP-SQL-002
    }

    backup_configuration {
      enabled = false  # GCP-SQL-003
    }
  }
}
