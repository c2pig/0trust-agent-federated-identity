provider "cloudflare" {}

provider "google" {
  project = var.gcp_project_id
  region  = var.gcp_region
}

locals {
  token_key_version_id    = "${google_kms_crypto_key.delegated_token_signer.id}/cryptoKeyVersions/1"
  approval_key_version_id = "${google_kms_crypto_key.approval_signer.id}/cryptoKeyVersions/1"
  ledger_key_version_id   = "${google_kms_crypto_key.ledger_signer.id}/cryptoKeyVersions/1"
}

# ==============================================================================
# Plane 1 · Static SPA Hosting (Cloudflare Pages)
# Edge Access + 0trust-lab-router (new-lab.0trust.dev/*) are managed elsewhere and stay untouched.
# ==============================================================================
module "agent_federated_identity_pages" {
  source = "git::https://github.com/c2pig/managed-infrastructure.git//modules/cloudflare-pages-lab?ref=v1.1.0"

  cloudflare_account_id = var.cloudflare_account_id
  cloudflare_zone_id    = var.cloudflare_zone_id
  state_kv_namespace_id = var.state_kv_namespace_id
  pages_project_name    = "0trust-agent-federated-identity"
  enable_custom_domain  = false

  plain_env_vars = {
    ENVIRONMENT = var.environment
  }

  secret_env_vars = {}
}

# ==============================================================================
# Required APIs (also enabled by the foundation stack; kept here so this stack is self-contained).
# Left enabled on destroy.
# ==============================================================================
resource "google_project_service" "lab_apis" {
  for_each = toset(["cloudkms.googleapis.com"])

  project            = var.gcp_project_id
  service            = each.value
  disable_on_destroy = false
}

# ==============================================================================
# Plane 3 · GCP Cloud KMS (3 ES256 SOFTWARE keys, about $0.18/mo)
#   key-delegated-token-es256 : signs Broker delegated (RFC 8693) tokens; public half served at /.well-known/jwks.json
#   key-approval-es256        : signs args-bound single-use approval tokens
#   key-ledger-es256          : signs hash-chained ledger rows and sealed batches
# Separate keys give separate IAM and blast radius. Key rings and keys cannot be deleted from GCP once created.
# ==============================================================================
resource "google_kms_key_ring" "agent_federated_identity" {
  project  = var.gcp_project_id
  name     = "kr-agent-p2p"
  location = var.gcp_region

  depends_on = [google_project_service.lab_apis]
}

resource "google_kms_crypto_key" "delegated_token_signer" {
  name     = "key-delegated-token-es256"
  key_ring = google_kms_key_ring.agent_federated_identity.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm        = "EC_SIGN_P256_SHA256"
    protection_level = "SOFTWARE"
  }

  labels = {
    managed-by  = "terraform"
    environment = var.environment
    lab         = "agent-federated-identity"
  }
}

resource "google_kms_crypto_key" "approval_signer" {
  name     = "key-approval-es256"
  key_ring = google_kms_key_ring.agent_federated_identity.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm        = "EC_SIGN_P256_SHA256"
    protection_level = "SOFTWARE"
  }

  labels = {
    managed-by  = "terraform"
    environment = var.environment
    lab         = "agent-federated-identity"
  }
}

resource "google_kms_crypto_key" "ledger_signer" {
  name     = "key-ledger-es256"
  key_ring = google_kms_key_ring.agent_federated_identity.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm        = "EC_SIGN_P256_SHA256"
    protection_level = "SOFTWARE"
  }

  labels = {
    managed-by  = "terraform"
    environment = var.environment
    lab         = "agent-federated-identity"
  }
}

# ==============================================================================
# Plane 2 · Broker, Gateway, Approval, Ledger, ServiceNow and Oracle API (zerotrust-lab-agent-p2p · min=0)
# Entry service called by 0trust-lab-router (CLOUD_RUN_ORIGIN_AGENT_FEDERATED_IDENTITY).
# lab_slug "agent-federated-identity" -> SA sa-lab-agent-p2p, Firestore keys lab:agent-federated-identity:<sid> (1h TTL).
# ==============================================================================
module "cloud_run_lab" {
  source = "git::https://github.com/c2pig/managed-infrastructure.git//modules/cloud-run-lab?ref=v1.1.0"

  gcp_project_id                 = var.gcp_project_id
  gcp_region                     = var.gcp_region
  lab_slug                       = "agent-p2p" # GCP names (service, SA, KMS ring) use the short slug: the module caps lab_slug at 23 chars
  image                          = var.cloud_run_image
  environment                    = var.environment
  firestore_collection           = var.firestore_collection
  lab_router_secret_id           = var.lab_router_secret_id
  deployer_service_account_email = var.deployer_service_account_email

  plain_env_vars = merge(
    {
      GCP_PROJECT_ID                  = var.gcp_project_id
      GCP_REGION                      = var.gcp_region
      SERVICENOW_INSTANCE_URL         = var.servicenow_instance_url
      GCP_KMS_TOKEN_KEY_VERSION       = local.token_key_version_id
      GCP_KMS_APPROVAL_KEY_VERSION    = local.approval_key_version_id
      GCP_KMS_LEDGER_KEY_VERSION      = local.ledger_key_version_id
      KMS_SANDBOX_FALLBACK            = "false"
      AGENT_IDENTITY_SANDBOX_FALLBACK = "true"
    },
    var.otlp_endpoint != "" ? { OTLP_ENDPOINT = var.otlp_endpoint } : {}
  )

  secret_env_vars = var.otlp_auth_header_secret_id != "" ? { OTLP_AUTH_HEADER = var.otlp_auth_header_secret_id } : {}
}

# ==============================================================================
# ServiceNow integration user (workflow layer). Terraform owns only the empty secret and the runtime's read access.
# The credential itself is added out of band with scripts/set-servicenow-secret.sh (never through tfvars, chat or CI),
# and the app reads `latest` at runtime, so adding or rotating it needs no apply and no redeploy. No version = clone.
# ==============================================================================
resource "google_secret_manager_secret" "servicenow_integration" {
  project   = var.gcp_project_id
  secret_id = "afi-servicenow-integration"

  replication {
    auto {}
  }

  labels = {
    managed-by  = "terraform"
    environment = var.environment
    lab         = "agent-federated-identity"
  }
}

resource "google_secret_manager_secret_iam_member" "runtime_servicenow_reader" {
  project   = var.gcp_project_id
  secret_id = google_secret_manager_secret.servicenow_integration.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${module.cloud_run_lab.service_account_email}"
}

# Keyless (SA IAM) access, scoped to this lab's runtime service account only (sign + read public key).
resource "google_kms_crypto_key_iam_member" "runtime_token_signer" {
  crypto_key_id = google_kms_crypto_key.delegated_token_signer.id
  role          = "roles/cloudkms.signerVerifier"
  member        = "serviceAccount:${module.cloud_run_lab.service_account_email}"
}

resource "google_kms_crypto_key_iam_member" "runtime_approval_signer" {
  crypto_key_id = google_kms_crypto_key.approval_signer.id
  role          = "roles/cloudkms.signerVerifier"
  member        = "serviceAccount:${module.cloud_run_lab.service_account_email}"
}

resource "google_kms_crypto_key_iam_member" "runtime_ledger_signer" {
  crypto_key_id = google_kms_crypto_key.ledger_signer.id
  role          = "roles/cloudkms.signerVerifier"
  member        = "serviceAccount:${module.cloud_run_lab.service_account_email}"
}
