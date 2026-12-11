provider "cloudflare" {}

provider "google" {
  project = var.gcp_project_id
  region  = var.gcp_region
}

locals {
  # One ES256 key per purpose (separate IAM and blast radius). Map key = output and env suffix.
  signing_keys = {
    token    = "key-delegated-token-es256"
    approval = "key-approval-es256"
    ledger   = "key-ledger-es256"
  }
  # Agent Identity trust domain for a project without an organization (proven in the 2026-12-08 spike).
  agent_trust_domain = "agents.global.proj-${data.google_project.this.number}.system.id.goog"
  agent_issuer       = "https://sts.googleapis.com/v1/projects/${data.google_project.this.number}/locations/global/workloadIdentityPools/${local.agent_trust_domain}"
  agent_real         = var.agent_engine_resource != ""
  key_version_ids    = { for k, key in google_kms_crypto_key.signer : k => "${key.id}/cryptoKeyVersions/1" }
}

data "google_project" "this" {
  project_id = var.gcp_project_id
}

# ==============================================================================
# Plane 1 · Static SPA Hosting (Cloudflare Pages)
# Edge Access + 0trust-lab-router (lab.0trust.dev/*) are managed elsewhere and stay untouched.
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
  for_each = toset(["cloudkms.googleapis.com", "storage.googleapis.com"])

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

resource "google_kms_crypto_key" "signer" {
  for_each = local.signing_keys

  name     = each.value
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

# Keys and grants were separate resources before; these keep state in place (no destroy, no re-create).
moved {
  from = google_kms_crypto_key.delegated_token_signer
  to   = google_kms_crypto_key.signer["token"]
}
moved {
  from = google_kms_crypto_key.approval_signer
  to   = google_kms_crypto_key.signer["approval"]
}
moved {
  from = google_kms_crypto_key.ledger_signer
  to   = google_kms_crypto_key.signer["ledger"]
}
moved {
  from = google_kms_crypto_key_iam_member.runtime_token_signer
  to   = google_kms_crypto_key_iam_member.runtime_signer["token"]
}
moved {
  from = google_kms_crypto_key_iam_member.runtime_approval_signer
  to   = google_kms_crypto_key_iam_member.runtime_signer["approval"]
}
moved {
  from = google_kms_crypto_key_iam_member.runtime_ledger_signer
  to   = google_kms_crypto_key_iam_member.runtime_signer["ledger"]
}

# Keyless (SA IAM) access, scoped to this lab's runtime service account only (sign + read public key).
resource "google_kms_crypto_key_iam_member" "runtime_signer" {
  for_each = local.signing_keys

  crypto_key_id = google_kms_crypto_key.signer[each.key].id
  role          = "roles/cloudkms.signerVerifier"
  member        = "serviceAccount:${module.cloud_run_lab.service_account_email}"
}

# ==============================================================================
# Plane 2 · Broker, Gateway, Approval, Ledger, ServiceNow and Oracle API (zerotrust-lab-agent-p2p · min=0)
# Entry service called by 0trust-lab-router (CLOUD_RUN_ORIGIN_AGENT_FEDERATED_IDENTITY).
# lab_slug "agent-federated-identity" -> SA sa-lab-agent-p2p, Firestore keys lab:agent-federated-identity:<sid> (1h TTL).
# ==============================================================================
module "cloud_run_lab" {
  # Pinned to the merge commit of managed-infrastructure #74 (v1.1.0 + ignore deploy-stamped labels and client fields).
  source = "git::https://github.com/c2pig/managed-infrastructure.git//modules/cloud-run-lab?ref=344d99207b45363da4d58bc752ae7bbd4ecaefc7"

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
      GCP_KMS_TOKEN_KEY_VERSION       = local.key_version_ids["token"]
      GCP_KMS_APPROVAL_KEY_VERSION    = local.key_version_ids["approval"]
      GCP_KMS_LEDGER_KEY_VERSION      = local.key_version_ids["ledger"]
      KMS_SANDBOX_FALLBACK            = "false"
      KMS_FAIL_CLOSED                 = "true"
      AGENT_IDENTITY_SANDBOX_FALLBACK = local.agent_real ? "false" : "true"
    },
    local.agent_real ? {
      AGENT_IDENTITY_ISSUER   = local.agent_issuer
      AGENT_IDENTITY_AUDIENCE = var.agent_identity_audience
      AGENT_ENGINE_RESOURCE   = var.agent_engine_resource
    } : {},
    var.pdi_keepalive_enabled ? { KEEPALIVE_SCHEDULER_SA = google_service_account.pdi_keepalive[0].email } : {},
    var.agent_api_enabled ? { AGENT_API_ENABLED = "true" } : {},
    var.agent_runs_remote ? { AGENT_RUNS_REMOTE = "true" } : {},
    var.agent_api_base_url != "" ? { AGENT_API_BASE_URL = var.agent_api_base_url } : {},
    var.otlp_endpoint != "" ? { OTLP_ENDPOINT = var.otlp_endpoint } : {},
    { EVIDENCE_BUCKET = google_storage_bucket.evidence.name, EVIDENCE_RETENTION_DAYS = tostring(var.evidence_retention_days) },
    var.evidence_session_buckets ? { EVIDENCE_SESSION_BUCKETS = "true", EVIDENCE_SESSION_LOCATION = var.gcp_region } : {}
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

# ==============================================================================
# Plane 4 · Vertex AI Agent Runtime agent with Agent Identity (release 2)
# The agent itself is deployed from agent/deploy.py (the SDK is the supported path, scale-to-zero, about $1-3 a month).
# Terraform owns only the IAM around it:
#   - the lab runtime may call the agent (roles/aiplatform.user: reasoningEngines.query),
#   - the platform-granted default access binding for every Agent Identity agent in this project, imported so it is tracked.
# ==============================================================================
resource "google_project_service" "aiplatform" {
  project            = var.gcp_project_id
  service            = "aiplatform.googleapis.com"
  disable_on_destroy = false
}

resource "google_project_iam_member" "runtime_agent_caller" {
  count = local.agent_real ? 1 : 0

  project = var.gcp_project_id
  role    = "roles/aiplatform.user"
  member  = "serviceAccount:${module.cloud_run_lab.service_account_email}"
}

# Google added this binding automatically when the first Agent Identity agent was deployed (spike, 2026-12-08).
# It covers every Agent Identity agent in the project (model predict, logs, metrics, traces).
resource "google_project_iam_member" "agent_default_access" {
  project = var.gcp_project_id
  role    = "roles/aiplatform.agentDefaultAccess"
  member  = "principalSet://${local.agent_trust_domain}/attribute.platformContainer/aiplatform/projects/${data.google_project.this.number}"
}

import {
  to = google_project_iam_member.agent_default_access
  id = "${var.gcp_project_id} roles/aiplatform.agentDefaultAccess principalSet://${local.agent_trust_domain}/attribute.platformContainer/aiplatform/projects/${data.google_project.this.number}"
}

# ==============================================================================
# Plane 4 · Evidence store (J09 phase 3): signed ledger rows and sealed batches, write-once.
#   - Retention policy, locked: objects cannot be deleted or replaced until retention ends (default 90 days, KB 2026-12-09).
#   - The runtime service account can only create objects (objectCreator). It cannot overwrite or delete, even before retention ends.
#   - Auditors get read-only access through evidence_auditor_members. Public access is prevented.
#   - Lifecycle deletes objects the day after retention ends, which caps storage cost. Cost at demo scale is cents per month.
# A locked retention policy is one-way: it can be extended, never shortened or removed.
# ==============================================================================
resource "google_storage_bucket" "evidence" {
  project                     = var.gcp_project_id
  name                        = "${var.gcp_project_id}-afi-evidence"
  location                    = var.gcp_region
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false

  retention_policy {
    retention_period = var.evidence_retention_days * 86400
    is_locked        = var.evidence_retention_locked
  }

  lifecycle_rule {
    condition {
      age = var.evidence_retention_days + 1
    }
    action {
      type = "Delete"
    }
  }

  labels = {
    managed-by  = "terraform"
    environment = var.environment
    lab         = "agent-federated-identity"
    purpose     = "audit-evidence"
  }

  depends_on = [google_project_service.lab_apis]
}

resource "google_storage_bucket_iam_member" "runtime_evidence_writer" {
  bucket = google_storage_bucket.evidence.name
  role   = "roles/storage.objectCreator"
  member = "serviceAccount:${module.cloud_run_lab.service_account_email}"
}

resource "google_storage_bucket_iam_member" "auditor_evidence_reader" {
  for_each = toset(var.evidence_auditor_members)

  bucket = google_storage_bucket.evidence.name
  role   = "roles/storage.objectViewer"
  member = each.value
}

# ==============================================================================
# Per-lease evidence buckets (J09 section 9). The runtime SA may create a bucket and write objects into buckets named afi-ev-*; it has
# no delete right. Only the deployer SA (the daily cleanup workflow) may delete afi-ev-* buckets and their objects. No storage.admin.
#   - storage.buckets.create cannot be limited to a bucket name by IAM (it is checked at project level), so the create role is its own
#     unconditioned custom role with that single permission. The code caps creation per day (EVIDENCE_SESSION_DAILY_MAX) and falls back
#     to the shared bucket past it.
#   - Everything else is conditioned on the bucket name prefix.
# ==============================================================================
locals {
  session_bucket_condition = {
    title       = "afi-ev-buckets-only"
    description = "Only per-lease evidence buckets named afi-ev-*"
    expression  = "resource.name.startsWith(\"projects/_/buckets/afi-ev-\")"
  }
}

resource "google_project_iam_custom_role" "afi_session_bucket_creator" {
  count       = var.evidence_session_buckets ? 1 : 0
  project     = var.gcp_project_id
  role_id     = "afiSessionBucketCreator"
  title       = "AFI session evidence bucket creator"
  description = "Create buckets only. Name scoping is done in code; see main.tf."
  permissions = ["storage.buckets.create"]
}

resource "google_project_iam_custom_role" "afi_session_evidence_writer" {
  count       = var.evidence_session_buckets ? 1 : 0
  project     = var.gcp_project_id
  role_id     = "afiSessionEvidenceWriter"
  title       = "AFI session evidence writer"
  description = "Read bucket metadata, lock the retention policy and create objects in afi-ev-* buckets. No object delete."
  permissions = ["storage.buckets.get", "storage.buckets.update", "storage.objects.create"]
}

resource "google_project_iam_custom_role" "afi_session_bucket_cleaner" {
  count       = var.evidence_session_buckets ? 1 : 0
  project     = var.gcp_project_id
  role_id     = "afiSessionBucketCleaner"
  title       = "AFI session evidence bucket cleaner"
  description = "List and delete expired afi-ev-* buckets (daily cleanup workflow only)."
  permissions = ["storage.buckets.get", "storage.buckets.delete", "storage.objects.list", "storage.objects.delete"]
}

resource "google_project_iam_custom_role" "afi_session_bucket_lister" {
  count       = var.evidence_session_buckets ? 1 : 0
  project     = var.gcp_project_id
  role_id     = "afiSessionBucketLister"
  title       = "AFI session evidence bucket lister"
  description = "List buckets in the project (storage.buckets.list is project level and cannot be name scoped)."
  permissions = ["storage.buckets.list"]
}

resource "google_project_iam_member" "runtime_session_bucket_creator" {
  count   = var.evidence_session_buckets ? 1 : 0
  project = var.gcp_project_id
  role    = google_project_iam_custom_role.afi_session_bucket_creator[0].id
  member  = "serviceAccount:${module.cloud_run_lab.service_account_email}"
}

resource "google_project_iam_member" "runtime_session_evidence_writer" {
  count   = var.evidence_session_buckets ? 1 : 0
  project = var.gcp_project_id
  role    = google_project_iam_custom_role.afi_session_evidence_writer[0].id
  member  = "serviceAccount:${module.cloud_run_lab.service_account_email}"

  condition {
    title       = local.session_bucket_condition.title
    description = local.session_bucket_condition.description
    expression  = local.session_bucket_condition.expression
  }
}

resource "google_project_iam_member" "deployer_session_bucket_lister" {
  count   = var.evidence_session_buckets ? 1 : 0
  project = var.gcp_project_id
  role    = google_project_iam_custom_role.afi_session_bucket_lister[0].id
  member  = "serviceAccount:${var.deployer_service_account_email}"
}

resource "google_project_iam_member" "deployer_session_bucket_cleaner" {
  count   = var.evidence_session_buckets ? 1 : 0
  project = var.gcp_project_id
  role    = google_project_iam_custom_role.afi_session_bucket_cleaner[0].id
  member  = "serviceAccount:${var.deployer_service_account_email}"

  condition {
    title       = local.session_bucket_condition.title
    description = local.session_bucket_condition.description
    expression  = local.session_bucket_condition.expression
  }
}
