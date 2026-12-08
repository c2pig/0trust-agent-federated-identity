variable "cloudflare_account_id" {
  type        = string
  description = "Cloudflare account ID."
}

variable "cloudflare_zone_id" {
  type        = string
  description = "Cloudflare zone ID for 0trust.dev."
}

variable "state_kv_namespace_id" {
  type        = string
  description = "Shared STATE_KV namespace ID."
}

variable "environment" {
  type        = string
  default     = "production"
  description = "Deployment environment."
}

variable "gcp_project_id" {
  type        = string
  description = "GCP project ID."
}

variable "gcp_region" {
  type        = string
  default     = "us-central1"
  description = "GCP region."
}

variable "cloud_run_image" {
  type        = string
  description = "Container image URI for zerotrust-lab-agent-federated-identity."
}

variable "firestore_collection" {
  type        = string
  default     = "kv_state"
  description = "Firestore Native collection for session state storage (keys lab:agent-federated-identity:<sid>, 1h TTL)."
}

variable "lab_router_secret_id" {
  type        = string
  description = "Secret Manager secret ID for LAB_ROUTER_SECRET."
}

variable "deployer_service_account_email" {
  type        = string
  description = "Deployer service account email (sa-deploy-agent-federated-identity)."
}

variable "otlp_endpoint" {
  type        = string
  default     = ""
  description = "Optional OTLP endpoint (Grafana Cloud)."
}

variable "otlp_auth_header_secret_id" {
  type        = string
  default     = ""
  description = "Optional Secret Manager secret ID for OTLP_AUTH_HEADER."
}

variable "servicenow_instance_url" {
  type        = string
  default     = "https://dev500636.service-now.com"
  description = "ServiceNow PDI base URL (workflow layer). Credentials come only from Secret Manager."
}

variable "servicenow_secret_id" {
  type        = string
  default     = ""
  description = "Secret Manager secret ID holding the dedicated ServiceNow integration user credentials (JSON). Empty = clone fallback."
}
