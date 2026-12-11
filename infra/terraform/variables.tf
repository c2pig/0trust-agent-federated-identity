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
  description = "Container image URI for zerotrust-lab-agent-p2p."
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
  default     = "https://otlp-gateway-prod-ap-southeast-1.grafana.net/otlp"
  description = "OTLP endpoint (Grafana Cloud). Defaults to the live setting so a plain apply keeps telemetry on; empty turns export off."
}

variable "otlp_auth_header_secret_id" {
  type        = string
  default     = "grafana-otlp-auth-header"
  description = "Secret Manager secret ID for OTLP_AUTH_HEADER (Basic auth for the Grafana OTLP gateway). Defaults to the live setting; empty turns export off."
}

variable "servicenow_instance_url" {
  type        = string
  default     = "https://dev500636.service-now.com"
  description = "ServiceNow PDI base URL (workflow layer). Credentials come only from Secret Manager."
}

variable "agent_engine_resource" {
  type = string
  # Engine deployed 2026-12-09 (not a secret). Update this on every agent redeploy: the SPIFFE id changes with the engine id.
  # Set to "" to roll back to the sandbox Agent Identity.
  default     = "projects/157608776247/locations/us-central1/reasoningEngines/2686433186732310528"
  description = "Deployed Agent Runtime agent: projects/<number>/locations/<region>/reasoningEngines/<id> (printed by agent/deploy.py). Empty keeps the sandbox Agent Identity."
}

variable "agent_identity_audience" {
  type        = string
  default     = "https://lab.0trust.dev/agent-federated-identity"
  description = "Audience the agent mints its ID token for and the Broker requires."
}

variable "agent_api_enabled" {
  type = bool
  # Live since the 2.5 rollout (2026-12-09). Set false (with agent_runs_remote) to roll back to release 2 behaviour.
  default     = true
  description = "Release 2.5: serve the agent-only API (/agent-api/exchange and /agent-api/mcp). Off by default."
}

variable "agent_runs_remote" {
  type        = bool
  default     = true
  description = "Release 2.5: run the vendor onboarding on the Agent Runtime agent through the agent API. Needs agent_api_enabled, agent_api_base_url and agent_engine_resource."
}

variable "agent_api_base_url" {
  type        = string
  default     = "https://zerotrust-lab-agent-p2p-cgiulaam4q-uc.a.run.app"
  description = "Cloud Run run.app origin the agent calls (the exact host registered in Agent Registry), no trailing slash."
}

variable "evidence_retention_days" {
  type        = number
  default     = 90
  description = "Retention (days) of the evidence bucket. This is the claim the demo makes; 7 years is the production target. A locked policy can be extended but never shortened or removed."
}

variable "evidence_retention_locked" {
  type        = bool
  default     = false
  description = "Lock the retention policy (WORM). Irreversible: the policy can only be extended, and the bucket cannot be deleted until its objects pass retention. Default false: the shared bucket is live and unlocked at 90 days; per-session buckets are the locked ones (J09 section 9). Set true only on purpose."
}

variable "evidence_auditor_members" {
  type        = list(string)
  default     = []
  description = "IAM members (user:, group:) given read-only access (roles/storage.objectViewer) to the evidence bucket."
}

variable "evidence_session_buckets" {
  type        = bool
  default     = true
  description = "Per-lease evidence buckets (J09 section 9): each granted lab lease gets bucket afi-ev-<lease id> with a 1 day LOCKED retention, written alongside the shared bucket (which stays the fallback). Set false to write to the shared bucket only."
}

variable "pdi_keepalive_enabled" {
  type        = bool
  default     = true
  description = "Hourly Cloud Scheduler call that keeps the ServiceNow PDI awake and logs its latency (POST /internal/pdi-keepalive). false removes the job."
}

variable "pdi_keepalive_schedule" {
  type        = string
  default     = "7 * * * *"
  description = "Cron (UTC) for the PDI keep-alive. Hourly, offset from :00 to avoid the busiest minute."
}
