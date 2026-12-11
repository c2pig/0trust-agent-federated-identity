# ==============================================================================
# ServiceNow PDI keep-alive. A free PDI hibernates when idle; the first request after that cold-starts for tens of seconds and
# trips the router timeout. Cloud Scheduler calls the lab's own /internal/pdi-keepalive once an hour; the app makes one read-only
# call with the integration user and logs {status, latencyMs, coldStart} (Cloud Logging, jsonPayload.event="pdi_keepalive").
# Chosen over a GitHub Actions cron: Actions minutes were exhausted before, Scheduler's first 3 jobs per account are free, and the
# credential never leaves GCP. The route authenticates the caller's Google OIDC token (audience afi-pdi-keepalive, this SA only).
# ==============================================================================
resource "google_project_service" "scheduler" {
  count              = var.pdi_keepalive_enabled ? 1 : 0
  project            = var.gcp_project_id
  service            = "cloudscheduler.googleapis.com"
  disable_on_destroy = false
}

resource "google_service_account" "pdi_keepalive" {
  count        = var.pdi_keepalive_enabled ? 1 : 0
  project      = var.gcp_project_id
  account_id   = "sa-afi-pdi-keepalive"
  display_name = "AFI PDI keep-alive scheduler (OIDC caller only, no roles)"
}

resource "google_cloud_scheduler_job" "pdi_keepalive" {
  count            = var.pdi_keepalive_enabled ? 1 : 0
  project          = var.gcp_project_id
  region           = var.gcp_region
  name             = "afi-pdi-keepalive"
  description      = "Hourly read-only ServiceNow PDI ping (keeps the free PDI awake, logs latency)."
  schedule         = var.pdi_keepalive_schedule
  time_zone        = "Etc/UTC"
  attempt_deadline = "120s"

  retry_config {
    retry_count = 0
  }

  http_target {
    http_method = "POST"
    uri         = "${module.cloud_run_lab.service_uri}/internal/pdi-keepalive"

    oidc_token {
      service_account_email = google_service_account.pdi_keepalive[0].email
      audience              = "afi-pdi-keepalive"
    }
  }

  depends_on = [google_project_service.scheduler]
}
