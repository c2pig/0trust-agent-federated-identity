output "pages_project_name" {
  value = module.agent_federated_identity_pages.pages_project_name
}

output "cloud_run_service_url" {
  value       = module.cloud_run_lab.service_uri
  description = "Set as CLOUD_RUN_ORIGIN_AGENT_FEDERATED_IDENTITY in 0trust-lab-router after the first deploy."
}

output "kms_token_key_version" {
  value       = local.key_version_ids["token"]
  description = "KMS key version that signs Broker delegated tokens."
}

output "kms_approval_key_version" {
  value = local.key_version_ids["approval"]
}

output "kms_ledger_key_version" {
  value = local.key_version_ids["ledger"]
}

output "servicenow_secret_id" {
  value       = google_secret_manager_secret.servicenow_integration.secret_id
  description = "Add the integration user with scripts/set-servicenow-secret.sh; the app picks it up within 5 minutes."
}

output "agent_identity_issuer" {
  value       = local.agent_issuer
  description = "Issuer the Broker requires on agent ID tokens."
}

output "evidence_bucket_name" {
  value       = google_storage_bucket.evidence.name
  description = "Retention-locked bucket holding signed ledger rows and sealed batches."
}
