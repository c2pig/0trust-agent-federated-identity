output "pages_project_name" {
  value = module.agent_federated_identity_pages.pages_project_name
}

output "cloud_run_service_url" {
  value       = module.cloud_run_lab.service_uri
  description = "Set as CLOUD_RUN_ORIGIN_AGENT_FEDERATED_IDENTITY in 0trust-lab-router after the first deploy."
}

output "kms_token_key_version" {
  value       = local.token_key_version_id
  description = "KMS key version that signs Broker delegated tokens."
}

output "kms_approval_key_version" {
  value = local.approval_key_version_id
}

output "kms_ledger_key_version" {
  value = local.ledger_key_version_id
}

output "servicenow_secret_id" {
  value       = google_secret_manager_secret.servicenow_integration.secret_id
  description = "Add the integration user with scripts/set-servicenow-secret.sh; the app picks it up within 5 minutes."
}
