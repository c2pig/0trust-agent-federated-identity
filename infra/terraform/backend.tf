terraform {
  backend "gcs" {
    bucket = "0trust-dev-tfstate"
    prefix = "labs/agent-federated-identity"
  }
}
