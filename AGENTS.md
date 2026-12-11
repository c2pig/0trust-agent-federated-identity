# Agent Federated Identity, Procure-to-Pay (`0trust-agent-federated-identity` — `lab.0trust.dev/agent-federated-identity`)
Local: `docs/ARCHITECTURE.md`, `docs/diagrams/agent_federated_identity_architecture.svg` (enforced by `.github/workflows/diagram-check.yml`).
Global sync targets in `c2pig/0trust.dev`: `docs/ARCHITECTURE.md`, `docs/diagrams/platform_capability_zoomin.svg` (when `lab.manifest.json`, `/api/agent-federated-identity/*` endpoints, `lab:agent-federated-identity:` KV prefixes, KMS key ring `kr-agent-p2p`, the Broker JWKS endpoint, or the ServiceNow boundary change).
Follow `0trust.dev/AGENTS.md` for scoped diagram sync and PR/merge rules.

## Guardrails
- Strict role separation: the right pane (Agent Control Plane) has no attack buttons and no `driver.js` tour anchored inside it. Every signal comes from the Procurement Desk on the left. The page-level Guided mode, mission cards and Lab Tour (header button, steps on the mode switch, path, task card and left pane only) are allowed.
- The agent never holds `payment:execute` or `po:approve`. Approve and execute need a human approval token (args-hash bound, single use, KMS signed). Never widen `AGENT.scopeCeiling` without a design note.
- Real Cloud KMS (three ES256 keys) runs only on Cloud Run (keyless SA IAM). CI, tests and the Pages fallback use ephemeral P-256 doubles (`KMS_SANDBOX_FALLBACK=true`); Agent Identity uses `AGENT_IDENTITY_SANDBOX_FALLBACK`. A production fallback must log a warning.
- ServiceNow PDI credentials come only from Secret Manager (`SERVICENOW_CREDENTIALS`, a dedicated integration user). Never commit, log or paste an admin password. Without credentials the clone is used.
- Only synthetic identities (`*@fincore.example`) may appear in tokens, ledger rows or ServiceNow records. Ledger user ids are pseudonymous. Never forward visitor PII.
- The ledger is append-only; ledger rows are never rewritten. Tamper tests mutate state only through the `insider` action.
- Run `npm test`, `npm run build`, `terraform fmt/validate` locally; leave `terraform apply` and deploys to GitHub Actions or the approved Mac apply.
