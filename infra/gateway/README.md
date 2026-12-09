# Egress Agent Gateway (release 2.5)

Governs what the Workbench 5 agent on Agent Runtime may call: only destinations registered in Agent Registry, plus the runtime's own Google hosts. Everything else gets `403 Egress request is not authorized`.

Not in Terraform: the google provider (6.x) has the authz extension and policy resources but not Agent Gateway, Agent Registry entries or IAM access policies, and the extension and policy depend on a gateway Terraform cannot create. These scripts are the reproducible setup instead.

```bash
export ENGINE_RESOURCE=projects/<number>/locations/us-central1/reasoningEngines/<id>   # printed by agent/deploy.py
export BASE_URL=https://<the Cloud Run run.app host>                                   # same value as AGENT_API_BASE_URL
infra/gateway/apply.sh                 # dry-run: logs decisions, blocks nothing
infra/gateway/apply.sh --bind          # attach the engine (permanently archives its earlier revisions), then redeploy the engine
infra/gateway/apply.sh --enforce       # start blocking (takes about a minute to take effect)
infra/gateway/teardown.sh              # remove everything, reverse order
```

- Safe to re-run. The access policy is named after the engine id, because the agent's SPIFFE id contains it: after every engine redeploy that changes the id, run `apply.sh` again with the new resource.
- After binding, redeploy the engine with `agent/deploy.py --update`: the runtime then trusts the gateway's root certificate (the first call after binding fails TLS verification until it does).
- `infra/gateway/toolspec.json` mirrors `MCP_TOOLS` in `server/agentApi.ts`; keep them in step.

## Security note
`/agent-api/*` is outside `/api/*`, so the Cloudflare router secret does not apply. It is protected only by token checks: the agent's Agent Identity ID token on `/agent-api/exchange` and the delegated token on `/agent-api/mcp`, through the same Broker and Gateway code as the in-app flows, failing closed. It is off unless `AGENT_API_ENABLED=true`. The agent's own egress gateway does not protect this path: it is the Cloud Run side that must reject bad tokens.

## Rollback
Set `AGENT_RUNS_REMOTE=false` (and `AGENT_API_ENABLED=false`) and apply Terraform. The gateway can stay; or run `teardown.sh` after unbinding the engine.
