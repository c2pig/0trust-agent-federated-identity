# Egress Agent Gateway: now managed infrastructure

The gateway, authz extension, registry and per-agent access policy are shared and generic. They live in `c2pig/managed-infrastructure` under `stacks/envs/prod/gcp/agent-platform/`, not in this repo. This workbench owns only its agent (`agent/`) and its MCP endpoint (`server/agentApi.ts`).

Contract: this workbench's block in `agents.json` there (prefix `wb5`, registry entries `wb5-mcp`, `wb5-exchange`, `wb5-origin`, current `engine`). After every engine redeploy that changes the id, open a PR there with the new `engine`, then run `apply.sh --only agent-federated-identity [--bind]`, and redeploy the engine so the runtime trusts the gateway root certificate.

`docs/mcp-toolspec.json` mirrors `MCP_TOOLS` in `server/agentApi.ts`. Copy it to `toolspecs/wb5-mcp.json` in managed-infrastructure when the tools change.

## Security note
`/agent-api/*` is outside `/api/*`, so the Cloudflare router secret does not apply. It is protected only by token checks: the agent's Agent Identity ID token on `/agent-api/exchange` and the delegated token on `/agent-api/mcp`, failing closed. It is off unless `AGENT_API_ENABLED=true`. The agent's egress gateway does not protect this path: the Cloud Run side must reject bad tokens.

## Rollback
Set `AGENT_RUNS_REMOTE=false` and `AGENT_API_ENABLED=false` and apply Terraform.
