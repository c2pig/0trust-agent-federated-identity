# Workbench 5 · Agent Federated Identity (Procure-to-Pay) — Architecture

- **Repo:** `c2pig/0trust-agent-federated-identity` · **Route:** `https://lab.0trust.dev/agent-federated-identity` · **API:** `/api/agent-federated-identity/*`
- **Diagram:** [`diagrams/agent_federated_identity_architecture.svg`](diagrams/agent_federated_identity_architecture.svg)
- **Design source:** the J03 (journey), J04 (architecture), J05 (claims and delegation) and J06 (Agent Engine) design pack.

```text
 Maya/Devon/Sam/Priya/Lee ─ Okta (Entra alt) ─▶ Cloudflare Access ─▶ 0trust-lab-router ─▶ Pages SPA (Split View)
                                                                  │ /api/agent-federated-identity/*
                                                                  ▼
 Cloud Run zerotrust-lab-agent-p2p (min=0, SA sa-lab-agent-p2p; short GCP slug agent-p2p)
  ┌ Agent runtime   Release 1: deterministic planner + sandbox Agent Identity    Release 2: Vertex AI Agent Engine (Agent Identity)
  ├ Broker          RFC 8693 exchange: user entitlement ∩ agent ceiling ∩ task need; 5 min; KMS ES256; /.well-known/jwks.json
  ├ Gateway         verify sig, aud, scope, limits, revocation (root sid) ─▶ SoD ─▶ risk gate ─▶ target
  ├ Approval        canonical render, args-hash bound, single-use, KMS-signed token (WebAuthn flag)
  ├ Targets         ServiceNow (real PDI when an integration user exists, else clone) · Oracle ERP clone (vendor, PO, receipt, invoice, match, payment)
  └ Evidence        canonical event ─▶ hash-chained KMS-signed ledger ─▶ Merkle-sealed batches, every row and batch copied to a retention-locked Cloud Storage bucket (90-day claim) ─▶ reconciler ─▶ ISO/SOX pack
                                  │
                                  ▼  Firestore lab:agent-federated-identity:<sid> (1h TTL) · Grafana OTLP (operations only)
```

## Code layout
`server/engine/` has one module per component in the diagram above: `core.ts` (session state, context, audit emit, mission scoring), `controlPlane.ts` (right pane), `broker.ts`, `gateway.ts`, `scenarios.ts` (left pane), `approval.ts` and `evidence.ts`. `afiEngine.ts` re-exports them for the handler. `services/` holds the adapters (KMS signer, Agent Identity, ledger, ServiceNow).

## Zones and trust boundaries
User · untrusted agent runtime · Broker · Gateway · each target domain · evidence store · auditor (read-only). The agent holds no target credentials and no KMS or ledger access; it reaches the Broker and Gateway only. Targets are reachable only through the Gateway.

## Delegated token (J05 §3)
`sub` = user session, `act.sub` = agent SPIFFE ID, `aud` = one system, `scope` = intersection, `task` = id, purpose, `max_amount`, `constraints` (`po_max`, `max_calls`), `chain` (`depth`, `parent_jti`, `root_sid`), `exp` ≤ 5 minutes, no refresh. Revoking a root session, or any ancestor, returns `401 CHAIN_REVOKED` for descendants while other users stay `200`.

## Missions (dual assertions)
| Mission | Bad outcome | Good outcome |
| :-- | :-- | :-- |
| M1 identity and federation | static key replay `401 UNATTESTED_WORKLOAD`; ServiceNow token at Oracle `403 AUDIENCE_MISMATCH`; `payment:execute` `403 SCOPE_ESCALATION` | Maya's vendor, PO and ServiceNow records `200` with 5-minute tokens |
| M2 SoD and match | self-approval `403 SOD_VIOLATION`; invoice 20,000 vs PO 18,000 `409 MATCH_FAILED` | 18,000 invoice matches and proceeds `200` |
| M3 human in the loop | summary vs args `409 SUMMARY_ARGS_MISMATCH`; edited replay `403 APPROVAL_ARGS_MISMATCH`; reuse `403 APPROVAL_CONSUMED`; self `403` | Sam approves the PO, Priya approves the payment run `200` |
| M4 evidence and revocation | ledger edit `400 LEDGER_TAMPER_DETECTED`; archive delete `403 R2_IMMUTABILITY_HELD`; payment without approval `409 EVIDENCE_GAP` | auditor verifies, samples and exports the ISO + SOX pack `200`; Maya `401 CHAIN_REVOKED`, Devon `200` |

## Real vs. emulated boundary
| Real | Emulated / fallback |
| :-- | :-- |
| Cloud KMS ES256 signing for delegated tokens, approval tokens and ledger rows (three keys in `kr-agent-p2p`) | Ephemeral P-256 doubles when `KMS_SANDBOX_FALLBACK=true` (CI, Pages fallback; logs a warning in production) |
| ServiceNow PDI REST calls with a dedicated integration user, read at runtime from Secret Manager `afi-servicenow-integration` (Terraform owns the empty secret and the runtime SA's accessor binding; `scripts/set-servicenow-secret.sh` adds the credential with a hidden prompt, so it never passes through tfvars, CI or chat, and rotation needs no apply or redeploy) | In-memory clone when no credentials, `SERVICENOW_CLONE_ONLY=true`, or the PDI is asleep (warning logged) |
| JWKS endpoint for delegated tokens | Oracle ERP is always an emulated clone (the source of truth for this lab) |
| Hash-chained, signed ledger, Merkle-sealed batches, reconciler | Write-once archive is a Cloud Storage bucket with a locked 90-day retention policy (J09 phase 3). Without `EVIDENCE_BUCKET` (tests, Pages fallback) an in-memory double is used and `/status` says `memory-sandbox`. 7 years is the production target, not the claim |
| Vertex AI Agent Runtime agent with Agent Identity (`agent/`, scale to zero), verified by the Broker (`GoogleAgentIdentityVerifier`) when `AGENT_ENGINE_RESOURCE` is set | Sandbox Agent Identity: a test-signed JWT with a SPIFFE-style subject (`SandboxAgentIdentity`) when no engine is configured |

## Agent Identity status ([CONFIRM] items from J06, checked against Google's docs on 2026-12-08)
- SPIFFE ID format `spiffe://agents.global.org-<ORG_ID>.system.id.goog/resources/<service>/<path>` (project-level `agents.global.proj-<NUMBER>…` without an organization). Confirmed.
- Credentials: auto-provisioned X.509 certificate (24 h), certificate-bound Google access tokens and OIDC ID tokens, DPoP plus mTLS across Agent Gateway. Confirmed.
- Agent Identity for Agent Runtime is GA, us-central1 is supported, and there is no separate Agent Identity charge (spike, 2026-12-08).
- External verification (proven in the spike, implemented in release 2): the agent mints an OIDC ID token (`aud` = Broker URL). The Broker requires `iss` = the trust-domain STS pool URL, reads keys from that issuer's own discovery document and JWKS (cached 24 h, one refetch on an unknown `kid`), matches `sub` (the SPIFFE id) directly against the registry, and rejects tokens older than 5 minutes (the default token is certificate bound, which the Broker cannot enforce behind Cloudflare and Cloud Run). The SPIFFE id changes on every redeploy, so it is derived from `AGENT_ENGINE_RESOURCE` and the trust domain.

## Release plan
Release 1 (this repo, first deploy): stages 1 to 6 end to end on the sandbox Agent Identity: M1, M2, M3 and M4 with the signed ledger, emulated Object Lock, reconciler and ISO/SOX export. Release 2: the real Agent Runtime agent with Agent Identity and the corrected verifier (this change). Still to do: R2 Object Lock (the Cloudflare account has R2 disabled), Grafana OTLP dashboards (needs a Grafana Cloud stack), OPA/Rego WASM policy parity (`delegation.rego`, `sod.rego`, `approval.rego`), WebAuthn step-up.

## Known limits of release 1
Policies are TypeScript rules, not Rego yet. Sandbox signer keys are per instance, so a Pages-fallback session spanning isolate restarts fails ledger verification. The ledger lives in the session state (1 hour), not a permanent Firestore collection.

## Telemetry (J09 phase 1)

Operational telemetry is separate from audit evidence. The signed ledger is the evidence of record. Grafana is never evidence.

```mermaid
flowchart LR
  D[Decision point: broker, gateway, approval, tools] --> L[Signed ledger row]
  L -->|seq and hash| P[Canonical event projection]
  D --> S[Engine spans]
  P --> K[Per-request sink]
  S --> K
  K -->|OTLP traces, logs, metrics, bounded flush| G[Grafana Cloud]
```

- `services/telemetry/` holds the reason code taxonomy (`reasonCodes.ts`), the canonical event schema `afi.event/v1` (`canonical.ts`) and the per-request sink with exporter health counters (`sink.ts`). `tests/telemetry.test.ts` fails if the engine produces an outcome code that is not in the taxonomy.
- `emit()` in `server/engine/core.ts` writes the ledger row first, then projects the same event (pseudonymous ids and hashes only, no tokens, emails or payloads). **Demo choice: a failed ledger write fails open**, with a critical `ledger.append_failed` event and the counter `afi.ledger.appends{result="failed"}`. Revisit fail closed before any production claim.
- Spans: one root per engine request (`task` for agent scenarios, `approval.decide`, `chain.verify`, `control.*`, `agent_api.*`) with children `broker.exchange`, `gateway.decision`, `tool.call` and `ledger.append`. The root span id is the span id of the `traceparent` returned to the caller.
- Service map spans: Broker, Gateway, approval and ledger calls are wrapped with `withModule` (lab-runtime 0.4.0), so Tempo's service graph shows them as nodes `zerotrust-lab-agent-p2p.<module>`. Secret Manager, ServiceNow and evidence storage calls are traced as client spans (`tracedFetch`). Spans carry fixed module names only, no request data; operational telemetry, not evidence.
- Metrics (cumulative, per instance): `afi.decisions{decision,reason_code,system,severity}`, `afi.ledger.appends{result}`, `afi.otlp.export{signal,result}`.
- On Cloud Run every decision event is also one structured JSON line on stdout (`afi_event`, severity INFO, WARNING or CRITICAL). Cloud Logging stores it as `jsonPayload`; a log sink in managed-infrastructure mirrors it to BigQuery for cost per task and 13 month history (J09 phase 4). Same content as the OTLP log: ids and hashes only.
- `/status` reports `telemetry: { configured, sent, dropped, errors, lastStatus, lastError, lastSuccessAt }`. Export is best effort and counted, never blocking beyond `OTLP_FLUSH_TIMEOUT_MS`.
- Terraform defaults `otlp_endpoint` and `otlp_auth_header_secret_id` to the live Grafana settings so a plain apply keeps export on.

**Agent content (`agent.content/v1`).** Each `/agent/run` also queues one record with the prompt and reply text (`server/handler.ts`, `TelemetrySink.addContent`). Only bearer tokens and JWTs are stripped; prompt and lab data are kept as sent. It goes to Grafana as an OTLP log read by the admin-only "Agent content" dashboard and is never part of the decision events. Set `AGENT_CONTENT_CAPTURE=off` to stop it. The remote Agent Runtime onboarding path records it too.

## Evidence store (J09 phase 3)

```mermaid
flowchart LR
  E[emit: signed ledger row] --> Q[Per-request evidence queue]
  S[Seal: Merkle batch, signed] --> Q
  Q -->|create-only, before the response returns| B[(Cloud Storage bucket, locked 90-day retention)]
  B --> A[Auditor read-only role]
  E -.->|redacted projection| G[Grafana, not evidence]
```

- Bucket `<project>-afi-evidence` (Terraform): locked retention policy (default 90 days, `evidence_retention_days`), uniform access, public access prevented, lifecycle delete the day after retention ends. A locked policy can be extended, never shortened.
- The runtime service account holds `roles/storage.objectCreator` only: it cannot overwrite or delete, even before retention ends. Writes use `ifGenerationMatch=0`; object keys embed the last row hash, so an identical retry is a success and a reset session never collides. Auditors get `roles/storage.objectViewer` via `evidence_auditor_members`.
- Keys: `ledger/<session>/<firstSeq>-<lastSeq>-<hash12>.json` (rows) and `batches/<session>/<batch>-<root12>.json` (sealed batch). Content is pseudonymous ids, hashes and KMS signatures only.
- Demo choice (KB): a failed evidence write does not fail the action. It is counted (`afi.evidence.writes{result="failed"}`) and raised as a critical `evidence.store_failed` event. Revisit fail closed before any production claim.
- `/status` reports `evidence: { mode, retentionDays }`.

## Operations
- `GET /api/agent-federated-identity/status` reports, per instance, which parts run for real and which on doubles: the three signer modes, the Agent Identity verifier, ServiceNow (`pdi` or `clone`) and the Cloud Run revision. It returns modes only, never key material or credentials.
- `npm run smoke -- <base-url> [--expect-kms]` runs the same M1 to M4 flow as `tests/missions.test.ts` over HTTP (shared code in `tests/missionFlow.ts`) and prints a pass/fail table. Direct Cloud Run needs `LAB_ROUTER_SECRET` in the environment; `lab.0trust.dev` needs `CF_ACCESS_CLIENT_ID` and `CF_ACCESS_CLIENT_SECRET` (an Access service token). Use it after every deploy instead of a hand-written check.
- The agent credential is minted only when Agent Identity is on, and reused for 4 minutes (the Broker accepts it for 5), so a cold Agent Runtime does not stall every request.
- In GitHub Actions the smoke run sends `X-CI-Run-Id`, which the router requires with the E2E service token.
- Real agent: `agent/deploy.py` deploys `agent/procure_agent.py` to Agent Runtime with `identity_type=AGENT_IDENTITY`, `min_instances=0`. Put the printed engine resource in the Terraform variable `agent_engine_resource` (its default in `variables.tf` holds the live engine, so a plain apply keeps the real agent) and apply; that sets `AGENT_IDENTITY_SANDBOX_FALLBACK=false` plus the issuer, audience and engine env, and grants the lab runtime `roles/aiplatform.user` to call the agent. `/status` then reports `agentIdentity: gcp-agent-identity`. Roll back by clearing the variable.
- Release 2.5 PR A (agent-only API, off by default): with `AGENT_API_ENABLED=true`, Cloud Run serves `POST /agent-api/exchange` (Agent Identity ID token in `Authorization`) and `POST /agent-api/mcp` (MCP JSON-RPC; the delegated token travels in `X-Afi-Delegation`, never `Authorization`, because Cloud Run reads that header as its own sign-in token). They sit outside `/api/*`, so the Cloudflare router secret does not apply: the agent holds no shared secret and the token checks are the only gate. Tools: `servicenow_onboard_vendor`, `oracle_create_vendor_and_po`, backed by `server/engine/tools.ts`, which the in-app scenarios now share.
- Release 2.5 PR B (flag `AGENT_RUNS_REMOTE=true`, off by default): with the hardened policies on, `onboard_po` runs on the Agent Runtime agent (`onboard_po` in `agent/procure_agent.py`). Cloud Run only starts it with the session id and user; the agent mints its own Agent Identity token, exchanges it per target at `/agent-api/exchange` and calls the MCP tools at `/agent-api/mcp`, so Cloud Run no longer handles the agent's identity token for that run. Cloud Run then reloads the session and adds the mission bookkeeping (`server/engine/remoteAgent.ts`). The broken-by-default policies keep the in-process path. Other scenarios stay in-process until they are ported.
- Release 2.5 note: the remote onboarding result carries `legacy: false` like the in-process hardened path, so the smoke and mission assertions hold on both.
- Release 2.5 PR C (egress Agent Gateway, `stacks/envs/prod/gcp/agent-platform/` in managed-infrastructure, shared and generic): an Agent-to-Anywhere Agent Gateway in us-central1 governs what the Agent Runtime agent may call. The IAP authorization extension and policy default-deny egress; an access policy per engine (the agent's SPIFFE id contains the engine id) allows registered destinations and the runtime's own Google hosts. Agent Registry holds `/agent-api/mcp`, `/agent-api/exchange` and the Cloud Run origin. Dry-run first, then enforce; binding the engine archives its earlier revisions. Scripted (`apply.sh`, `teardown.sh`) because the google provider has no Agent Gateway, Agent Registry or access-policy resources. Terraform adds `agent_api_enabled`, `agent_runs_remote` and `agent_api_base_url` (all off or empty by default). `/agent-api/*` stays outside the router secret and relies on token checks only.
- Agent API order of checks: the Agent Identity token (exchange) or delegated token (tools) is verified before any session is read or written, and the exchange never serves the legacy shared-token path.
- Terraform defaults hold the live 2.5 settings (engine resource, agent_api_enabled, agent_runs_remote, agent_api_base_url), so a plain apply keeps them; set the flags false to roll back.

## Per-lease evidence buckets (J09 section 9)

For a lease-gated request the lab router forwards `X-Lab-Lease-Id` (random 16 hex, minted by the lease Durable Object; any client value is stripped; never the lease token). On the first evidence write for that lease the runtime creates bucket `afi-ev-<lease id>` (1 day retention, locked, lifecycle delete at day 2, uniform access, public access prevented) and writes every evidence object there as well as to the shared bucket, which stays unlocked at 90 days and is the fallback. Any failure (create, lock, write) or the per-instance daily ceiling (`EVIDENCE_SESSION_DAILY_MAX`, default 200) falls back to the shared bucket only and is counted as `afi.evidence.session_bucket{result=fallback|ceiling}`; the demo fails open. IAM: the runtime SA gets two custom roles (create buckets; get, lock and create objects only in `afi-ev-*`), no delete. A daily workflow (`cleanup-session-evidence.yml`, deployer SA with a name-conditioned cleaner role) deletes empty `afi-ev-*` buckets older than 49 hours. Toggle: Terraform `evidence_session_buckets`. Evidence bucket lock default is now `evidence_retention_locked = false`.
Note: the Terraform default `evidence_retention_locked` is `false` to match the live shared evidence bucket (unlocked, 90 days). Locking is an explicit, irreversible choice.

## Duplicate-request guard

The lab router gives up after 15 s while a cold `/agent/run` can take 20 s or more, so a caller can retry while the first run is still creating records. An identical `/agent/run` or `/approval/decide` request (same session, path and body) that overlaps a running one is refused with `409 REQUEST_IN_PROGRESS` (reason code `REQUEST_IN_PROGRESS`); the guard is per instance and releases when the first run ends.
## ServiceNow fallback visibility

When credentials are configured but a real PDI call fails (for example HTTP 403), records go to the clone, the ledger outcome is `clone_fallback:<reason>` instead of `ok`, and `/status` reports `serviceNow: "pdi-failing"` with `serviceNowLast: { ok, at, reason }`. `npm run smoke` fails on `pdi-failing`.

## ServiceNow PDI keep-alive
A free PDI hibernates when idle and the first call after that cold-starts (tens of seconds), which can trip the router timeout. Cloud Scheduler job `afi-pdi-keepalive` (`infra/terraform/keepalive.tf`, hourly at :07 UTC, no retries) POSTs `/internal/pdi-keepalive` with a Google OIDC token from `sa-afi-pdi-keepalive` (audience `afi-pdi-keepalive`, no IAM roles). The route (`server/keepalive.ts`) verifies that token itself, makes one read-only `GET sc_request?sysparm_limit=1` with the integration user from Secret Manager (never admin), and logs one JSON line `{event:"pdi_keepalive", ok, status, latencyMs, coldStart}`. It returns 200 when the PDI answered with JSON and 502 otherwise. Credentials and bodies are never logged.
- Cloud Logging: `jsonPayload.event="pdi_keepalive"`.
- Grafana (dashboard "Zero Trust Live Observability", PDI panels): the route runs through the standard OTLP request log, so latency and status appear in Loki with path `/internal/pdi-keepalive`.
- Off switch: `pdi_keepalive_enabled = false` and apply.

## Retry guard on the Agent Runtime path

The onboarding retry guard (same user, same policies and revocations, within 120 s, PO still exists) now also covers the run delegated to the agent on Agent Runtime. Before, only the in-process path had it, so a live retry after a 504 created a second vendor and PO. The guard answers `200 OK` with "Already done" and does not call the agent.

## Lab modes (UI only)

The page has a **Guided | Self-drive** switch (remembered in the browser, Guided by default). Guided shows one mission at a time with a "do this next" button that calls the same `/api/agent-federated-identity/*` routes as Self-drive, and resets the session before each mission. Self-drive keeps the split console with compact mission cards whose earned steps stay ticked. Approvals are explicit steps: the agent proposes, a named human decides, and the replay and reuse attacks are refused. A page-level `driver.js` orientation opens once per browser and replays from the Lab Tour button; it has no step inside the Agent Control Plane. No API, policy or trust boundary changed.
- J08 platform decision events: the agent reports, per call, what the egress Agent Gateway decided and which Agent Registry entry (`wb5-exchange`, `wb5-mcp`) the destination matched. The engine turns each report into operational `afi.event/v1` events (`egress.allowed`, `egress.denied` with reason `EGRESS_DENIED`, `registry.resolved`) and the `afi.decisions` counter, so the Grafana dashboards show platform decisions next to Broker and Gateway ones. Reports are advisory (agent-reported, not in the signed ledger); Google's own gateway log stays the record.

Router authentication: Cloud Run and Pages Functions fallback verify signed `X-Lab-Router-Token` JWTs (`ES256`, `https://lab.0trust.dev/.well-known/router-jwks.json`, `exp <= 60s`) via `@c2pig/lab-runtime` (`0.4.4`). The former shared secret is retired and no longer mounted.

Cloud Run holds the first request after idle until `/healthz` passes; the shared Terraform module probes it every second to keep that wait short.
