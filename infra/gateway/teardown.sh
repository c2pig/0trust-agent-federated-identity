#!/usr/bin/env bash
# Remove the egress Agent Gateway setup, in reverse order. Tolerates anything already gone.
#   ENGINE_RESOURCE=projects/<number>/locations/<region>/reasoningEngines/<id> infra/gateway/teardown.sh
# Unbinding the engine is NOT done here: do it first if the engine should keep running without the gateway
# (PATCH spec.deploymentSpec.agentGatewayConfig to {}), which also archives earlier revisions.
set -uo pipefail
cd "$(dirname "$0")"
. ./common.sh
parse_engine
run() { "$@" >/dev/null 2>&1 && echo "deleted: $*" | cut -c1-90 || echo "skip (absent or failed): $(echo "$*" | cut -c1-70)"; }
run gcloud iam policy-bindings delete "$UAP_BIND" --project "$PROJECT" --location=global --quiet
run gcloud iam access-policies delete "$UAP" --project "$PROJECT" --location=global --quiet
run gcloud network-security authz-policies delete "$POL" --location="$REGION" --project "$PROJECT" --quiet
run gcloud service-extensions authz-extensions delete "$EXT" --location="$REGION" --project "$PROJECT" --quiet
run gcloud network-services agent-gateways delete "$GW" --location="$REGION" --project "$PROJECT" --quiet
for r in "$REG_MCP" "$REG_EXCHANGE" "$REG_ORIGIN"; do run gcloud agent-registry services delete "$r" --project "$PROJECT" --location="$REGION" --quiet; done
