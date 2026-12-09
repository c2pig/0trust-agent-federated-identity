#!/usr/bin/env bash
# Egress Agent Gateway for the Workbench 5 agent. Idempotent: safe to re-run. Run it with gcloud logged in as a project owner.
#
#   ENGINE_RESOURCE=projects/<number>/locations/us-central1/reasoningEngines/<id> \
#   BASE_URL=https://<cloud run run.app host> \
#   infra/gateway/apply.sh [--enforce] [--bind]
#
# Default is DRY_RUN: the gateway logs egress decisions but blocks nothing. Re-run with --enforce once calls work.
# --bind attaches the engine to the gateway. That PERMANENTLY archives the engine's earlier revisions, so it is never implicit.
# The agent's SPIFFE id contains the engine id, so a redeployed or new engine needs this script run again with its resource name.
set -euo pipefail
cd "$(dirname "$0")"
. ./common.sh
ENFORCE=0; BIND=0
for a in "$@"; do case "$a" in --enforce) ENFORCE=1 ;; --bind) BIND=1 ;; *) echo "unknown flag $a" >&2; exit 2 ;; esac; done
need BASE_URL; parse_engine
BASE_URL=${BASE_URL%/}
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT

echo "== APIs"
gcloud services enable compute.googleapis.com networksecurity.googleapis.com networkservices.googleapis.com iam.googleapis.com \
  iap.googleapis.com agentregistry.googleapis.com aiplatform.googleapis.com --project "$PROJECT"

echo "== gateway $GW"
cat > "$WORK/gw.yaml" <<EOF
name: $GW
protocols:
  - MCP
googleManaged:
  governedAccessPath: AGENT_TO_ANYWHERE
registries:
  - //agentregistry.googleapis.com/projects/$PROJECT/locations/$REGION
EOF
gcloud network-services agent-gateways import "$GW" --source="$WORK/gw.yaml" --location="$REGION" --project "$PROJECT" --quiet >/dev/null

echo "== IAP authorization extension $EXT ($([ $ENFORCE = 1 ] && echo ENFORCE || echo DRY_RUN))"
{
  echo "name: $EXT"; echo "service: iap.googleapis.com"; echo "failOpen: false"; echo "timeout: 1s"
  echo "metadata:"; echo '  iapPolicyVersion: "V2"'
  [ $ENFORCE = 1 ] || echo '  iamEnforcementMode: "DRY_RUN"'
} > "$WORK/ext.yaml"
gcloud beta service-extensions authz-extensions import "$EXT" --source="$WORK/ext.yaml" --location="$REGION" --project "$PROJECT" --quiet >/dev/null

echo "== authorization policy $POL"
cat > "$WORK/pol.yaml" <<EOF
name: $POL
target:
  resources:
    - "projects/$PROJECT/locations/$REGION/agentGateways/$GW"
policyProfile: REQUEST_AUTHZ
action: CUSTOM
customProvider:
  authzExtension:
    resources:
      - "projects/$PROJECT/locations/$REGION/authzExtensions/$EXT"
EOF
gcloud network-security authz-policies import "$POL" --source="$WORK/pol.yaml" --location="$REGION" --project "$PROJECT" --quiet >/dev/null

echo "== Agent Registry entries (only registered destinations are reachable)"
reg_exists() { gcloud agent-registry services describe "$1" --project "$PROJECT" --location "$REGION" >/dev/null 2>&1; }
reg_exists "$REG_MCP" || gcloud agent-registry services create "$REG_MCP" --project "$PROJECT" --location "$REGION" --display-name="$REG_MCP" \
  --mcp-server-spec-type=tool-spec --mcp-server-spec-content=toolspec.json --interfaces=url="$BASE_URL/agent-api/mcp",protocolBinding=jsonrpc --quiet
reg_exists "$REG_EXCHANGE" || gcloud agent-registry services create "$REG_EXCHANGE" --project "$PROJECT" --location "$REGION" --display-name="$REG_EXCHANGE" \
  --endpoint-spec-type=no-spec --interfaces=url="$BASE_URL/agent-api/exchange",protocolBinding=http-json --quiet
reg_exists "$REG_ORIGIN" || gcloud agent-registry services create "$REG_ORIGIN" --project "$PROJECT" --location "$REGION" --display-name="$REG_ORIGIN" \
  --endpoint-spec-type=no-spec --interfaces=url="$BASE_URL",protocolBinding=http-json --quiet

echo "== access policy $UAP (this agent only: registered destinations + the runtime's own Google hosts)"
ENGINE_PRINCIPAL="principal://agents.global.proj-$PROJECT_NUMBER.system.id.goog/resources/aiplatform/projects/$PROJECT_NUMBER/locations/$REGION/reasoningEngines/$ENGINE_ID"
REGION="$REGION" PRINCIPAL="$ENGINE_PRINCIPAL" python3 - > "$WORK/rules.json" <<'PY'
import json, os
region, pr = os.environ["REGION"], os.environ["PRINCIPAL"]
hosts = []
for h in ["agentregistry", "logging", "telemetry", "cloudtrace", "monitoring", "secretmanager", "cloudresourcemanager", "iamcredentials", "aiplatform"]:
    hosts += [f"{h}.googleapis.com", f"{h}.mtls.googleapis.com"]
hosts += [f"{region}-aiplatform.googleapis.com", f"{region}-aiplatform.mtls.googleapis.com", f"aiplatform.{region}.rep.googleapis.com"]
perm = {"permissions": ["iap.googleapis.com/resources.egressViaIAP"]}
def rule(desc, expr):
    return {"description": desc, "effect": "ALLOW", "principals": [pr], "operation": perm, "conditions": {"iap.googleapis.com": {"expression": expr}}}
rules = [rule("Registered destinations", "destination.is_registered == true")]
for i in range(0, len(hosts), 10):  # a condition list holds at most 10 values
    quoted = ", ".join("'%s'" % h for h in hosts[i:i + 10])
    rules.append(rule("Runtime essential hosts %d" % (i // 10 + 1), "(destination.is_registered == false) && (destination.unregistered.host in [%s])" % quoted))
print(json.dumps(rules))
PY
gcloud iam access-policies describe "$UAP" --project "$PROJECT" --location=global >/dev/null 2>&1 || \
  gcloud iam access-policies create "$UAP" --project "$PROJECT" --location=global --display-name="Workbench 5 agent egress ($ENGINE_ID)" --details-rules="$WORK/rules.json" --quiet
gcloud iam policy-bindings describe "$UAP_BIND" --project "$PROJECT" --location=global >/dev/null 2>&1 || \
  gcloud iam policy-bindings create "$UAP_BIND" --project "$PROJECT" --location=global --policy-kind=ACCESS \
    --target-resource="//cloudresourcemanager.googleapis.com/projects/$PROJECT" --policy="projects/$PROJECT/locations/global/accessPolicies/$UAP" --quiet

if [ $BIND = 1 ]; then
  echo "== binding $ENGINE_RESOURCE to $GW (archives the engine's earlier revisions)"
  TOKEN=$(gcloud auth print-access-token)
  CUR=$(curl -s -H "Authorization: Bearer $TOKEN" "https://$REGION-aiplatform.googleapis.com/v1/$ENGINE_RESOURCE" | python3 -c 'import json,sys;print(json.dumps(json.load(sys.stdin).get("spec",{}).get("deploymentSpec",{}).get("agentGatewayConfig")))')
  if echo "$CUR" | grep -q "$GW"; then echo "already bound"; else
    curl -sf -X PATCH -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json; charset=utf-8" \
      -d "{\"spec\":{\"deploymentSpec\":{\"agentGatewayConfig\":{\"agentToAnywhereConfig\":{\"agentGateway\":\"projects/$PROJECT/locations/$REGION/agentGateways/$GW\"}}}}}" \
      "https://$REGION-aiplatform.googleapis.com/v1/$ENGINE_RESOURCE?updateMask=spec.deploymentSpec.agentGatewayConfig" >/dev/null
    echo "bind requested; redeploy the engine afterwards (python3 agent/deploy.py --update ...) so the runtime picks up the gateway root certificate"
  fi
fi
echo "done: mode=$([ $ENFORCE = 1 ] && echo enforce || echo dry-run). Enforcement takes about a minute to start after switching."
