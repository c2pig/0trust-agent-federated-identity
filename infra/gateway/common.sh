# Shared names and helpers for the egress Agent Gateway scripts. Sourced, not run. No secrets here or anywhere in this folder.
: "${PROJECT:=zerotrust-dev-c2pig}"
: "${REGION:=us-central1}"
GW=afi-p2p-gw          # egress Agent Gateway (Agent-to-Anywhere)
EXT=afi-p2p-ext        # IAP authorization extension
POL=afi-p2p-pol        # authorization policy attaching the extension to the gateway
REG_MCP=afi-p2p-mcp    # Agent Registry: our MCP endpoint (/agent-api/mcp)
REG_EXCHANGE=afi-p2p-exchange  # Agent Registry: token exchange (/agent-api/exchange)
REG_ORIGIN=afi-p2p-origin      # Agent Registry: the Cloud Run origin

need() { for v in "$@"; do [ -n "${!v:-}" ] || { echo "missing $v" >&2; exit 2; }; done; }

# projects/<number>/locations/<region>/reasoningEngines/<id>  ->  sets PROJECT_NUMBER, ENGINE_ID
parse_engine() {
  need ENGINE_RESOURCE
  case "$ENGINE_RESOURCE" in
    projects/*/locations/*/reasoningEngines/*) ;;
    *) echo "ENGINE_RESOURCE must look like projects/<number>/locations/<region>/reasoningEngines/<id>" >&2; exit 2 ;;
  esac
  PROJECT_NUMBER=$(echo "$ENGINE_RESOURCE" | cut -d/ -f2)
  ENGINE_ID=${ENGINE_RESOURCE##*/}
  UAP="afi-p2p-uap-$ENGINE_ID"
  UAP_BIND="afi-p2p-uap-bind-$ENGINE_ID"
}
