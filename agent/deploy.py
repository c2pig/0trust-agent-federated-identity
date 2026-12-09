"""Deploy (or redeploy) the procure agent to Vertex AI Agent Runtime with Agent Identity, scaled to zero.

Run on a machine with Application Default Credentials (KB's Mac), not in CI:
    python3 -m venv .venv && . .venv/bin/activate && pip install -r agent/requirements.txt
    python3 agent/deploy.py --project zerotrust-dev-c2pig --region us-central1

Prints the engine resource name and its effective identity (SPIFFE id). Put the resource in infra tfvars as
agent_engine_resource, then apply. The SPIFFE id changes on every redeploy because the engine id changes.
"""
import argparse
import os

import vertexai
from vertexai import types


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", required=True)
    ap.add_argument("--region", default="us-central1")
    ap.add_argument("--update", help="existing engine resource name to update in place instead of creating a new one")
    args = ap.parse_args()

    client = vertexai.Client(project=args.project, location=args.region, http_options={"api_version": "v1beta1"})
    config = {
        "display_name": "afi-procure-agent",
        "description": "Workbench 5 procure agent. Holds no secrets; authenticates with its Agent Identity.",
        "identity_type": types.IdentityType.AGENT_IDENTITY,
        "min_instances": 0,  # scale to zero: about $1-3 a month. One always-on instance would be about $70.
        "max_instances": 2,
        # Source deployment: no staging bucket and no pickling of the local Python's objects.
        "source_packages": ["procure_agent.py", "requirements.txt"],
        "entrypoint_module": "procure_agent",
        "entrypoint_object": "agent",
        "requirements_file": "requirements.txt",
        "python_version": "3.12",
        "class_methods": [{
            "name": "mint_credential",
            "api_mode": "",
            "parameters": {"type": "object", "properties": {"audience": {"type": "string"}}, "required": ["audience"]},
        }, {
            "name": "onboard_po",
            "api_mode": "",
            "parameters": {"type": "object", "properties": {"base_url": {"type": "string"}, "audience": {"type": "string"},
                                                           "session_id": {"type": "string"}, "user": {"type": "string"}},
                           "required": ["base_url", "audience", "session_id", "user"]},
        }],
    }
    os.chdir(os.path.dirname(os.path.abspath(__file__)))  # source_packages paths are relative to the working directory
    remote = client.agent_engines.update(name=args.update, config=config) if args.update else client.agent_engines.create(config=config)
    name = remote.api_resource.name
    print("engine_resource =", name)
    print("effective_identity =", getattr(remote.api_resource.spec, "effective_identity", None))


if __name__ == "__main__":
    main()
