"""Procure agent for Workbench 5, hosted on Vertex AI Agent Runtime (Agent Engine) with Agent Identity.

The agent holds no secrets. Its only credential is its Agent Identity (a SPIFFE id issued by the platform). For each Broker
token exchange it mints a fresh OIDC ID token (audience = the Broker URL) and returns it. The Broker verifies that token against
the trust domain's public JWKS and never sees a service account key or a shared secret.
"""
from __future__ import annotations


class ProcureAgent:
    def mint_credential(self, audience: str) -> str:
        """Return a fresh Agent Identity ID token for `audience` (the Broker URL)."""
        from google.auth.transport.requests import Request
        from google.oauth2 import id_token

        creds = id_token.fetch_id_token_credentials(audience=audience)
        creds.refresh(Request())
        return creds.token

    def register_operations(self) -> dict[str, list[str]]:
        return {"": ["mint_credential"]}


agent = ProcureAgent()
