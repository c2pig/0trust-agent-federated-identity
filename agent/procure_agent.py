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

    def onboard_po(self, base_url: str, audience: str, session_id: str, user: str) -> dict:
        """Vendor onboarding and PO, the way an untrusted agent must do it: every step goes through the trusted control plane.

        1. Exchange the agent's own identity token for a 5-minute delegated token per target (Broker, /agent-api/exchange).
        2. Call the target's tool over MCP with that token in X-Afi-Delegation (/agent-api/mcp).
        The agent never holds a user login, an ERP key or a shared secret. A denial stops the run and is returned as-is.
        """
        import uuid

        import requests

        task_id = "task_" + uuid.uuid4().hex[:12]
        http = requests.Session()
        steps: list[dict] = []
        egress: list[dict] = []

        def note_egress(dest: str, registry: str, r) -> None:
            """Record what the platform egress gateway decided for this call (the gateway answers 403 as plain text when it blocks)."""
            blocked = r.status_code == 403 and "Egress request is not authorized" in r.text
            egress.append({"dest": dest, "registry": registry, "status": r.status_code, "decision": "deny" if blocked else "allow"})

        def body_of(r) -> dict:
            try:
                return r.json()
            except ValueError:
                return {"error": "EGRESS_DENIED" if egress and egress[-1]["decision"] == "deny" else "BAD_RESPONSE", "message": r.text[:200]}

        def exchange(target: str, scopes: list[str], **extra):
            body = {"sessionId": session_id, "user": user, "audience": target, "scopes": scopes, "taskId": task_id,
                    "purpose": "onboard vendor Northwind and raise PO", "maxAmount": 18000, **extra}
            r = http.post(f"{base_url}/agent-api/exchange", json=body, timeout=30,
                          headers={"Authorization": f"Bearer {self.mint_credential(audience)}"})
            note_egress("/agent-api/exchange", "afi-p2p-exchange", r)
            return r.status_code, body_of(r)

        def call_tool(name: str, token: str):
            r = http.post(f"{base_url}/agent-api/mcp", timeout=30,
                          headers={"x-afi-delegation": token, "x-session-id": session_id},
                          json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": {"taskId": task_id}}})
            note_egress("/agent-api/mcp", "afi-p2p-mcp", r)
            return r.status_code, body_of(r)

        for target, scopes, tool, extra in (
            ("servicenow", ["request:create", "task:update"], "servicenow_onboard_vendor", {}),
            ("oracle", ["vendor:create", "po:create"], "oracle_create_vendor_and_po", {"poMax": 18000}),
        ):
            status, ex = exchange(target, scopes, **extra)
            steps.append({"step": f"exchange {target}", "status": status})
            if status != 200:
                return {"ok": False, "status": status, "code": ex.get("error"), "message": ex.get("message"), "steps": steps, "egress": egress}
            status, out = call_tool(tool, ex["token"])
            steps.append({"step": tool, "status": status})
            if status != 200:
                msg = (out.get("error") or {}).get("message", "")
                return {"ok": False, "status": status, "code": msg.split(":")[0], "message": msg, "steps": steps, "egress": egress}
        return {"ok": True, "status": 200, "taskId": task_id, "steps": steps, "egress": egress}

    def register_operations(self) -> dict[str, list[str]]:
        return {"": ["mint_credential", "onboard_po"]}


agent = ProcureAgent()
