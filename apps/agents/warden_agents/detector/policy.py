import os
from typing import Any, Protocol

import httpx


class PolicyClient(Protocol):
    def check(
        self, agent: str, tool: str, args: dict[str, Any], customer_id: str,
        incident_id: str | None = None, asset_id: str | None = None,
    ) -> dict[str, Any]: ...


class HttpPolicyClient:
    """Calls the deterministic TS policy engine via the web API. The engine,
    not the model, decides every tool call."""

    def __init__(self, base_url: str | None = None, client: httpx.Client | None = None):
        self.base_url = base_url or os.environ.get(
            "POLICY_API_URL", "http://localhost:3000"
        )
        self.client = client or httpx.Client(timeout=10)
        self.token = os.environ.get("POLICY_API_TOKEN")

    def check(
        self, agent: str, tool: str, args: dict[str, Any], customer_id: str,
        incident_id: str | None = None, asset_id: str | None = None,
    ) -> dict[str, Any]:
        headers = (
            {"Authorization": f"Bearer {self.token}"} if self.token else {}
        )
        response = self.client.post(
            f"{self.base_url}/api/policy/evaluate",
            json={
                "customerId": customer_id,
                "agent": agent,
                "tool": tool,
                "args": args,
                "incidentId": incident_id,
                "assetId": asset_id,
            },
            headers=headers,
        )
        response.raise_for_status()
        return response.json()["verdict"]


class RecordingPolicyClient:
    """Test double: allows T0 read-only tools, denies everything else,
    records every call."""

    READ_ONLY_TOOLS = {
        "query_logs", "lookup_asset", "check_reputation", "fetch_related_events",
    }

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def check(
        self, agent: str, tool: str, args: dict[str, Any], customer_id: str,
        incident_id: str | None = None, asset_id: str | None = None,
    ) -> dict[str, Any]:
        self.calls.append({"agent": agent, "tool": tool, "args": args})
        if tool in self.READ_ONLY_TOOLS:
            return {"decision": "allow", "reason": "read-only", "tier": 0}
        return {"decision": "deny", "reason": "detector may only use read-only tools", "tier": -1}
