from dataclasses import dataclass, field
from typing import Any


@dataclass
class TriageResult:
    severity: int
    hypothesis: str
    evidence_event_ids: list[str] = field(default_factory=list)
    recommended_action: str = "investigate"

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity,
            "hypothesis": self.hypothesis,
            "evidence_event_ids": self.evidence_event_ids,
            "recommended_action": self.recommended_action,
        }


def _is_failure(event: dict[str, Any]) -> bool:
    outcome = str((event.get("payload") or {}).get("outcome", "")).upper()
    return outcome in ("FAILURE", "FAILED", "DENIED")


def _is_login(event: dict[str, Any]) -> bool:
    action = str((event.get("payload") or {}).get("action", "")).lower()
    return "login" in action or "signin" in action or "session.start" in action


def _source_ip(event: dict[str, Any]) -> str | None:
    return (event.get("payload") or {}).get("sourceIp")


def _actor(event: dict[str, Any]) -> str | None:
    return (event.get("payload") or {}).get("actor")


CREDENTIAL_STUFFING_THRESHOLD = 3
RULESET_VERSION = 1


def triage(event: dict[str, Any], related: list[dict[str, Any]]) -> TriageResult | None:
    """Deterministic triage rules over the triggering event plus its related
    events inside the correlation window. Returns None when no incident
    should be opened."""
    candidates = [event, *related]
    failures = [e for e in candidates if _is_login(e) and _is_failure(e)]

    ip = _source_ip(event)
    if ip:
        failures_from_ip = [e for e in failures if _source_ip(e) == ip]
        if len(failures_from_ip) >= CREDENTIAL_STUFFING_THRESHOLD:
            return TriageResult(
                severity=7,
                hypothesis=(
                    f"Credential stuffing: {len(failures_from_ip)} failed logins "
                    f"from {ip} within the correlation window"
                ),
                evidence_event_ids=[e["id"] for e in failures_from_ip],
                recommended_action="block_ip",
            )

    actor = _actor(event)
    if actor:
        failures_for_actor = [e for e in failures if _actor(e) == actor]
        distinct_ips = {_source_ip(e) for e in failures_for_actor if _source_ip(e)}
        if len(distinct_ips) >= 2 and len(failures_for_actor) >= CREDENTIAL_STUFFING_THRESHOLD:
            return TriageResult(
                severity=6,
                hypothesis=(
                    f"Password spraying against {actor} from {len(distinct_ips)} "
                    f"distinct IPs ({len(failures_for_actor)} failures)"
                ),
                evidence_event_ids=[e["id"] for e in failures_for_actor],
                recommended_action="add_monitoring",
            )

    return None
