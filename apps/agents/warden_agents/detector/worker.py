import json
import os
import time
from typing import Any

from pg8000.native import Connection

from .. import db
from .policy import HttpPolicyClient, PolicyClient
from .tools import claude_triage
from .triage import triage

CONSUMER = "detector"


def process_job(
    conn: Connection,
    job: dict[str, Any],
    policy: PolicyClient,
    force_rules: bool = False,
) -> str:
    """Triages one event. Returns 'incident:<id>' or 'no_incident'.
    All tool calls pass the policy client; deterministic rules are used when
    no Anthropic API key is configured (degraded mode)."""
    payload = job["payload"]
    event_id = payload["eventId"]
    event = db.fetch_event(conn, event_id)
    if event is None:
        raise ValueError(f"event {event_id} not found")

    related = db.fetch_related_events(conn, event)
    mode = "rules" if force_rules or not os.environ.get("ANTHROPIC_API_KEY") else "claude"
    timeline: list[tuple[str, dict[str, Any]]] = [
        (
            "triage.start",
            {"event_id": event_id, "related_count": len(related), "mode": mode},
        )
    ]

    result: dict[str, Any] | None
    if mode == "claude":
        outcome = claude_triage(
            conn, policy, os.environ["ANTHROPIC_API_KEY"], event, related
        )
        timeline.append(("triage.model", {"trace": outcome["trace"]}))
        try:
            result = json.loads(outcome["answer"])
        except (json.JSONDecodeError, TypeError):
            result = triage(event, related)
            timeline.append(
                ("triage.fallback", {"reason": "model answer was not valid JSON"})
            )
    else:
        result = triage(event, related)

    if result is None:
        return "no_incident"

    result_dict = result.to_dict() if hasattr(result, "to_dict") else result
    incident = db.create_incident(
        conn,
        customer_id=event["customer_id"],
        severity=int(result_dict["severity"]),
        hypothesis=result_dict["hypothesis"],
        event_ids=result_dict["evidence_event_ids"] or [event_id],
        timeline_entries=timeline
        + [("triage.decision", {"open_incident": True, **result_dict})],
    )
    return f"incident:{incident['id']}"


def run_once(
    conn: Connection,
    policy: PolicyClient | None = None,
    batch_size: int = 10,
    force_rules: bool = False,
) -> int:
    policy = policy or HttpPolicyClient()
    jobs = db.claim_jobs(conn, "triage", CONSUMER, batch_size)
    processed = 0
    for job in jobs:
        try:
            process_job(conn, job, policy, force_rules=force_rules)
            db.complete_job(conn, job["id"])
            conn.run("COMMIT")
        except Exception as exc:
            conn.run("ROLLBACK")
            db.fail_job(conn, job["id"], str(exc))
            conn.run("COMMIT")
        processed += 1
    return processed


def main() -> None:
    """Worker loop: claims triage jobs until stopped."""
    with db.connect() as conn:
        while True:
            processed = run_once(conn)
            if processed == 0:
                time.sleep(2)


if __name__ == "__main__":
    main()
