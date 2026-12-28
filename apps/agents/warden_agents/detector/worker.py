import json
import os
import time
import uuid
from typing import Any

from pg8000.native import Connection

from .. import db
from .policy import HttpPolicyClient, PolicyClient
from .tools import claude_triage
from .triage import RULESET_VERSION, triage

CONSUMER = f"detector:{os.getpid()}:{uuid.uuid4().hex}"
CORRELATION_WINDOW_MINUTES = 15
CORRELATION_LIMIT = 50
CLAIM_VISIBILITY_TIMEOUT_SECONDS = 300


def parse_model_result(
    answer: str, valid_event_ids: set[str]
) -> dict[str, Any] | None:
    data = json.loads(answer)
    if not isinstance(data, dict):
        raise ValueError("model answer must be a JSON object")
    open_incident = data.get("open_incident")
    if type(open_incident) is not bool:
        raise ValueError("open_incident must be a boolean")
    if not open_incident:
        return None

    severity = data.get("severity")
    if type(severity) is not int or not 0 <= severity <= 10:
        raise ValueError("severity must be an integer from 0 to 10")
    hypothesis = data.get("hypothesis")
    if not isinstance(hypothesis, str) or not hypothesis.strip():
        raise ValueError("hypothesis must be a non-empty string")
    evidence_event_ids = data.get("evidence_event_ids")
    if (
        not isinstance(evidence_event_ids, list)
        or not evidence_event_ids
        or not all(
            isinstance(event_id, str) and event_id
            for event_id in evidence_event_ids
        )
    ):
        raise ValueError("evidence_event_ids must be a non-empty string array")
    if len(set(evidence_event_ids)) != len(evidence_event_ids):
        raise ValueError("evidence_event_ids must not contain duplicates")
    unknown_ids = set(evidence_event_ids) - valid_event_ids
    if unknown_ids:
        raise ValueError(f"model cited unknown event IDs: {sorted(unknown_ids)}")
    recommended_action = data.get("recommended_action", "investigate")
    if not isinstance(recommended_action, str) or not recommended_action.strip():
        raise ValueError("recommended_action must be a non-empty string")

    return {
        "severity": severity,
        "hypothesis": hypothesis,
        "evidence_event_ids": evidence_event_ids,
        "recommended_action": recommended_action,
    }


def process_job(
    conn: Connection,
    job: dict[str, Any],
    policy: PolicyClient,
    force_rules: bool = False,
) -> str:
    if job.get("type", "triage_event") != "triage_event":
        raise ValueError(f"unsupported job type: {job.get('type')}")
    payload = job["payload"]
    event_id = payload["eventId"]
    event = db.fetch_event(conn, event_id)
    if event is None:
        raise ValueError(f"event {event_id} not found")
    if payload.get("customerId") and payload["customerId"] != str(
        event["customer_id"]
    ):
        raise ValueError("job customer does not match the event customer")

    related = db.fetch_related_events(
        conn,
        event,
        window_minutes=CORRELATION_WINDOW_MINUTES,
        limit=CORRELATION_LIMIT,
    )
    inputs = [event, *related]
    input_event_ids = [str(item["id"]) for item in inputs]
    input_sha256 = db.hash_json(inputs)
    mode = (
        "rules"
        if force_rules or not os.environ.get("ANTHROPIC_API_KEY")
        else "claude"
    )
    timeline: list[tuple[str, dict[str, Any]]] = [
        (
            "triage.start",
            {
                "event_id": str(event_id),
                "mode": mode,
                "ruleset_version": RULESET_VERSION,
                "related_count": len(related),
                "correlation": {
                    "window_minutes": CORRELATION_WINDOW_MINUTES,
                    "limit": CORRELATION_LIMIT,
                },
                "input_event_ids": input_event_ids,
                "input_sha256": input_sha256,
                "inputs": inputs,
            },
        )
    ]

    result_dict: dict[str, Any] | None
    decision_mode = "rules"
    if mode == "claude":
        outcome = claude_triage(
            conn, policy, os.environ["ANTHROPIC_API_KEY"], event, related
        )
        answer = outcome.get("answer", "")
        timeline.append(
            (
                "triage.model",
                {
                    "spans": outcome["trace"],
                    "answer": answer,
                    "answer_sha256": db.hash_json(answer),
                },
            )
        )
        try:
            result_dict = parse_model_result(answer, set(input_event_ids))
            decision_mode = "claude"
        except (TypeError, ValueError) as exc:
            fallback = triage(event, related)
            result_dict = fallback.to_dict() if fallback else None
            timeline.append(
                (
                    "triage.fallback",
                    {"reason": str(exc), "ruleset_version": RULESET_VERSION},
                )
            )
    else:
        result = triage(event, related)
        result_dict = result.to_dict() if result else None

    if result_dict is None:
        return "no_incident"

    timeline.append(
        (
            "triage.decision",
            {
                "open_incident": True,
                "mode": decision_mode,
                "input_sha256": input_sha256,
                "result": result_dict,
                "result_sha256": db.hash_json(result_dict),
            },
        )
    )
    incident = db.create_incident(
        conn,
        customer_id=str(event["customer_id"]),
        severity=result_dict["severity"],
        hypothesis=result_dict["hypothesis"],
        event_ids=result_dict["evidence_event_ids"],
        timeline_entries=timeline,
    )
    return f"incident:{incident['id']}"


def run_once(
    conn: Connection,
    policy: PolicyClient | None = None,
    batch_size: int = 10,
    force_rules: bool = False,
    consumer: str | None = None,
) -> int:
    consumer = consumer or CONSUMER
    policy = policy or HttpPolicyClient()
    with db.transaction(conn):
        db.reclaim_stale_jobs(conn, CLAIM_VISIBILITY_TIMEOUT_SECONDS)
        jobs = db.claim_jobs(
            conn,
            "triage",
            consumer,
            batch_size,
            job_type="triage_event",
        )
    processed = 0
    for job in jobs:
        try:
            with db.transaction(conn):
                process_job(conn, job, policy, force_rules=force_rules)
                if not db.complete_job(conn, job["id"], consumer=consumer):
                    raise RuntimeError(f"job claim lost: {job['id']}")
        except Exception as exc:
            with db.transaction(conn):
                db.fail_job(
                    conn,
                    job["id"],
                    str(exc),
                    consumer=consumer,
                )
        processed += 1
    return processed


def main() -> None:
    with db.connect() as conn:
        while True:
            processed = run_once(conn)
            if processed == 0:
                time.sleep(2)


if __name__ == "__main__":
    main()
