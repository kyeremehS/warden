from typing import Any

from pg8000.native import Connection

from .. import db
from .triage import triage

RESULT_FIELDS = (
    "severity",
    "hypothesis",
    "evidence_event_ids",
    "recommended_action",
)


def _load_timeline(conn: Connection, incident_id: str) -> list[dict[str, Any]]:
    rows = db.run_dict(
        conn,
        "SELECT kind, body, at FROM incident_timeline WHERE incident_id = :iid ORDER BY id",
        iid=incident_id,
    )
    return [
        {
            "kind": row["kind"],
            "body": db.json_value(row["body"]),
            "at": row["at"],
        }
        for row in rows
    ]


def _decision_pairs(
    timeline: list[dict[str, Any]],
) -> list[tuple[dict[str, Any] | None, dict[str, Any]]]:
    pairs: list[tuple[dict[str, Any] | None, dict[str, Any]]] = []
    start: dict[str, Any] | None = None
    for entry in timeline:
        body = entry["body"]
        if not isinstance(body, dict):
            continue
        if entry["kind"] == "triage.start":
            start = body
        elif entry["kind"] == "triage.decision":
            if body.get("open_incident"):
                pairs.append((start, body))
            start = None
    return pairs


def _resolve_inputs(
    conn: Connection,
    start: dict[str, Any] | None,
    linked: list[dict[str, Any]],
) -> tuple[
    dict[str, Any] | None,
    list[dict[str, Any]],
    str | None,
    list[str],
]:
    issues: list[str] = []
    if start is None:
        if not linked:
            return None, [], None, ["no evidence events available"]
        return linked[0], linked[1:], None, issues

    input_hash = start.get("input_sha256")
    if not isinstance(input_hash, str):
        input_hash = None

    stored_inputs = start.get("inputs")
    if isinstance(stored_inputs, list) and stored_inputs:
        if not all(
            isinstance(event, dict) and event.get("id") is not None
            for event in stored_inputs
        ):
            issues.append("triage.start inputs are malformed")
            return None, [], input_hash, issues
        if input_hash is None:
            issues.append("triage.start input hash is missing")
        elif db.hash_json(stored_inputs) != input_hash:
            issues.append("triage.start input hash mismatch")

        computed_ids = [str(event["id"]) for event in stored_inputs]
        if start.get("input_event_ids") != computed_ids:
            issues.append(
                "triage.start input_event_ids do not match stored inputs"
            )
        if (
            start.get("event_id") is not None
            and str(start["event_id"]) != computed_ids[0]
        ):
            issues.append("triage.start event_id does not match first input")
        if (
            start.get("related_count") is not None
            and start.get("related_count") != len(stored_inputs) - 1
        ):
            issues.append(
                "triage.start related_count does not match stored inputs"
            )
        return stored_inputs[0], stored_inputs[1:], input_hash, issues

    if isinstance(stored_inputs, list) and not stored_inputs:
        issues.append("triage.start inputs are empty")

    trigger: dict[str, Any] | None = None
    if start.get("event_id") is not None:
        trigger = next(
            (
                event
                for event in linked
                if str(event["id"]) == str(start["event_id"])
            ),
            None,
        )
        if trigger is None:
            issues.append("triage.start event_id is not a linked event")
    if trigger is None and linked:
        trigger = linked[0]
    if trigger is None:
        issues.append("no evidence events available for triage.start")
        return None, [], input_hash, issues

    correlation = start.get("correlation")
    window_minutes = (
        correlation.get("window_minutes")
        if isinstance(correlation, dict)
        else None
    )
    limit = (
        correlation.get("limit") if isinstance(correlation, dict) else None
    )
    if isinstance(window_minutes, int) and isinstance(limit, int):
        related = db.fetch_related_events(
            conn, trigger, window_minutes=window_minutes, limit=limit
        )
    else:
        related = [
            event
            for event in linked
            if str(event["id"]) != str(trigger["id"])
        ]
    inputs = [trigger, *related]
    if input_hash is not None and db.hash_json(inputs) != input_hash:
        issues.append(
            "reconstructed inputs do not match triage.start input hash"
        )
    return trigger, related, input_hash, issues


def _recorded_result(
    decision: dict[str, Any], issues: list[str]
) -> dict[str, Any] | None:
    if "result" in decision or "result_sha256" in decision:
        result = decision.get("result")
        if not isinstance(result, dict):
            issues.append("triage.decision result is missing or malformed")
            return None
        expected_hash = decision.get("result_sha256")
        if (
            not isinstance(expected_hash, str)
            or expected_hash != db.hash_json(result)
        ):
            issues.append("triage.decision result hash mismatch")
        return result

    if "severity" in decision:
        return {field: decision.get(field) for field in RESULT_FIELDS}
    issues.append("triage.decision has no result")
    return None


def _results_match(
    replayed: dict[str, Any] | None,
    recorded: dict[str, Any] | None,
) -> bool:
    if replayed is None or not isinstance(recorded, dict):
        return False
    return (
        replayed.get("severity") == recorded.get("severity")
        and replayed.get("hypothesis") == recorded.get("hypothesis")
        and {
            str(event_id)
            for event_id in replayed.get("evidence_event_ids", [])
        }
        == {
            str(event_id)
            for event_id in recorded.get("evidence_event_ids", [])
        }
        and replayed.get("recommended_action")
        == recorded.get("recommended_action")
    )


def replay_incident(conn: Connection, incident_id: str) -> dict[str, Any]:
    """Replays an incident from its stored trace.

    Re-runs the deterministic triage rules over each recorded triage input
    snapshot and verifies the stored hashes and recorded decision result.
    Deterministic rules make replay exact: a difference or failed hash check
    means the recorded decision was made under different inputs, the trace is
    incomplete, or stored data was modified after the decision.

    Incident updates can append several triage.start/triage.decision pairs to
    the same timeline; every recorded decision is replayed and the final
    incident severity/hypothesis must match the latest decision.

    Returns a report; does not modify the incident.
    """
    incident_rows = db.run_dict(
        conn, "SELECT * FROM incidents WHERE id = :iid", iid=incident_id
    )
    if not incident_rows:
        raise ValueError(f"incident {incident_id} not found")
    incident = incident_rows[0]

    timeline = _load_timeline(conn, incident_id)
    kinds = [entry["kind"] for entry in timeline]

    linked = db.run_dict(
        conn,
        """
        SELECT e.id, e.customer_id, e.source, e.source_event_id,
               e.occurred_at, e.payload
        FROM incident_events ie JOIN events e ON e.id = ie.event_id
        WHERE ie.incident_id = :iid
        ORDER BY e.occurred_at ASC, e.id ASC
        """,
        iid=incident_id,
    )
    if not linked:
        return {
            "incident_id": incident_id,
            "replayed": False,
            "reason": "no linked events: replay requires the evidence to be stored",
            "timeline_kinds": kinds,
        }

    pairs = _decision_pairs(timeline)
    if not pairs:
        return {
            "incident_id": incident_id,
            "replayed": False,
            "reason": "trace has no triage.decision entry with open_incident",
            "timeline_kinds": kinds,
        }

    decision_reports: list[dict[str, Any]] = []
    all_match = True
    for start, decision in pairs:
        issues: list[str] = []
        if start is None:
            issues.append("triage.decision has no preceding triage.start")
        elif decision.get("input_sha256") != start.get("input_sha256"):
            if (
                decision.get("input_sha256") is not None
                or start.get("input_sha256") is not None
            ):
                issues.append(
                    "triage.decision input hash does not match triage.start"
                )

        recorded_result = _recorded_result(decision, issues)
        trigger, related, _, input_issues = _resolve_inputs(
            conn, start, linked
        )
        issues.extend(input_issues)

        replayed = (
            triage(trigger, related) if trigger is not None else None
        )
        replay_result = replayed.to_dict() if replayed else None
        result_matches = _results_match(replay_result, recorded_result)
        if not result_matches:
            issues.append("replayed result does not match recorded decision")
        matches = result_matches and not issues
        all_match = all_match and matches
        decision_reports.append(
            {
                "matches": matches,
                "issues": issues,
                "recorded": recorded_result,
                "replay": replay_result,
            }
        )

    latest = decision_reports[-1]
    latest_recorded = latest["recorded"]
    latest_replay = latest["replay"]
    incident_matches = isinstance(latest_recorded, dict) and (
        incident.get("severity") == latest_recorded.get("severity")
        and incident.get("hypothesis")
        == latest_recorded.get("hypothesis")
    )
    if not incident_matches:
        latest["issues"].append(
            "incident severity/hypothesis does not match latest decision"
        )
        latest["matches"] = False
        all_match = False

    recorded_summary = {
        field: (
            latest_recorded.get(field)
            if isinstance(latest_recorded, dict)
            else None
        )
        for field in RESULT_FIELDS
    }
    return {
        "incident_id": incident_id,
        "replayed": True,
        "matches": all_match,
        "recorded": recorded_summary,
        "replay": latest_replay,
        "decisions": decision_reports,
        "incident_matches": incident_matches,
        "timeline_kinds": kinds,
    }
