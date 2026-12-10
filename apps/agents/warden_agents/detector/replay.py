import json
from typing import Any

from pg8000.native import Connection

from .. import db
from .triage import triage


def _load_timeline(conn: Connection, incident_id: str) -> list[dict[str, Any]]:
    return db.run_dict(
        conn,
        "SELECT kind, body, at FROM incident_timeline WHERE incident_id = :iid ORDER BY id",
        iid=incident_id,
    )


def replay_incident(conn: Connection, incident_id: str) -> dict[str, Any]:
    """Replays an incident from its stored trace.

    Re-runs the deterministic triage rules over the incident's linked events
    and compares the result with the recorded triage.decision. Deterministic
    rules make replay exact: any difference means either the recorded
    decision was made under different inputs, the trace is incomplete, or
    the stored data was modified after the decision.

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
        SELECT e.id, e.customer_id, e.source, e.source_event_id, e.occurred_at, e.payload
        FROM incident_events ie JOIN events e ON e.id = ie.event_id
        WHERE ie.incident_id = :iid
        ORDER BY e.occurred_at ASC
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

    trigger = linked[0]
    related = [e for e in linked[1:]]
    replayed = triage(trigger, related)

    recorded = None
    for entry in timeline:
        if entry["kind"] == "triage.decision" and entry["body"].get("open_incident"):
            recorded = entry["body"]
            break

    if recorded is None:
        return {
            "incident_id": incident_id,
            "replayed": False,
            "reason": "trace has no triage.decision entry with open_incident",
            "timeline_kinds": kinds,
        }

    matches = (
        replayed is not None
        and replayed.severity == recorded.get("severity")
        and replayed.hypothesis == recorded.get("hypothesis")
        and {str(i) for i in replayed.evidence_event_ids}
        == {str(i) for i in recorded.get("evidence_event_ids", [])}
    )

    return {
        "incident_id": incident_id,
        "replayed": True,
        "matches": matches,
        "recorded": {
            "severity": recorded.get("severity"),
            "hypothesis": recorded.get("hypothesis"),
            "evidence_event_ids": recorded.get("evidence_event_ids"),
        },
        "replay": replayed.to_dict() if replayed else None,
        "timeline_kinds": kinds,
    }
