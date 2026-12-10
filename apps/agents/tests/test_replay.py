import uuid

import pytest

from warden_agents import db
from warden_agents.detector.policy import RecordingPolicyClient
from warden_agents.detector.replay import replay_incident
from warden_agents.detector.worker import process_job
from tests.test_worker import enqueue_triage, seed_customer, seed_event


def test_trace_replay_reproduces_the_recorded_decision():
    with db.connect() as conn:
        customer_id = seed_customer(conn)
        event_ids = [
            seed_event(conn, customer_id, "user.login", "FAILURE", "203.0.113.7", f"u{i}@bank.com")
            for i in range(3)
        ]
        job = enqueue_triage(conn, customer_id, event_ids[0])
        conn.run("COMMIT")

        outcome = process_job(conn, job, RecordingPolicyClient(), force_rules=True)
        conn.run("COMMIT")
        assert outcome.startswith("incident:")
        incident_id = outcome.split(":", 1)[1]

        report = replay_incident(conn, incident_id)
        assert report["replayed"] is True
        assert report["matches"] is True
        assert report["recorded"]["severity"] == report["replay"]["severity"] == 7

        conn.run("DELETE FROM customers WHERE id = :id", id=customer_id)
        conn.run("COMMIT")


def test_tampered_trace_is_detected_by_replay():
    with db.connect() as conn:
        customer_id = seed_customer(conn)
        event_ids = [
            seed_event(conn, customer_id, "user.login", "FAILURE", "203.0.113.7", f"u{i}@bank.com")
            for i in range(3)
        ]
        job = enqueue_triage(conn, customer_id, event_ids[0])
        conn.run("COMMIT")

        outcome = process_job(conn, job, RecordingPolicyClient(), force_rules=True)
        conn.run("COMMIT")
        incident_id = outcome.split(":", 1)[1]

        # Tamper with the recorded decision severity
        conn.run(
            """
            UPDATE incident_timeline
            SET body = jsonb_set(body, '{severity}', '9')
            WHERE incident_id = :iid AND kind = 'triage.decision'
            """,
            iid=incident_id,
        )
        conn.run("COMMIT")

        report = replay_incident(conn, incident_id)
        assert report["replayed"] is True
        assert report["matches"] is False

        conn.run("DELETE FROM customers WHERE id = :id", id=customer_id)
        conn.run("COMMIT")


def test_replay_without_linked_events_reports_missing_evidence():
    with db.connect() as conn:
        customer_id = seed_customer(conn)
        incident = db.run_dict(
            conn,
            "INSERT INTO incidents (customer_id, state, severity, hypothesis) VALUES (:cid, 'new', 5, 'orphan') RETURNING id",
            cid=customer_id,
        )[0]
        conn.run("COMMIT")

        report = replay_incident(conn, incident["id"])
        assert report["replayed"] is False
        assert "no linked events" in report["reason"]

        conn.run("DELETE FROM customers WHERE id = :id", id=customer_id)
        conn.run("COMMIT")
