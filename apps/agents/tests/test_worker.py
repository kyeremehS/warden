import os
import uuid

import pytest

from warden_agents import db
from warden_agents.detector.policy import RecordingPolicyClient
from warden_agents.detector.worker import process_job

DATABASE_URL = os.environ.get(
    "DATABASE_URL", "postgres://warden:warden@localhost:5433/warden"
)


def _pg_available() -> bool:
    try:
        with db.connect() as conn:
            conn.run("SELECT 1")
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _pg_available(), reason="local Postgres not available")


def seed_event(
    conn, customer_id: str, action: str, outcome: str, ip: str, actor: str
) -> str:
    rows = db.run_dict(conn,
        """
        INSERT INTO events (customer_id, source, source_event_id, occurred_at, payload)
        VALUES (:customer_id, 'identity-provider', :source_event_id, now(),
                jsonb_build_object('action', :action::text, 'outcome', :outcome::text,
                                   'sourceIp', :ip::text, 'actor', :actor::text))
        RETURNING id
        """,
        customer_id=customer_id,
        source_event_id=f"seed-{uuid.uuid4()}",
        action=action,
        outcome=outcome,
        ip=ip,
        actor=actor,
    )
    return rows[0]["id"]


def seed_customer(conn) -> str:
    rows = db.run_dict(conn,
        "INSERT INTO customers (name, region) VALUES (:name, 'GH') RETURNING id",
        name=f"detector-test-{uuid.uuid4()}",
    )
    return rows[0]["id"]


def enqueue_triage(conn, customer_id: str, event_id: str) -> dict:
    rows = db.run_dict(conn,
        """
        INSERT INTO jobs (queue, type, payload)
        VALUES ('triage', 'triage_event',
                jsonb_build_object('eventId', :event_id::text, 'customerId', :customer_id::text, 'source', 'test'))
        RETURNING *
        """,
        event_id=event_id,
        customer_id=customer_id,
    )
    return rows[0]


def test_stuffing_pattern_opens_incident_with_trace():
    with db.connect() as conn:
        customer_id = seed_customer(conn)
        policy = RecordingPolicyClient()
        event_ids = [
            seed_event(conn, customer_id, "user.login", "FAILURE", "203.0.113.7", f"u{i}@bank.com")
            for i in range(3)
        ]
        job = enqueue_triage(conn, customer_id, event_ids[0])
        conn.run("COMMIT")

        outcome = process_job(conn, job, policy, force_rules=True)
        conn.run("COMMIT")

        assert outcome.startswith("incident:")
        incident_id = outcome.split(":", 1)[1]

        incident = db.run_dict(
            conn,
            "SELECT * FROM incidents WHERE id = :id", id=incident_id
        )[0]
        assert incident["severity"] == 7
        assert "credential stuffing" in incident["hypothesis"].lower()
        assert incident["state"] == "new"

        timeline = db.run_dict(
            conn,
            "SELECT kind FROM incident_timeline WHERE incident_id = :iid ORDER BY id",
            iid=incident_id,
        )
        kinds = [row["kind"] for row in timeline]
        assert "triage.start" in kinds
        assert "triage.decision" in kinds

        linked = db.run_dict(
            conn,
            "SELECT count(*) AS n FROM incident_events WHERE incident_id = :iid",
            iid=incident_id,
        )
        assert linked[0]["n"] == 3

        # every tool call went through the policy client
        assert all(c["tool"] in RecordingPolicyClient.READ_ONLY_TOOLS for c in policy.calls)

        conn.run("DELETE FROM customers WHERE id = :id", id=customer_id)
        conn.run("COMMIT")


def test_benign_login_opens_no_incident():
    with db.connect() as conn:
        customer_id = seed_customer(conn)
        policy = RecordingPolicyClient()
        event_id = seed_event(
            conn, customer_id, "user.login", "SUCCESS", "198.51.100.3", "admin@bank.com"
        )
        job = enqueue_triage(conn, customer_id, event_id)
        conn.run("COMMIT")

        outcome = process_job(conn, job, policy, force_rules=True)
        conn.run("COMMIT")

        assert outcome == "no_incident"
        incidents = db.run_dict(
            conn,
            "SELECT count(*) AS n FROM incidents WHERE customer_id = :cid", cid=customer_id,
        )
        assert incidents[0]["n"] == 0

        conn.run("DELETE FROM customers WHERE id = :id", id=customer_id)
        conn.run("COMMIT")


def test_missing_event_fails_the_job():
    with db.connect() as conn:
        customer_id = seed_customer(conn)
        job = {
            "id": str(uuid.uuid4()),
            "payload": {"eventId": str(uuid.uuid4()), "customerId": customer_id},
        }
        with pytest.raises(ValueError):
            process_job(conn, job, RecordingPolicyClient(), force_rules=True)
        conn.run("ROLLBACK")
        conn.run("DELETE FROM customers WHERE id = :id", id=customer_id)
        conn.run("COMMIT")
