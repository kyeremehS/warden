import uuid

from warden_agents import db
from warden_agents.detector.policy import RecordingPolicyClient
from warden_agents.detector.replay import replay_incident
from warden_agents.detector.worker import process_job
from tests.test_worker import (
    cleanup_jobs,
    enqueue_triage,
    seed_customer,
    seed_event,
)


def _seed_stuffing_events(conn):
    customer_id = seed_customer(conn)
    event_ids = [
        seed_event(
            conn,
            customer_id,
            "user.login",
            "FAILURE",
            "203.0.113.7",
            f"u{i}@bank.com",
        )
        for i in range(3)
    ]
    job = enqueue_triage(conn, customer_id, event_ids[0])
    conn.run("COMMIT")
    return job, event_ids


def _process(conn, job):
    with db.transaction(conn):
        outcome = process_job(
            conn, job, RecordingPolicyClient(), force_rules=True
        )
    assert outcome.startswith("incident:")
    return outcome.split(":", 1)[1]


def test_trace_replay_reproduces_the_recorded_decision():
    with db.connect() as conn:
        job, _ = _seed_stuffing_events(conn)
        try:
            incident_id = _process(conn, job)
            report = replay_incident(conn, incident_id)

            assert report["replayed"] is True
            assert report["matches"] is True
            assert report["incident_matches"] is True
            assert report["recorded"]["severity"] == report["replay"]["severity"] == 7
            assert report["recorded"]["recommended_action"] == "block_ip"
            assert len(report["decisions"]) == 1
            assert report["decisions"][0]["issues"] == []
        finally:
            cleanup_jobs(conn, [job["id"]])


def test_tampered_trace_is_detected_by_replay():
    with db.connect() as conn:
        job, _ = _seed_stuffing_events(conn)
        try:
            incident_id = _process(conn, job)
            with db.transaction(conn):
                conn.run(
                    """
                    UPDATE incident_timeline
                    SET body = jsonb_set(body, '{result,severity}', '9')
                    WHERE incident_id = :iid AND kind = 'triage.decision'
                    """,
                    iid=incident_id,
                )

            report = replay_incident(conn, incident_id)
            assert report["replayed"] is True
            assert report["matches"] is False
            assert report["incident_matches"] is False
            issues = report["decisions"][0]["issues"]
            assert any("result hash mismatch" in issue for issue in issues)
        finally:
            cleanup_jobs(conn, [job["id"]])


def test_tampered_input_snapshot_is_detected_by_replay():
    with db.connect() as conn:
        job, _ = _seed_stuffing_events(conn)
        try:
            incident_id = _process(conn, job)
            with db.transaction(conn):
                conn.run(
                    """
                    UPDATE incident_timeline
                    SET body = jsonb_set(
                        body, '{inputs,0,payload,sourceIp}', '"198.51.100.9"'
                    )
                    WHERE incident_id = :iid AND kind = 'triage.start'
                    """,
                    iid=incident_id,
                )

            report = replay_incident(conn, incident_id)
            assert report["replayed"] is True
            assert report["matches"] is False
            issues = report["decisions"][0]["issues"]
            assert any("input hash mismatch" in issue for issue in issues)
        finally:
            cleanup_jobs(conn, [job["id"]])


def test_replay_handles_multiple_decisions_for_one_incident():
    with db.connect() as conn:
        customer_id = seed_customer(conn)
        event_ids = [
            seed_event(
                conn,
                customer_id,
                "user.login",
                "FAILURE",
                "203.0.113.7",
                f"u{i}@bank.com",
            )
            for i in range(3)
        ]
        jobs = [
            enqueue_triage(conn, customer_id, event_id)
            for event_id in event_ids
        ]
        conn.run("COMMIT")
        try:
            outcomes = []
            with db.transaction(conn):
                for job in jobs:
                    outcomes.append(
                        process_job(
                            conn,
                            job,
                            RecordingPolicyClient(),
                            force_rules=True,
                        )
                    )
            assert all(outcome.startswith("incident:") for outcome in outcomes)
            incident_ids = {
                outcome.split(":", 1)[1] for outcome in outcomes
            }
            assert len(incident_ids) == 1
            incident_id = incident_ids.pop()

            report = replay_incident(conn, incident_id)
            assert report["replayed"] is True
            assert report["matches"] is True
            assert report["incident_matches"] is True
            assert len(report["decisions"]) == 3
            assert all(
                decision["matches"] for decision in report["decisions"]
            )
        finally:
            cleanup_jobs(conn, [job["id"] for job in jobs])


def test_replay_without_linked_events_reports_missing_evidence():
    with db.connect() as conn:
        customer_id = seed_customer(conn)
        incident = db.run_dict(
            conn,
            "INSERT INTO incidents (customer_id, state, severity, hypothesis) "
            "VALUES (:cid, 'new', 5, 'orphan') RETURNING id",
            cid=customer_id,
        )[0]
        conn.run("COMMIT")

        report = replay_incident(conn, incident["id"])
        assert report["replayed"] is False
        assert "no linked events" in report["reason"]


def test_replay_without_decision_reports_missing_trace():
    with db.connect() as conn:
        customer_id = seed_customer(conn)
        event_id = seed_event(
            conn,
            customer_id,
            "user.login",
            "FAILURE",
            "203.0.113.7",
            "u0@bank.com",
        )
        incident = db.run_dict(
            conn,
            "INSERT INTO incidents (customer_id, state, severity, hypothesis) "
            "VALUES (:cid, 'new', 5, 'missing trace') RETURNING id",
            cid=customer_id,
        )[0]
        conn.run(
            """
            INSERT INTO incident_events (incident_id, event_id)
            VALUES (:iid, :eid)
            """,
            iid=incident["id"],
            eid=event_id,
        )
        conn.run("COMMIT")

        report = replay_incident(conn, incident["id"])
        assert report["replayed"] is False
        assert "no triage.decision" in report["reason"]
