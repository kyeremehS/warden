import json
import os
import sys
import types
import uuid
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

from warden_agents import db
from warden_agents.detector import worker as worker_module
from warden_agents.detector.policy import HttpPolicyClient, RecordingPolicyClient
from warden_agents.detector.worker import parse_model_result, process_job, run_once
from warden_agents.detector.tools import (
    READ_ONLY_TOOLS,
    TOOL_DEFINITIONS,
    claude_triage,
    run_tool,
)


def _pg_available() -> bool:
    try:
        with db.connect() as conn:
            conn.run("SELECT 1")
        return True
    except Exception:
        return False


pg_test = pytest.mark.skipif(
    not os.environ.get("CI") and not _pg_available(),
    reason="local Postgres not available",
)


def seed_event(
    conn,
    customer_id: str,
    action: str,
    outcome: str,
    ip: str,
    actor: str,
    occurred_at: str | None = None,
) -> str:
    rows = db.run_dict(
        conn,
        """
        INSERT INTO events (customer_id, source, source_event_id, occurred_at, payload)
        VALUES (:customer_id, 'identity-provider', :source_event_id,
                COALESCE(:occurred_at::timestamptz, now()),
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
        occurred_at=occurred_at,
    )
    return rows[0]["id"]


def seed_customer(conn) -> str:
    rows = db.run_dict(
        conn,
        "INSERT INTO customers (name, region) VALUES (:name, 'GH') RETURNING id",
        name=f"detector-test-{uuid.uuid4()}",
    )
    return rows[0]["id"]


def enqueue_triage(conn, customer_id: str, event_id: str) -> dict:
    rows = db.run_dict(
        conn,
        """
        INSERT INTO jobs (queue, type, payload)
        VALUES ('triage', 'triage_event',
                jsonb_build_object('eventId', :event_id::text,
                                   'customerId', :customer_id::text, 'source', 'test'))
        RETURNING *
        """,
        event_id=event_id,
        customer_id=customer_id,
    )
    return rows[0]


def cleanup_jobs(conn, job_ids: list[str]) -> None:
    conn.run("ROLLBACK")
    for job_id in job_ids:
        conn.run("DELETE FROM jobs WHERE id = :id", id=job_id)
    conn.run("COMMIT")


def test_model_result_honors_open_incident_false():
    assert parse_model_result('{"open_incident": false}', set()) is None


def test_audit_payload_rejects_non_portable_numbers():
    with pytest.raises(ValueError, match="floats"):
        db.append_audit_entry(None, None, "test", {"value": 1.0})
    with pytest.raises(ValueError, match="safe range"):
        db.append_audit_entry(None, None, "test", {"value": 2**53})


def test_model_result_rejects_invalid_severity():
    answer = json.dumps(
        {
            "open_incident": True,
            "severity": "7",
            "hypothesis": "bad",
            "evidence_event_ids": ["e1"],
        }
    )
    with pytest.raises(ValueError, match="severity"):
        parse_model_result(answer, {"e1"})


def test_model_result_rejects_unknown_evidence():
    answer = json.dumps(
        {
            "open_incident": True,
            "severity": 7,
            "hypothesis": "bad",
            "evidence_event_ids": ["e2"],
        }
    )
    with pytest.raises(ValueError, match="unknown event IDs"):
        parse_model_result(answer, {"e1"})


def test_process_job_honors_model_no_incident(monkeypatch):
    event = {
        "id": "e1",
        "customer_id": "c1",
        "source": "test",
        "source_event_id": "s1",
        "occurred_at": "2026-01-01T00:00:00Z",
        "payload": {"action": "user.login", "outcome": "SUCCESS"},
    }
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    monkeypatch.setattr(db, "fetch_event", lambda conn, event_id: event)
    monkeypatch.setattr(db, "fetch_related_events", lambda *args, **kwargs: [])
    monkeypatch.setattr(
        worker_module,
        "claude_triage",
        lambda *args, **kwargs: {
            "trace": [],
            "answer": '{"open_incident": false}',
        },
    )
    monkeypatch.setattr(
        db,
        "create_incident",
        lambda *args, **kwargs: pytest.fail("incident must not be created"),
    )
    job = {
        "type": "triage_event",
        "payload": {"eventId": "e1", "customerId": "c1"},
    }
    assert process_job(None, job, RecordingPolicyClient()) == "no_incident"


def test_run_once_commits_claim_before_recording_failure(monkeypatch):
    statements = []
    failures = []

    class FakeConnection:
        def run(self, sql):
            statements.append(sql)

    job = {"id": "j1", "type": "triage_event", "payload": {}}

    def fail_process(*args, **kwargs):
        raise ValueError("boom")

    monkeypatch.setattr(db, "reclaim_stale_jobs", lambda *args, **kwargs: 0)
    monkeypatch.setattr(db, "claim_jobs", lambda *args, **kwargs: [job])
    monkeypatch.setattr(worker_module, "process_job", fail_process)
    monkeypatch.setattr(
        db,
        "complete_job",
        lambda *args, **kwargs: pytest.fail("failed job must not complete"),
    )
    monkeypatch.setattr(
        db,
        "fail_job",
        lambda conn, job_id, error, **kwargs: failures.append(
            (job_id, error, kwargs)
        ),
    )

    assert run_once(FakeConnection(), RecordingPolicyClient()) == 1
    assert statements == ["BEGIN", "COMMIT", "BEGIN", "ROLLBACK", "BEGIN", "COMMIT"]
    assert failures == [("j1", "boom", {"consumer": worker_module.CONSUMER})]


def test_http_policy_client_sends_token_and_returns_verdict(monkeypatch):
    seen: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["authorization"] = request.headers.get("authorization")
        seen["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={"verdict": {"decision": "allow", "reason": "ok", "tier": 0}},
        )

    monkeypatch.setenv("POLICY_API_TOKEN", "secret-token")
    client = HttpPolicyClient(
        "http://policy.test",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    verdict = client.check(
        "detector",
        "query_logs",
        {"limit": 5},
        "customer-1",
        incident_id="incident-1",
        asset_id="asset-1",
    )

    assert verdict == {"decision": "allow", "reason": "ok", "tier": 0}
    assert seen["url"] == "http://policy.test/api/policy/evaluate"
    assert seen["authorization"] == "Bearer secret-token"
    assert seen["body"] == {
        "customerId": "customer-1",
        "agent": "detector",
        "tool": "query_logs",
        "args": {"limit": 5},
        "incidentId": "incident-1",
        "assetId": "asset-1",
    }


def test_http_policy_client_omits_header_without_token_and_raises_on_401(
    monkeypatch,
):
    seen: list[str | None] = []

    def unauthorized(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("authorization"))
        return httpx.Response(401, json={"error": "unauthorized"})

    monkeypatch.delenv("POLICY_API_TOKEN", raising=False)
    client = HttpPolicyClient(
        "http://policy.test",
        client=httpx.Client(transport=httpx.MockTransport(unauthorized)),
    )
    with pytest.raises(httpx.HTTPStatusError):
        client.check("detector", "query_logs", {}, "customer-1")
    assert seen == [None]


def test_detector_tool_set_matches_requirement():
    expected = {
        "query_logs",
        "lookup_asset",
        "check_reputation",
        "fetch_related_events",
    }
    assert READ_ONLY_TOOLS == expected
    assert {tool["name"] for tool in TOOL_DEFINITIONS} == expected
    assert RecordingPolicyClient.READ_ONLY_TOOLS == expected


def test_query_logs_and_lookup_asset_tools(monkeypatch):
    monkeypatch.setattr(db, "query_logs", lambda *args, **kwargs: [])
    monkeypatch.setattr(db, "lookup_asset", lambda *args, **kwargs: None)
    policy = RecordingPolicyClient()
    event = {"payload": {}}
    logs = run_tool(None, policy, "c1", None, event, "query_logs", {"limit": 5})
    asset = run_tool(
        None, policy, "c1", None, event, "lookup_asset", {"name": "host-1"}
    )
    assert logs == {"events": []}
    assert asset == {"asset": None}


def test_disallowed_tool_is_still_policy_checked():
    policy = RecordingPolicyClient()
    result = run_tool(
        None,
        policy,
        "c1",
        None,
        {"payload": {}},
        "block_ip",
        {"ip": "203.0.113.7"},
    )
    assert "policy_denied" in result
    assert policy.calls[0]["tool"] == "block_ip"


def test_claude_trace_hashes_and_nested_policy_spans(monkeypatch):
    class Block:
        def __init__(self, raw):
            self.__dict__.update(raw)

    class Response:
        def __init__(self, raw):
            self.raw = raw
            self.content = [Block(block) for block in raw["content"]]
            self.stop_reason = raw["stop_reason"]

        def model_dump(self, mode):
            return self.raw

    responses = [
        Response(
            {
                "content": [
                    {
                        "type": "tool_use",
                        "id": "tool1",
                        "name": "check_reputation",
                        "input": {},
                    }
                ],
                "stop_reason": "tool_use",
            }
        ),
        Response(
            {
                "content": [
                    {"type": "text", "text": '{"open_incident": false}'}
                ],
                "stop_reason": "end_turn",
            }
        ),
    ]

    class Messages:
        def create(self, **kwargs):
            return responses.pop(0)

    class FakeAnthropic:
        def __init__(self, api_key):
            self.messages = Messages()

    monkeypatch.setitem(
        sys.modules,
        "anthropic",
        types.SimpleNamespace(Anthropic=FakeAnthropic),
    )
    event = {
        "id": "e1",
        "customer_id": "c1",
        "source": "test",
        "occurred_at": "2026-01-01T00:00:00Z",
        "payload": {"sourceIp": "10.1.2.3"},
    }
    outcome = claude_triage(None, RecordingPolicyClient(), "key", event, [])
    assert outcome["answer"] == '{"open_incident": false}'
    assert len(outcome["trace"]) == 2
    for span in outcome["trace"]:
        assert span["prompt_sha256"] == db.hash_json(span["request"])
        assert span["response_sha256"] == db.hash_json(span["response"])
    tool_span = outcome["trace"][0]["tool_calls"][0]
    assert tool_span["policy_decision"]["decision"] == "allow"
    assert tool_span["result"]["reputation"] == "internal"


@pg_test
def test_stuffing_pattern_opens_incident_with_trace():
    with db.connect() as conn:
        customer_id = seed_customer(conn)
        policy = RecordingPolicyClient()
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
        try:
            with db.transaction(conn):
                outcome = process_job(conn, job, policy, force_rules=True)

            assert outcome.startswith("incident:")
            incident_id = outcome.split(":", 1)[1]
            incident = db.run_dict(
                conn, "SELECT * FROM incidents WHERE id = :id", id=incident_id
            )[0]
            assert incident["severity"] == 7
            assert "credential stuffing" in incident["hypothesis"].lower()
            assert incident["state"] == "new"

            timeline = db.run_dict(
                conn,
                """
                SELECT kind, body FROM incident_timeline
                WHERE incident_id = :iid ORDER BY id
                """,
                iid=incident_id,
            )
            kinds = [row["kind"] for row in timeline]
            assert "triage.start" in kinds
            assert "triage.decision" in kinds
            start = db.json_value(
                next(row["body"] for row in timeline if row["kind"] == "triage.start")
            )
            decision = db.json_value(
                next(
                    row["body"]
                    for row in timeline
                    if row["kind"] == "triage.decision"
                )
            )
            assert start["event_id"] == str(event_ids[0])
            assert start["input_event_ids"][0] == str(event_ids[0])
            assert set(start["input_event_ids"]) == {
                str(event_id) for event_id in event_ids
            }
            assert len(start["inputs"]) == 3
            assert start["ruleset_version"] == 1
            assert decision["result"]["severity"] == 7
            assert decision["result_sha256"] == db.hash_json(decision["result"])

            linked = db.run_dict(
                conn,
                "SELECT count(*) AS n FROM incident_events WHERE incident_id = :iid",
                iid=incident_id,
            )
            assert linked[0]["n"] == 3
            audit = db.run_dict(
                conn,
                """
                SELECT payload FROM audit_entries
                WHERE kind = 'incident.created' AND payload->>'incidentId' = :iid
                """,
                iid=incident_id,
            )
            assert len(audit) == 1
            assert db.json_value(audit[0]["payload"])["traceSha256"]
            assert all(
                call["tool"] in RecordingPolicyClient.READ_ONLY_TOOLS
                for call in policy.calls
            )
        finally:
            cleanup_jobs(conn, [job["id"]])


@pg_test
def test_benign_login_opens_no_incident():
    with db.connect() as conn:
        customer_id = seed_customer(conn)
        policy = RecordingPolicyClient()
        event_id = seed_event(
            conn,
            customer_id,
            "user.login",
            "SUCCESS",
            "198.51.100.3",
            "admin@bank.com",
        )
        job = enqueue_triage(conn, customer_id, event_id)
        conn.run("COMMIT")
        try:
            with db.transaction(conn):
                outcome = process_job(conn, job, policy, force_rules=True)
            assert outcome == "no_incident"
            incidents = db.run_dict(
                conn,
                "SELECT count(*) AS n FROM incidents WHERE customer_id = :cid",
                cid=customer_id,
            )
            assert incidents[0]["n"] == 0
        finally:
            cleanup_jobs(conn, [job["id"]])


@pg_test
def test_missing_event_records_retry_without_losing_claim():
    with db.connect() as conn:
        customer_id = seed_customer(conn)
        job = enqueue_triage(conn, customer_id, str(uuid.uuid4()))
        conn.run("COMMIT")
        try:
            assert run_once(conn, RecordingPolicyClient(), force_rules=True) == 1
            row = db.run_dict(
                conn,
                """
                SELECT status, attempts, claimed_by, last_error
                FROM jobs WHERE id = :id
                """,
                id=job["id"],
            )[0]
            assert row["status"] == "pending"
            assert row["attempts"] == 1
            assert row["claimed_by"] is None
            assert "not found" in row["last_error"]
        finally:
            cleanup_jobs(conn, [job["id"]])


@pg_test
def test_related_jobs_update_one_incident():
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
        jobs = [enqueue_triage(conn, customer_id, event_id) for event_id in event_ids]
        conn.run("COMMIT")
        try:
            assert run_once(conn, RecordingPolicyClient(), force_rules=True) == 3
            incidents = db.run_dict(
                conn,
                "SELECT id, severity FROM incidents WHERE customer_id = :cid",
                cid=customer_id,
            )
            assert len(incidents) == 1
            assert incidents[0]["severity"] == 7
            statuses = db.run_dict(
                conn,
                """
                SELECT status FROM jobs
                WHERE id IN (
                    SELECT value::uuid FROM jsonb_array_elements_text(:ids::jsonb)
                )
                """,
                ids=json.dumps([str(job["id"]) for job in jobs]),
            )
            assert {row["status"] for row in statuses} == {"done"}
            decisions = db.run_dict(
                conn,
                """
                SELECT count(*) AS n FROM incident_timeline
                WHERE incident_id = :iid AND kind = 'triage.decision'
                """,
                iid=incidents[0]["id"],
            )
            assert decisions[0]["n"] == 3
        finally:
            cleanup_jobs(conn, [job["id"] for job in jobs])


@pg_test
def test_customer_with_audit_history_cannot_be_deleted():
    with db.connect() as conn:
        customer_id = seed_customer(conn)
        event_id = seed_event(
            conn,
            customer_id,
            "user.login",
            "FAILURE",
            "203.0.113.7",
            "u1@bank.com",
        )
        for i in range(2):
            seed_event(
                conn,
                customer_id,
                "user.login",
                "FAILURE",
                "203.0.113.7",
                f"u{i}@bank.com",
            )
        job = enqueue_triage(conn, customer_id, event_id)
        conn.run("COMMIT")
        try:
            with db.transaction(conn):
                outcome = process_job(
                    conn,
                    job,
                    RecordingPolicyClient(),
                    force_rules=True,
                )
            incident_id = outcome.split(":", 1)[1]
            with pytest.raises(Exception) as exc_info:
                conn.run("DELETE FROM customers WHERE id = :id", id=customer_id)
            assert "foreign key" in str(exc_info.value).lower()
            conn.run("ROLLBACK")
            audit = db.run_dict(
                conn,
                """
                SELECT customer_id FROM audit_entries
                WHERE payload->>'incidentId' = :iid
                """,
                iid=incident_id,
            )
            assert str(audit[0]["customer_id"]) == str(customer_id)
        finally:
            cleanup_jobs(conn, [job["id"]])


@pg_test
def test_failed_completion_rolls_back_incident_and_audit(monkeypatch):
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
        job = enqueue_triage(conn, customer_id, event_ids[0])
        conn.run("COMMIT")

        def fail_complete(*args, **kwargs):
            raise RuntimeError("completion failed")

        monkeypatch.setattr(db, "complete_job", fail_complete)
        try:
            assert run_once(conn, RecordingPolicyClient(), force_rules=True) == 1
            incidents = db.run_dict(
                conn,
                "SELECT count(*) AS n FROM incidents WHERE customer_id = :cid",
                cid=customer_id,
            )
            assert incidents[0]["n"] == 0
            audit = db.run_dict(
                conn,
                "SELECT count(*) AS n FROM audit_entries WHERE customer_id = :cid",
                cid=customer_id,
            )
            assert audit[0]["n"] == 0
            job_row = db.run_dict(
                conn,
                "SELECT status, attempts FROM jobs WHERE id = :id",
                id=job["id"],
            )[0]
            assert job_row["status"] == "pending"
            assert job_row["attempts"] == 1
        finally:
            cleanup_jobs(conn, [job["id"]])


@pg_test
def test_concurrent_workers_update_one_incident():
    with db.connect() as setup_conn:
        customer_id = seed_customer(setup_conn)
        event_ids = [
            seed_event(
                setup_conn,
                customer_id,
                "user.login",
                "FAILURE",
                "203.0.113.7",
                f"u{i}@bank.com",
            )
            for i in range(3)
        ]
        jobs = [
            enqueue_triage(setup_conn, customer_id, event_id)
            for event_id in event_ids[:2]
        ]
        setup_conn.run("COMMIT")

        def run_worker(consumer: str) -> int:
            with db.connect() as conn:
                return run_once(
                    conn,
                    RecordingPolicyClient(),
                    batch_size=1,
                    force_rules=True,
                    consumer=consumer,
                )

        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(run_worker, ["worker-a", "worker-b"]))
            assert sum(results) == 2
            incidents = db.run_dict(
                setup_conn,
                "SELECT id FROM incidents WHERE customer_id = :cid",
                cid=customer_id,
            )
            assert len(incidents) == 1
        finally:
            cleanup_jobs(setup_conn, [job["id"] for job in jobs])


@pg_test
def test_stale_python_worker_cannot_complete_reclaimed_job():
    with db.connect() as conn:
        customer_id = seed_customer(conn)
        event_id = seed_event(
            conn,
            customer_id,
            "user.login",
            "SUCCESS",
            "198.51.100.3",
            "admin@bank.com",
        )
        job = enqueue_triage(conn, customer_id, event_id)
        conn.run("COMMIT")
        try:
            with db.transaction(conn):
                claimed_a = db.claim_jobs(conn, "triage", "worker-a")
            assert len(claimed_a) == 1
            with db.transaction(conn):
                conn.run(
                    """
                    UPDATE jobs
                    SET status = 'pending', claimed_by = NULL, claimed_at = NULL
                    WHERE id = :id
                    """,
                    id=job["id"],
                )
                claimed_b = db.claim_jobs(conn, "triage", "worker-b")
            assert len(claimed_b) == 1
            with db.transaction(conn):
                stale_completed = db.complete_job(
                    conn, job["id"], consumer="worker-a"
                )
            assert stale_completed is False
            with db.transaction(conn):
                owner_completed = db.complete_job(
                    conn, job["id"], consumer="worker-b"
                )
            assert owner_completed is True
        finally:
            cleanup_jobs(conn, [job["id"]])


@pg_test
def test_reclaim_stale_jobs_requeues_only_expired_claims():
    with db.connect() as conn:
        customer_id = seed_customer(conn)
        stale_job = enqueue_triage(conn, customer_id, str(uuid.uuid4()))
        fresh_job = enqueue_triage(conn, customer_id, str(uuid.uuid4()))
        conn.run("COMMIT")
        try:
            with db.transaction(conn):
                claimed = db.claim_jobs(
                    conn,
                    "triage",
                    "dead-worker",
                    batch_size=10,
                    job_type="triage_event",
                )
                assert {str(row["id"]) for row in claimed} >= {
                    str(stale_job["id"]),
                    str(fresh_job["id"]),
                }
                conn.run(
                    """
                    UPDATE jobs
                    SET claimed_at = now() - interval '10 minutes'
                    WHERE id = :id
                    """,
                    id=stale_job["id"],
                )
                reclaimed = db.reclaim_stale_jobs(conn, 60)
            assert reclaimed >= 1

            stale = db.run_dict(
                conn,
                """
                SELECT status, claimed_by, claimed_at, last_error
                FROM jobs WHERE id = :id
                """,
                id=stale_job["id"],
            )[0]
            assert stale["status"] == "pending"
            assert stale["claimed_by"] is None
            assert stale["claimed_at"] is None
            assert stale["last_error"] == "visibility timeout expired"

            fresh = db.run_dict(
                conn,
                "SELECT status, claimed_by FROM jobs WHERE id = :id",
                id=fresh_job["id"],
            )[0]
            assert fresh["status"] == "claimed"
            assert fresh["claimed_by"] == "dead-worker"
        finally:
            cleanup_jobs(conn, [stale_job["id"], fresh_job["id"]])


@pg_test
def test_run_once_reclaims_stale_claimed_job():
    with db.connect() as conn:
        customer_id = seed_customer(conn)
        event_id = seed_event(
            conn,
            customer_id,
            "user.login",
            "SUCCESS",
            "198.51.100.3",
            "admin@bank.com",
        )
        job = enqueue_triage(conn, customer_id, event_id)
        conn.run("COMMIT")
        try:
            with db.transaction(conn):
                claimed = db.claim_jobs(
                    conn,
                    "triage",
                    "dead-worker",
                    batch_size=10,
                    job_type="triage_event",
                )
                assert any(
                    str(row["id"]) == str(job["id"]) for row in claimed
                )
                conn.run(
                    """
                    UPDATE jobs
                    SET claimed_at = now() - interval '10 minutes'
                    WHERE id = :id
                    """,
                    id=job["id"],
                )

            processed = run_once(
                conn, RecordingPolicyClient(), force_rules=True
            )
            assert processed >= 1
            row = db.run_dict(
                conn,
                "SELECT status, attempts, claimed_by FROM jobs WHERE id = :id",
                id=job["id"],
            )[0]
            assert row["status"] == "done"
            assert row["attempts"] == 0
            assert row["claimed_by"] != "dead-worker"
        finally:
            cleanup_jobs(conn, [job["id"]])

