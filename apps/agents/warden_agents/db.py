import json
import os
from contextlib import contextmanager
from typing import Any, Iterator
from urllib.parse import urlparse

from pg8000.native import Connection

DATABASE_URL = os.environ.get(
    "DATABASE_URL", "postgres://warden:warden@localhost:5433/warden"
)


def _connect(url: str = DATABASE_URL) -> Connection:
    parsed = urlparse(url)
    return Connection(
        user=parsed.username or "warden",
        password=parsed.password or "warden",
        host=parsed.hostname or "localhost",
        port=parsed.port or 5432,
        database=parsed.path.lstrip("/") or "warden",
    )


@contextmanager
def connect() -> Iterator[Connection]:
    conn = _connect()
    try:
        yield conn
    finally:
        conn.close()


def run_dict(conn: Connection, sql: str, **params: Any) -> list[dict[str, Any]]:
    """Runs a statement and returns rows as dicts keyed by column name."""
    rows = conn.run(sql, **params)
    if rows is None:
        return []
    columns = getattr(conn._context, "columns", None) or []
    names = [c["name"] if isinstance(c, dict) else c.name for c in columns]
    return [dict(zip(names, row)) for row in rows]


def claim_jobs(
    conn: Connection, queue: str, consumer: str, batch_size: int = 10
) -> list[dict[str, Any]]:
    return run_dict(
        conn,
        """
        UPDATE jobs SET status = 'claimed', claimed_by = :consumer, claimed_at = now()
        WHERE id IN (
          SELECT id FROM jobs
          WHERE queue = :queue AND status = 'pending' AND run_at <= now()
          ORDER BY created_at ASC
          LIMIT :limit
          FOR UPDATE SKIP LOCKED
        )
        RETURNING *
        """,
        consumer=consumer,
        queue=queue,
        limit=batch_size,
    )


def complete_job(conn: Connection, job_id: str) -> None:
    conn.run(
        "UPDATE jobs SET status = 'done', completed_at = now() WHERE id = :id AND status = 'claimed'",
        id=job_id,
    )


def fail_job(
    conn: Connection,
    job_id: str,
    error: str,
    backoff_base_seconds: int = 5,
) -> dict[str, Any] | None:
    rows = run_dict(
        conn,
        """
        UPDATE jobs
        SET attempts = attempts + 1,
            last_error = :error,
            status = CASE
              WHEN attempts + 1 >= max_attempts THEN 'dead'::job_status
              ELSE 'pending'::job_status
            END,
            run_at = CASE
              WHEN attempts + 1 >= max_attempts THEN run_at
              ELSE now() + make_interval(secs => :backoff * power(2, attempts))
            END,
            claimed_by = NULL,
            claimed_at = NULL
        WHERE id = :id AND status = 'claimed'
        RETURNING *
        """,
        error=error,
        backoff=float(backoff_base_seconds),
        id=job_id,
    )
    return rows[0] if rows else None


def fetch_event(conn: Connection, event_id: str) -> dict[str, Any] | None:
    rows = run_dict(
        conn,
        """
        SELECT id, customer_id, source, source_event_id, occurred_at, payload
        FROM events WHERE id = :id
        """,
        id=event_id,
    )
    return rows[0] if rows else None


def fetch_related_events(
    conn: Connection,
    event: dict[str, Any],
    window_minutes: int = 15,
    limit: int = 50,
) -> list[dict[str, Any]]:
    payload = event["payload"] or {}
    return run_dict(
        conn,
        f"""
        SELECT id, customer_id, source, source_event_id, occurred_at, payload
        FROM events
        WHERE customer_id = :customer_id
          AND id <> :event_id
          AND occurred_at BETWEEN :occurred::timestamptz - make_interval(mins => {int(window_minutes)})
                              AND :occurred::timestamptz + make_interval(mins => {int(window_minutes)})
          AND (
            payload->>'sourceIp' = :source_ip
            OR payload->>'actor' = :actor
          )
        ORDER BY occurred_at ASC
        LIMIT {int(limit)}
        """,
        customer_id=event["customer_id"],
        event_id=event["id"],
        occurred=event["occurred_at"],
        source_ip=payload.get("sourceIp"),
        actor=payload.get("actor"),
    )


def lookup_asset(
    conn: Connection, customer_id: str, name: str
) -> dict[str, Any] | None:
    rows = run_dict(
        conn,
        """
        SELECT id, type, name, owner, criticality, in_scope
        FROM assets WHERE customer_id = :customer_id AND name = :name
        """,
        customer_id=customer_id,
        name=name,
    )
    return rows[0] if rows else None


def check_ip_reputation(ip: str | None) -> dict[str, Any]:
    if not ip:
        return {"ip": None, "reputation": "unknown", "reason": "no source ip"}
    if ip.startswith(("10.", "192.168.", "172.16.")):
        return {"ip": ip, "reputation": "internal", "reason": "RFC1918 range"}
    known_bad = ("203.0.113.", "198.51.100.")  # documentation ranges used in tests/seed data
    if any(ip.startswith(prefix) for prefix in known_bad):
        return {"ip": ip, "reputation": "suspicious", "reason": "listed in feed (seed data)"}
    return {"ip": ip, "reputation": "unknown", "reason": "no feed data"}


def create_incident(
    conn: Connection,
    customer_id: str,
    severity: int,
    hypothesis: str,
    event_ids: list[str],
    timeline_entries: list[tuple[str, dict[str, Any]]],
) -> dict[str, Any]:
    conn.run("BEGIN")
    try:
        incident = run_dict(
            conn,
            """
            INSERT INTO incidents (customer_id, state, severity, hypothesis)
            VALUES (:customer_id, 'new', :severity, :hypothesis)
            RETURNING *
            """,
            customer_id=customer_id,
            severity=severity,
            hypothesis=hypothesis,
        )[0]
        incident_id = incident["id"]
        for event_id in event_ids:
            conn.run(
                "INSERT INTO incident_events (incident_id, event_id) VALUES (:incident_id, :event_id)",
                incident_id=incident_id,
                event_id=event_id,
            )
        for kind, body in timeline_entries:
            conn.run(
                "INSERT INTO incident_timeline (incident_id, kind, body) VALUES (:incident_id, :kind, :body::jsonb)",
                incident_id=incident_id,
                kind=kind,
                body=json.dumps(body, default=str),
            )
        conn.run("COMMIT")
        return incident
    except Exception:
        conn.run("ROLLBACK")
        raise


def add_timeline(
    conn: Connection, incident_id: str, kind: str, body: dict[str, Any]
) -> None:
    conn.run(
        "INSERT INTO incident_timeline (incident_id, kind, body) VALUES (:incident_id, :kind, :body::jsonb)",
        incident_id=incident_id,
        kind=kind,
        body=json.dumps(body, default=str),
    )
