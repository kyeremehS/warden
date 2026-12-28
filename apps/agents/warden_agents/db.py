import hashlib
import ipaddress
import json
import os
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator
from urllib.parse import unquote, urlparse

from pg8000.native import Connection

DEFAULT_DATABASE_URL = "postgres://warden:warden@localhost:5433/warden"


def _connect(url: str | None = None) -> Connection:
    parsed = urlparse(url or os.environ.get("DATABASE_URL", DEFAULT_DATABASE_URL))
    return Connection(
        user=unquote(parsed.username) if parsed.username else "warden",
        password=unquote(parsed.password) if parsed.password else "warden",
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


@contextmanager
def transaction(conn: Connection) -> Iterator[Connection]:
    conn.run("BEGIN")
    try:
        yield conn
    except BaseException:
        conn.run("ROLLBACK")
        raise
    else:
        conn.run("COMMIT")


def run_dict(conn: Connection, sql: str, **params: Any) -> list[dict[str, Any]]:
    """Runs a statement and returns rows as dicts keyed by column name."""
    rows = conn.run(sql, **params)
    if rows is None:
        return []
    columns = getattr(conn._context, "columns", None) or []
    names = [c["name"] if isinstance(c, dict) else c.name for c in columns]
    return [dict(zip(names, row)) for row in rows]


def canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )


def hash_json(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def json_value(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return value


def validate_audit_value(value: Any) -> None:
    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, int):
        if abs(value) > 9_007_199_254_740_991:
            raise ValueError("audit integers must be within JavaScript's safe range")
        return
    if isinstance(value, float):
        raise ValueError("audit payload floats are not canonically portable")
    if isinstance(value, list):
        for item in value:
            validate_audit_value(item)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("audit object keys must be strings")
            validate_audit_value(item)
        return
    raise ValueError(f"unsupported audit payload value: {type(value).__name__}")


def claim_jobs(
    conn: Connection,
    queue: str,
    consumer: str,
    batch_size: int = 10,
    job_type: str | None = None,
) -> list[dict[str, Any]]:
    return run_dict(
        conn,
        """
        UPDATE jobs SET status = 'claimed', claimed_by = :consumer, claimed_at = now()
        WHERE id IN (
          SELECT id FROM jobs
          WHERE queue = :queue AND status = 'pending' AND run_at <= now()
            AND (:job_type::text IS NULL OR type = :job_type)
          ORDER BY created_at ASC
          LIMIT :limit
          FOR UPDATE SKIP LOCKED
        )
        RETURNING *
        """,
        consumer=consumer,
        queue=queue,
        job_type=job_type,
        limit=batch_size,
    )


def complete_job(
    conn: Connection, job_id: str, consumer: str | None = None
) -> bool:
    rows = run_dict(
        conn,
        """
        UPDATE jobs SET status = 'done', completed_at = now()
        WHERE id = :id AND status = 'claimed'
          AND (:consumer::text IS NULL OR claimed_by = :consumer)
        RETURNING id
        """,
        id=job_id,
        consumer=consumer,
    )
    return bool(rows)


def fail_job(
    conn: Connection,
    job_id: str,
    error: str,
    backoff_base_seconds: int = 5,
    consumer: str | None = None,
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
          AND (:consumer::text IS NULL OR claimed_by = :consumer)
        RETURNING *
        """,
        error=error,
        backoff=float(backoff_base_seconds),
        consumer=consumer,
        id=job_id,
    )
    return rows[0] if rows else None


def reclaim_stale_jobs(
    conn: Connection, visibility_timeout_seconds: int
) -> int:
    rows = run_dict(
        conn,
        """
        UPDATE jobs
        SET status = 'pending', claimed_by = NULL, claimed_at = NULL,
            last_error = 'visibility timeout expired'
        WHERE status = 'claimed'
          AND claimed_at < now() - make_interval(
            secs => CAST(:timeout AS double precision)
          )
        RETURNING id
        """,
        timeout=float(visibility_timeout_seconds),
    )
    return len(rows)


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


def query_logs(
    conn: Connection, customer_id: str, limit: int = 50
) -> list[dict[str, Any]]:
    return run_dict(
        conn,
        f"""
        SELECT id, customer_id, source, source_event_id, occurred_at, payload
        FROM events
        WHERE customer_id = :customer_id
        ORDER BY occurred_at DESC, id DESC
        LIMIT {int(limit)}
        """,
        customer_id=customer_id,
    )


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
        ORDER BY occurred_at ASC, id ASC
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
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return {"ip": ip, "reputation": "unknown", "reason": "invalid ip"}
    internal_networks = (
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("169.254.0.0/16"),
        ipaddress.ip_network("::1/128"),
        ipaddress.ip_network("fc00::/7"),
        ipaddress.ip_network("fe80::/10"),
    )
    if any(address in network for network in internal_networks):
        return {"ip": ip, "reputation": "internal", "reason": "internal range"}
    return {"ip": ip, "reputation": "unknown", "reason": "no feed data"}


def append_audit_entry(
    conn: Connection,
    customer_id: str | None,
    kind: str,
    payload: dict[str, Any],
) -> None:
    validate_audit_value(payload)
    conn.run("SELECT pg_advisory_xact_lock(7250342170420061)")
    last = run_dict(conn, "SELECT hash FROM audit_entries ORDER BY seq DESC LIMIT 1")
    previous_hash = str(last[0]["hash"]) if last else "0" * 64
    at = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z"
    )
    normalized_customer_id = str(customer_id) if customer_id else None
    entry = {
        "previousHash": previous_hash,
        "customerId": normalized_customer_id,
        "kind": kind,
        "payload": payload,
        "at": at,
    }
    entry_hash = hash_json(entry)
    conn.run(
        """
        INSERT INTO audit_entries (customer_id, kind, payload, previous_hash, hash, at)
        VALUES (:customer_id, :kind, :payload::jsonb, :previous_hash, :hash, :at)
        """,
        customer_id=normalized_customer_id,
        kind=kind,
        payload=json.dumps(payload, default=str),
        previous_hash=previous_hash,
        hash=entry_hash,
        at=at,
    )


def create_incident(
    conn: Connection,
    customer_id: str,
    severity: int,
    hypothesis: str,
    event_ids: list[str],
    timeline_entries: list[tuple[str, dict[str, Any]]],
) -> dict[str, Any]:
    event_ids = list(dict.fromkeys(str(event_id) for event_id in event_ids))
    if not event_ids:
        raise ValueError("an incident requires at least one evidence event")

    valid_events = run_dict(
        conn,
        """
        SELECT id FROM events
        WHERE customer_id = :customer_id
          AND id IN (
            SELECT value::uuid FROM jsonb_array_elements_text(:event_ids::jsonb)
          )
        """,
        customer_id=customer_id,
        event_ids=json.dumps(event_ids),
    )
    if {str(row["id"]) for row in valid_events} != set(event_ids):
        raise ValueError("evidence events must exist and belong to the customer")

    conn.run(
        "SELECT pg_advisory_xact_lock(hashtext(:customer_id)::bigint)",
        customer_id=customer_id,
    )
    existing = run_dict(
        conn,
        """
        SELECT i.* FROM incidents i
        WHERE i.customer_id = :customer_id
          AND i.state <> 'closed'
          AND EXISTS (
            SELECT 1 FROM incident_events ie
            WHERE ie.incident_id = i.id
              AND ie.event_id IN (
                SELECT value::uuid FROM jsonb_array_elements_text(:event_ids::jsonb)
              )
          )
        ORDER BY i.created_at DESC, i.id DESC
        LIMIT 1
        """,
        customer_id=customer_id,
        event_ids=json.dumps(event_ids),
    )

    if existing:
        incident = run_dict(
            conn,
            """
            UPDATE incidents
            SET severity = :severity, hypothesis = :hypothesis, updated_at = now()
            WHERE id = :id
            RETURNING *
            """,
            id=existing[0]["id"],
            severity=severity,
            hypothesis=hypothesis,
        )[0]
        audit_kind = "incident.updated"
    else:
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
        audit_kind = "incident.created"

    incident_id = incident["id"]
    for event_id in event_ids:
        conn.run(
            """
            INSERT INTO incident_events (incident_id, event_id)
            VALUES (:incident_id, :event_id)
            ON CONFLICT DO NOTHING
            """,
            incident_id=incident_id,
            event_id=event_id,
        )

    previous_trace = [
        {"kind": row["kind"], "body": json_value(row["body"])}
        for row in run_dict(
            conn,
            """
            SELECT kind, body FROM incident_timeline
            WHERE incident_id = :incident_id ORDER BY id
            """,
            incident_id=incident_id,
        )
    ]
    new_trace = [
        {"kind": kind, "body": body} for kind, body in timeline_entries
    ]
    for kind, body in timeline_entries:
        conn.run(
            """
            INSERT INTO incident_timeline (incident_id, kind, body)
            VALUES (:incident_id, :kind, :body::jsonb)
            """,
            incident_id=incident_id,
            kind=kind,
            body=json.dumps(body, default=str),
        )

    append_audit_entry(
        conn,
        customer_id,
        audit_kind,
        {
            "incidentId": str(incident_id),
            "severity": severity,
            "hypothesis": hypothesis,
            "eventIds": event_ids,
            "traceSha256": hash_json(previous_trace + new_trace),
        },
    )
    return incident


def add_timeline(
    conn: Connection, incident_id: str, kind: str, body: dict[str, Any]
) -> None:
    conn.run(
        "INSERT INTO incident_timeline (incident_id, kind, body) VALUES (:incident_id, :kind, :body::jsonb)",
        incident_id=incident_id,
        kind=kind,
        body=json.dumps(body, default=str),
    )
