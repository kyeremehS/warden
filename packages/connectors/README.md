# Connectors

Log source integrations. v1 targets exactly one source pair:
cloud audit logs plus an identity provider.

Responsibilities:

- Push or pull events (audit logs, identity provider, endpoint, network, email)
- Normalize events into the shared event schema
- Deduplicate and forward to the queue
- Read-only by default
