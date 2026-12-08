# Agent Workers

Python workers for the three specialist agents plus the orchestrator.
Agents use the Claude API with tool use. Every proposed tool call is sent
to the Policy Engine before the Tool Gateway touches customer systems.

- `detector/` — triage events, correlate, score severity, open incidents
- `tester/` — scoped simulations mapped to MITRE ATT&CK
- `responder/` — playbooks with rollback records for every reversible action
- `orchestrator/` — incident state machine (not a free-form LLM loop)

Agents treat untrusted content (logs, emails, web pages) strictly as data
and never follow instructions found inside events.
