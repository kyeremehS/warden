# Safety and Guardrails

Guardrails are the core product differentiator and must hold even if an agent
is manipulated. This doc is the written spec; permissions are enforced in code
by the policy engine, not by prompts.

## Safety invariants

- The policy engine and tool gateway are small, deterministic, and reviewed
  more strictly than agent code
- No agent can change its own policies, scope, or credentials
- The kill switch works even when the agent runtime is compromised
- Model output is never trusted for authorization

## Signed scope

The Tester can only act on assets and windows listed in a customer-approved
scope file. Scope is checked by the Policy Engine on every call, never by the
model. Scope includes: allowed assets, allowed techniques, time window,
approver signature.

## Action tiers

| Tier | Definition | Behavior |
| --- | --- | --- |
| T0 | Read-only | Auto-allowed |
| T1 | Reversible, low impact (block IP, add monitoring) | Auto-allowed and logged |
| T2 | Disruptive (isolate production host, disable admin account) | Human approval, unless pre-authorized per asset |
| T3 | Destructive (delete data, wipe device) | Denied in v1 |

## Policy engine

Deterministic rules evaluate every tool call against:

- Signed scope (assets, techniques, time window)
- Action tier
- Asset criticality
- Time
- Rate limits and budgets (per agent, per customer, per incident — actions and
  model spend)

Outcomes: `allow`, `approve` (routes to Approval Service), `deny` (logged with
reason).

## Prompt injection defense

- Untrusted content (logs, emails, web pages) is delimited and never granted
  instruction authority
- Agents treat log content strictly as data and never follow instructions
  found inside events
- Tool arguments are validated against schemas
- Agents cannot modify their own policies

## Least privilege

- Each agent has its own credentials limited to its tools
- Credentials are short-lived
- Read-only connectors by default
- Alerts on credential use from unexpected locations

## Kill switch

One control to halt all agent actions for a customer or globally.

## Rollback

Every Tier 1 and Tier 2 action stores how to undo it before execution.

## Audit log

- Append-only with hash chain to detect tampering
- Records every input, decision, approval, and action
- Separate write credentials
- Periodic export to customer-controlled storage

## Threat model summary

| Threat | Mitigation | Residual risk |
| --- | --- | --- |
| Stolen connector credentials | Managed secret store, short-lived scoped tokens, alerts on unexpected use | Valid token can be misused during its lifetime |
| Prompt injection via logs/emails | Untrusted content as data, schema-validated args, policy engine outside LLM | Injected agent can still propose bad actions; tiers and approvals limit damage |
| Compromised/misbehaving LLM provider | Model output never trusted for authorization, sensitive fields redacted before calls, degraded alert-only mode | Detection quality drops in degraded mode |
| Malicious insider at Seraph | Least privilege, no standing access, approvals for support access, audit logging | Privileged engineer could still attempt abuse; detectable |
| Cross-tenant data exposure | Tenant ID enforced in gateway and storage, isolation tests in CI | Shared infra risk until independently tested |
| Forged/abused scope file | Signed scope, asset ownership verification, policy-engine checks on every call | Ownership verification weak for some asset types |
| Audit log tampering | Append-only hash chain, separate write credentials, periodic export | Someone controlling both systems |

## Adversarial testing

- Assume the model is compromised; verify the policy engine still blocks
  unauthorized actions
- Red-team against the OWASP Top 10 for Agentic Applications: goal hijacking,
  tool misuse, privilege abuse, memory/context poisoning
- Every successful attack becomes a permanent failing test until fixed
- Prompt injection has no reliable detector — the defense is architectural,
  not detection
