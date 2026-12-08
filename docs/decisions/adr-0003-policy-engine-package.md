# ADR-0003: Policy engine as a standalone zero-dependency package

Date: 2026-12-08
Status: Accepted

## Context

The design doc names the policy engine as the safety-critical core: it makes
deterministic allow/approve/deny decisions for every tool call, and it must
hold even if an agent is manipulated. The doc specifies it be "small,
deterministic, and reviewed more strictly than agent code."

## Decision

Keep the policy engine in its own package (`packages/policy-engine`) with
zero runtime dependencies, no network access, no randomness, and no LLM.
Business logic in `apps/web` and `apps/agents` may depend on it; it may not
depend on them.

## Consequences

- The attack and review surface stays minimal and auditable
- Any change to the package is visible as a standalone diff and requires
  stricter review
- Some code duplication is tolerated rather than importing shared utilities
  that could widen the dependency graph
