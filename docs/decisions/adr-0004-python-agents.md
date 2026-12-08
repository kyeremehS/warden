# ADR-0004: Python workers for agents with Claude API

Date: 2026-12-08
Status: Accepted

## Context

Agent workers need the Claude API with tool use, and the ML/eval ecosystem
(instrumentation, judges, dataset tooling) is strongest in Python. The TS
side owns request routing, policy, and persistence.

## Decision

Agent workers (Detector, Tester, Responder, Orchestrator) run as Python
services in `apps/agents`, calling the Claude API. Every proposed tool call
crosses to the TS policy engine and tool gateway before execution; agents
hold no customer credentials and no direct path to customer systems.

## Consequences

- Two languages, two toolchains; mitigated by the monorepo and strict
  interface boundaries (queue + policy engine)
- Agent behavior can use the Python eval tooling directly
- The orchestrator must stay a code-level state machine, never a free-form
  LLM loop
