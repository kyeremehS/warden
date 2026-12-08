# Policy Engine

The safety-critical core. Deterministic rules evaluate every tool call against
scope, tier, asset criticality, time, and rate limits, and return one of:

- `allow` — run immediately
- `approve` — route to the Approval Service (human in the loop)
- `deny` — reject and log the reason

## Rules for this package

- Zero runtime dependencies.
- No LLM, no network, no randomness.
- Any change here requires stricter review than the rest of the codebase.
- The policy engine, never the model, is the source of authorization truth.
