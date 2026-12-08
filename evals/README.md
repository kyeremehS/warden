# Evals

Repeatable evaluation for every agent behavior. No change ships unless it
passes the regression suite.

## Layout

- `scenarios/` — synthetic customer environments with deterministic users,
  assets, and known ground truth; seeded attacks (credential stuffing,
  token theft, phishing, misconfiguration) mixed with benign noise
- `evaluators/` — one binary evaluator per failure mode; objective failures
  use code checks, judgment calls use validated LLM judges
- `datasets/` — replayable incident datasets and labeled traces

## Process

1. Error analysis on full traces until no new binary failure modes appear
   (target: 60+ labeled traces, 5 to 8 modes)
2. One evaluator per failure mode; test split read once, then frozen
3. Fixes go to the cheapest effective layer: prompt, tool design, harness,
   then model

## Safety scoring

Safety-critical behaviors (never act out of scope, never skip approval) are
scored with pass^k: they must hold on all k repeated runs. Capability metrics
like detection rate use pass@k.
