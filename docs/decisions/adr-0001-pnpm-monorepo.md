# ADR-0001: pnpm workspaces monorepo

Date: 2026-12-08
Status: Accepted

## Context

The codebase spans TypeScript (dashboard, API, policy engine, gateway,
packages) and Python (agent workers). Both live in one product and must
evolve together for a solo founder shipping fast. Options: pnpm workspaces,
Turborepo, or separate repos per service.

## Decision

Use pnpm workspaces with `apps/*` and `packages/*`. Add Turborepo later only
if build times become a problem.

## Consequences

- One clone, one install, atomic cross-language changes
- Workspace dependency wiring via `workspace:*`
- Turborepo can be layered on later without restructuring
- Python is not managed by pnpm; it uses uv/pip with its own pyproject
