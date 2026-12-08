# ADR-0002: Single Next.js app for dashboard and API

Date: 2026-12-08
Status: Accepted

## Context

The design doc specifies TypeScript for the API, dashboard, and policy
engine. For v1, a separate API service plus a dashboard app doubles the
deployment and auth surface.

## Decision

Build the dashboard and API in one Next.js app (`apps/web`), with server
routes calling directly into workspace packages. Split into a dedicated API
service only if a customer-hosted deployment or scale requires it.

## Consequences

- Fastest path to the basic dashboard, incidents view, and approvals flow
- One deployment artifact, one session model
- API and UI can drift into each other; mitigate by keeping business logic
  in `packages/`, not in route handlers
- Regulated-bank deployment option may later require extracting the API
