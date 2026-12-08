# Tool Gateway

The only path to customer systems. Wraps connectors with:

- Authentication (short-lived, scoped, per-agent credentials)
- Tenant ID enforcement on every call
- Request/response logging to the audit log
- Rate limits and budgets

Only the tool gateway may touch customer systems. Agents never hold
customer credentials directly.
