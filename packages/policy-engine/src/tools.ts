export const TOOL_TIERS = {
  query_logs: 0,
  lookup_asset: 0,
  lookup_user: 0,
  check_reputation: 0,
  fetch_related_events: 0,
  list_findings: 0,
  misconfig_check: 1,
  credential_policy_check: 1,
  detection_rule_replay: 1,
  phishing_drill_send: 1,
  block_ip: 1,
  add_monitoring: 1,
  revoke_token: 1,
  rotate_key: 1,
  open_ticket: 1,
  notify_team: 1,
  isolate_host: 2,
  disable_account: 2,
  quarantine_email: 2,
  delete_data: 3,
  wipe_device: 3,
} as const;

export type ToolName = keyof typeof TOOL_TIERS;

export type ToolTier = (typeof TOOL_TIERS)[ToolName];

export const AGENT_TOOLS = {
  detector: [
    "query_logs",
    "lookup_asset",
    "check_reputation",
    "fetch_related_events",
  ],
  responder: [
    "query_logs",
    "lookup_asset",
    "lookup_user",
    "check_reputation",
    "fetch_related_events",
    "list_findings",
    "block_ip",
    "add_monitoring",
    "revoke_token",
    "rotate_key",
    "open_ticket",
    "notify_team",
    "isolate_host",
    "disable_account",
    "quarantine_email",
  ],
  tester: [
    "query_logs",
    "lookup_asset",
    "lookup_user",
    "fetch_related_events",
    "list_findings",
    "misconfig_check",
    "credential_policy_check",
    "detection_rule_replay",
    "phishing_drill_send",
  ],
} as const satisfies Record<string, readonly ToolName[]>;
