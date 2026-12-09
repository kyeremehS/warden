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
