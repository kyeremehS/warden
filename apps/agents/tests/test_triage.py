from warden_agents.detector.triage import triage


def make_event(id: str, action: str, outcome: str, ip: str | None, actor: str) -> dict:
    return {
        "id": id,
        "payload": {"action": action, "outcome": outcome, "sourceIp": ip, "actor": actor},
    }


def test_credential_stuffing_opens_incident_with_evidence():
    event = make_event("e-1", "user.login", "FAILURE", "203.0.113.7", "victim@bank.com")
    related = [
        make_event("e-2", "user.login", "FAILURE", "203.0.113.7", "victim@bank.com"),
        make_event("e-3", "user.login", "FAILURE", "203.0.113.7", "admin@bank.com"),
    ]
    result = triage(event, related)
    assert result is not None
    assert result.severity == 7
    assert "credential stuffing" in result.hypothesis.lower()
    assert set(result.evidence_event_ids) == {"e-1", "e-2", "e-3"}
    assert result.recommended_action == "block_ip"


def test_benign_admin_login_opens_nothing():
    event = make_event("e-10", "user.login", "SUCCESS", "198.51.100.2", "admin@bank.com")
    result = triage(event, [])
    assert result is None


def test_two_failures_is_below_threshold():
    event = make_event("e-20", "user.login", "FAILURE", "203.0.113.8", "u1@bank.com")
    related = [
        make_event("e-21", "user.login", "FAILURE", "203.0.113.8", "u1@bank.com"),
    ]
    assert triage(event, related) is None


def test_password_spraying_across_ips():
    event = make_event("e-30", "user.login", "FAILURE", "203.0.113.10", "cfo@bank.com")
    related = [
        make_event("e-31", "user.login", "FAILURE", "203.0.113.11", "cfo@bank.com"),
        make_event("e-32", "user.login", "FAILURE", "203.0.113.12", "cfo@bank.com"),
    ]
    result = triage(event, related)
    assert result is not None
    assert result.severity == 6
    assert "spraying" in result.hypothesis.lower()


def test_failures_from_other_ips_do_not_match_ip_rule():
    event = make_event("e-40", "user.login", "FAILURE", "203.0.113.9", "u2@bank.com")
    related = [
        make_event("e-41", "user.login", "FAILURE", "203.0.113.99", "u3@bank.com"),
        make_event("e-42", "user.login", "FAILURE", "203.0.113.98", "u4@bank.com"),
    ]
    # No single-IP burst (only 1 failure from this IP) and no single-actor
    # multi-IP pattern (three different actors).
    assert triage(event, related) is None


def test_login_action_matching_is_case_insensitive():
    event = make_event("e-50", "ConsoleLogin", "Failure", "203.0.113.7", "u1@bank.com")
    related = [
        make_event("e-51", "ConsoleLogin", "Failure", "203.0.113.7", "u2@bank.com"),
        make_event("e-52", "ConsoleLogin", "Failure", "203.0.113.7", "u3@bank.com"),
    ]
    result = triage(event, related)
    assert result is not None
    assert result.severity == 7
