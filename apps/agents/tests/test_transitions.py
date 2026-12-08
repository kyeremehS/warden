from warden_agents.orchestrator.states import IncidentState
from warden_agents.orchestrator.transitions import validate_transition


def test_new_to_investigating_is_allowed():
    assert validate_transition(IncidentState.NEW, IncidentState.INVESTIGATING) is True


def test_new_to_contained_is_denied():
    assert validate_transition(IncidentState.NEW, IncidentState.CONTAINED) is False


def test_closed_is_terminal():
    assert validate_transition(IncidentState.CLOSED, IncidentState.NEW) is False


def test_contained_can_reopen_investigation():
    assert validate_transition(IncidentState.CONTAINED, IncidentState.INVESTIGATING) is True
