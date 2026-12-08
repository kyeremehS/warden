from warden_agents.orchestrator.states import ALLOWED_TRANSITIONS, IncidentState


def validate_transition(current: IncidentState, proposed: IncidentState) -> bool:
    return proposed in ALLOWED_TRANSITIONS[current]
