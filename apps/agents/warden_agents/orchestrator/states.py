from enum import StrEnum


class IncidentState(StrEnum):
    NEW = "new"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    REMEDIATING = "remediating"
    CLOSED = "closed"


ALLOWED_TRANSITIONS: dict[IncidentState, frozenset[IncidentState]] = {
    IncidentState.NEW: frozenset({IncidentState.INVESTIGATING, IncidentState.CLOSED}),
    IncidentState.INVESTIGATING: frozenset({IncidentState.CONTAINED, IncidentState.CLOSED}),
    IncidentState.CONTAINED: frozenset({IncidentState.REMEDIATING, IncidentState.INVESTIGATING}),
    IncidentState.REMEDIATING: frozenset({IncidentState.CONTAINED, IncidentState.CLOSED}),
    IncidentState.CLOSED: frozenset(),
}
