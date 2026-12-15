"""The standard security event format used everywhere in SentinelOS."""

import json
import socket
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone


def _now_utc() -> str:
    """Return the current UTC time as text, e.g. 2026-12-15T07:10:00+00:00."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Event:
    """One security event."""

    source: str
    event_type: str
    data: dict
    severity: str = "info"
    host: str = field(default_factory=socket.gethostname)
    timestamp: str = field(default_factory=_now_utc)
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))

    def to_json(self) -> str:
        """Turn this event into one line of JSON text."""
        return json.dumps(asdict(self))