"""Detection rules - turn suspicious patterns of events into alerts."""

from collections import defaultdict, deque
from datetime import datetime

from sentinelos.events import Event

SOURCE = "rule_engine"


class BruteForceRule:
    """Alert when one IP address fails to log in too many times, too quickly."""

    def __init__(self, threshold: int = 5, window_seconds: int = 60) -> None:
        self.threshold = threshold
        self.window_seconds = window_seconds
        self.failures = defaultdict(deque)

    def check(self, event: Event) -> Event | None:
        """Look at one event. Return an alert Event if the rule fires, else None."""
        if event.event_type != "auth.failed_login":
            return None

        ip = event.data["src_ip"]
        window = self.failures[ip]
        window.append(event)

        newest = datetime.fromisoformat(event.timestamp)
        while (newest - datetime.fromisoformat(window[0].timestamp)).total_seconds() > self.window_seconds:
            window.popleft()

        if len(window) < self.threshold:
            return None

        alert = Event(
            source=SOURCE,
            event_type="alert.brute_force",
            severity="high",
            data={
                "description": f"Possible brute-force attack: {len(window)} failed logins "
                f"from {ip} within {self.window_seconds} seconds",
                "src_ip": ip,
                "failed_attempts": len(window),
                "users_targeted": sorted({e.data["user"] for e in window}),
                "first_seen": window[0].timestamp,
                "last_seen": window[-1].timestamp,
                "evidence": [e.event_id for e in window],
            },
        )
        window.clear()
        return alert