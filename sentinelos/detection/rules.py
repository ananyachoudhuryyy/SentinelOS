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



SUSPICIOUS_PORTS = {4444, 1337, 31337, 6667}


class NewListeningPortRule:
    """Alert when a port starts listening that wasn't listening before."""

    def __init__(self) -> None:
        self.known_ports = None

    def check(self, event: Event) -> Event | None:
        if event.event_type != "network.connections":
            return None

        current_ports = set(event.data["listening_ports"])

        if self.known_ports is None:
            self.known_ports = current_ports
            return None

        new_ports = current_ports - self.known_ports
        self.known_ports = self.known_ports | new_ports

        if not new_ports:
            return None

        listeners = {int(p): info for p, info in event.data.get("listeners", {}).items()}
        details = [{"port": port, **listeners.get(port, {})} for port in sorted(new_ports)]
        suspicious = sorted(new_ports & SUSPICIOUS_PORTS)

        return Event(
            source=SOURCE,
            event_type="alert.new_listening_port",
            severity="high" if suspicious else "medium",
            data={
                "description": f"New listening port(s) opened: {sorted(new_ports)}"
                + (f" - known attack-tool port(s): {suspicious}" if suspicious else ""),
                "new_ports": details,
                "evidence": [event.event_id],
            },
        )


class TrafficSpikeRule:
    """Alert when outbound traffic is far above its recent normal level."""

    def __init__(self, multiplier: float = 10, min_kb_per_sec: float = 1024, history: int = 12) -> None:
        self.multiplier = multiplier
        self.min_kb_per_sec = min_kb_per_sec
        self.recent = deque(maxlen=history)

    def check(self, event: Event) -> Event | None:
        if event.event_type != "network.traffic":
            return None

        sent = event.data["kb_sent_per_sec"]

        if len(self.recent) < 5:
            self.recent.append(sent)
            return None

        baseline = sum(self.recent) / len(self.recent)
        limit = max(baseline * self.multiplier, self.min_kb_per_sec)

        if sent <= limit:
            self.recent.append(sent)
            return None

        return Event(
            source=SOURCE,
            event_type="alert.traffic_spike",
            severity="medium",
            data={
                "description": f"Outbound traffic spike: {sent:.0f} KB/s sent, "
                f"normal is about {baseline:.0f} KB/s",
                "kb_sent_per_sec": sent,
                "baseline_kb_per_sec": round(baseline, 1),
                "limit_kb_per_sec": round(limit, 1),
                "evidence": [event.event_id],
            },
        )