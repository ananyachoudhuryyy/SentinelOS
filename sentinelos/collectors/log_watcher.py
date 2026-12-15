"""Log Watcher - reads SSH login events from the Linux journal (journald)."""

import json
import re
import subprocess
from datetime import datetime, timezone

from sentinelos.events import Event

SOURCE = "log_watcher"

FAILED_LOGIN = re.compile(
    r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
SUCCESSFUL_LOGIN = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)


def journal_time(entry: dict) -> str:
    """Convert journald's timestamp (microseconds since 1970) to ISO text in UTC."""
    microseconds = int(entry["__REALTIME_TIMESTAMP"])
    moment = datetime.fromtimestamp(microseconds / 1_000_000, tz=timezone.utc)
    return moment.isoformat(timespec="seconds")


def entry_to_event(entry: dict) -> Event | None:
    """Turn one journal entry into an Event, or None if it isn't interesting."""
    message = entry.get("MESSAGE")
    if not isinstance(message, str):
        return None

    match = FAILED_LOGIN.search(message)
    if match:
        return Event(
            source=SOURCE,
            event_type="auth.failed_login",
            severity="low",
            timestamp=journal_time(entry),
            data={
                "user": match["user"],
                "src_ip": match["ip"],
                "src_port": int(match["port"]),
                "invalid_user": match.group(1) is not None,
                "message": message,
            },
        )

    match = SUCCESSFUL_LOGIN.search(message)
    if match:
        return Event(
            source=SOURCE,
            event_type="auth.login_success",
            severity="info",
            timestamp=journal_time(entry),
            data={
                "user": match["user"],
                "src_ip": match["ip"],
                "src_port": int(match["port"]),
                "method": match["method"],
                "message": message,
            },
        )

    return None


class LogWatcher:
    """Reads new journal entries for one service each time collect() is called."""

    def __init__(self, unit: str = "ssh") -> None:
        self.unit = unit
        self.cursor = None
        self.started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def read_new_entries(self) -> list[dict]:
        """Ask journalctl for entries we haven't seen yet."""
        command = ["journalctl", "-u", self.unit, "-o", "json", "--no-pager"]
        if self.cursor:
            command += ["--after-cursor", self.cursor]
        else:
            command += ["--since", self.started_at]

        result = subprocess.run(command, capture_output=True, text=True)

        entries = []
        for line in result.stdout.splitlines():
            if line.startswith("{"):
                entries.append(json.loads(line))

        if entries:
            self.cursor = entries[-1]["__CURSOR"]
        return entries

    def collect(self) -> list[Event]:
        """Return new login events as a list of Events."""
        events = []
        for entry in self.read_new_entries():
            event = entry_to_event(entry)
            if event is not None:
                events.append(event)
        return events