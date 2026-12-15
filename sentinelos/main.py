"""Entry point for SentinelOS."""

import json
import time

from sentinelos import __version__
from sentinelos.collectors import system_watcher
from sentinelos.collectors.log_watcher import LogWatcher
from sentinelos.events import Event


def show(event: Event) -> None:
    """Print one event as a short, readable line."""
    details = json.dumps(event.data)
    if len(details) > 90:
        details = details[:90] + "..."
    print(f"{event.timestamp}  {event.severity.upper():<6} {event.event_type:<20} {details}")


def main() -> None:
    print(f"SentinelOS v{__version__} - watching system and SSH logins (Ctrl+C to stop)\n")

    log_watcher = LogWatcher()

    try:
        while True:
            events = system_watcher.collect() + log_watcher.collect()
            for event in events:
                show(event)
            print()
            time.sleep(5)

    except KeyboardInterrupt:
        print("\nSentinelOS stopped.")


if __name__ == "__main__":
    main()