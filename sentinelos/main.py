"""Entry point for SentinelOS."""

import json
import time

from sentinelos import __version__
from sentinelos.collectors import system_watcher
from sentinelos.collectors.log_watcher import LogWatcher
from sentinelos.collectors.network_watcher import NetworkWatcher
from sentinelos.detection.rules import BruteForceRule
from sentinelos.events import Event


def show(event: Event) -> None:
    """Print one event as a short, readable line."""
    details = json.dumps(event.data)
    if len(details) > 90:
        details = details[:90] + "..."
    print(f"{event.timestamp}  {event.severity.upper():<6} {event.event_type:<20} {details}")


def show_alert(alert: Event) -> None:
    """Print an alert so it stands out."""
    print()
    print("!" * 80)
    print(f"🚨 {alert.severity.upper()} ALERT - {alert.event_type}")
    print(f"   {alert.data['description']}")
    print(f"   Users targeted : {', '.join(alert.data['users_targeted'])}")
    print(f"   First / last   : {alert.data['first_seen']}  ->  {alert.data['last_seen']}")
    print(f"   Evidence       : {len(alert.data['evidence'])} events")
    print("!" * 80)
    print()


def main() -> None:
    print(f"SentinelOS v{__version__} - watching system, network and SSH logins (Ctrl+C to stop)\n")

    log_watcher = LogWatcher()
    brute_force_rule = BruteForceRule(threshold=5, window_seconds=60)

    network_watcher = NetworkWatcher()

    try:
        while True:
            events = (
                system_watcher.collect()
                + network_watcher.collect()
                + log_watcher.collect()
            )

            for event in events:
                show(event)
                alert = brute_force_rule.check(event)
                if alert is not None:
                    show_alert(alert)
            print()
            time.sleep(5)

    except KeyboardInterrupt:
        print("\nSentinelOS stopped.")


if __name__ == "__main__":
    main()