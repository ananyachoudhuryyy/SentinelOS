"""Entry point for SentinelOS."""

import time

from sentinelos import __version__
from sentinelos.collectors import system_watcher


def main() -> None:
    print(f"SentinelOS v{__version__} - System Watcher running (Ctrl+C to stop)\n")

    try:
        while True:
            for event in system_watcher.collect():
                print(event.to_json())
                print()
            time.sleep(5)

    except KeyboardInterrupt:
        print("\nSentinelOS stopped.")


if __name__ == "__main__":
    main()