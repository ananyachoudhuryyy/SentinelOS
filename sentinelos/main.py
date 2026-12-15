"""Entry point for SentinelOS."""

import time

from sentinelos import __version__
from sentinelos.collectors.system_watcher import get_system_snapshot, get_top_processes


def main() -> None:
    print(f"SentinelOS v{__version__} - System Watcher running (Ctrl+C to stop)\n")

    try:
        while True:
            snap = get_system_snapshot()
            print(
                f"[{snap['timestamp']}] "
                f"CPU {snap['cpu_percent']}% | "
                f"Memory {snap['memory_percent']}% | "
                f"Processes {snap['process_count']}"
            )

            for proc in get_top_processes():
                print(
                    f"    PID {proc['pid']:>6}  "
                    f"{proc['name']:<20}  "
                    f"{(proc['memory_percent'] or 0):5.1f}% mem  "
                    f"user={proc['username']}"
                )

            print()
            time.sleep(5)

    except KeyboardInterrupt:
        print("\nSentinelOS stopped.")


if __name__ == "__main__":
    main()