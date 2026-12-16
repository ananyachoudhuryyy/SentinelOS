"""Network Watcher - collects traffic volume and connection metadata."""

import time
from collections import Counter

import psutil

from sentinelos.events import Event

SOURCE = "network_watcher"


def process_name(pid: int | None) -> str | None:
    """Return the name of the process with this PID, if we're allowed to see it."""
    if pid is None:
        return None
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return None


class NetworkWatcher:
    """Measures network activity each time collect() is called."""

    def __init__(self) -> None:
        self.last_counters = psutil.net_io_counters()
        self.last_time = time.time()

    def get_traffic(self) -> dict:
        """Return how fast data was sent and received since the last call."""
        counters = psutil.net_io_counters()
        now = time.time()
        seconds = now - self.last_time

        sent = counters.bytes_sent - self.last_counters.bytes_sent
        received = counters.bytes_recv - self.last_counters.bytes_recv

        self.last_counters = counters
        self.last_time = now

        return {
            "kb_sent_per_sec": round(sent / 1024 / seconds, 1),
            "kb_received_per_sec": round(received / 1024 / seconds, 1),
            "seconds_measured": round(seconds, 1),
        }

    def get_connections(self) -> dict:
        """Return listening ports and currently open (established) connections."""
        listening_ports = set()
        established = []
        listeners={}

        for conn in psutil.net_connections(kind="inet"):
            if conn.status == psutil.CONN_LISTEN:
                listening_ports.add(conn.laddr.port)
                listeners[conn.laddr.port] = {
                    "address": conn.laddr.ip,
                    "pid": conn.pid,
                    "process": process_name(conn.pid),
                }
            elif conn.status == psutil.CONN_ESTABLISHED and conn.raddr:
                established.append(
                    {
                        "local_port": conn.laddr.port,
                        "remote_ip": conn.raddr.ip,
                        "remote_port": conn.raddr.port,
                        "pid": conn.pid,
                        "process": process_name(conn.pid),
                    }
                )

        remote_ip_counts = Counter(c["remote_ip"] for c in established)

        return {
            "listening_ports": sorted(listening_ports),
            "listeners": listeners,
            "established_count": len(established),
            "top_remote_ips": remote_ip_counts.most_common(5),
            "established": established,
        }

    def collect(self) -> list[Event]:
        """Take one round of network readings and return them as events."""
        return [
            Event(source=SOURCE, event_type="network.traffic", data=self.get_traffic()),
            Event(source=SOURCE, event_type="network.connections", data=self.get_connections()),
        ]