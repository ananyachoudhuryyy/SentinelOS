"""System Watcher - collects CPU, memory and process information."""

import psutil

from sentinelos.events import Event

SOURCE = "system_watcher"


def get_system_snapshot() -> dict:
    """Return one reading of overall CPU and memory usage."""
    memory = psutil.virtual_memory()
    return {
        "cpu_percent": psutil.cpu_percent(interval=1),
        "memory_percent": memory.percent,
        "process_count": len(psutil.pids()),
    }


def get_processes() -> list[dict]:
    """Return basic facts about every running process."""
    fields = ["pid", "name", "username", "cpu_percent", "memory_percent"]
    processes = []
    for proc in psutil.process_iter(fields):
        info = proc.info
        info["memory_percent"] = round(info["memory_percent"] or 0, 2)
        processes.append(info)
    return processes


def top_by(processes: list[dict], key: str, limit: int = 5) -> list[dict]:
    """Return the `limit` processes with the highest value for `key`."""
    ranked = sorted(processes, key=lambda p: p[key] or 0, reverse=True)
    return ranked[:limit]


def collect() -> list[Event]:
    """Take one round of readings and return them as events."""
    snapshot = get_system_snapshot()
    processes = get_processes()

    return [
        Event(source=SOURCE, event_type="system.snapshot", data=snapshot),
        Event(
            source=SOURCE,
            event_type="process.top",
            data={
                "by_cpu": top_by(processes, "cpu_percent"),
                "by_memory": top_by(processes, "memory_percent"),
            },
        ),
    ]