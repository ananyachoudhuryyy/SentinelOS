"""System Watcher - collects CPU, memory and process information."""

from datetime import datetime, timezone #every security event requires 

import psutil


def get_system_snapshot() -> dict:
    """Return one reading of overall CPU and memory usage."""
    memory = psutil.virtual_memory() #asks linux for RAM stats
    return {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "cpu_percent": psutil.cpu_percent(interval=1),
        "memory_percent": memory.percent,
        "process_count": len(psutil.pids()),
    }


def get_top_processes(limit: int = 5) -> list[dict]:
    """Return the processes using the most memory."""
    processes = []
    for proc in psutil.process_iter(["pid", "name", "username", "memory_percent"]):
        processes.append(proc.info)

    processes.sort(key=lambda p: p["memory_percent"] or 0, reverse=True)
    return processes[:limit]