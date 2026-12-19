"""Settings shared by every SentinelOS component."""

import os

from dotenv import load_dotenv

load_dotenv()

KAFKA_BOOTSTRAP_SERVERS = os.getenv("SENTINEL_KAFKA", "localhost:9092")
EVENTS_TOPIC = os.getenv("SENTINEL_TOPIC", "sentinel-events")
ALERTS_TOPIC = os.getenv("SENTINEL_ALERTS_TOPIC", "sentinel-alerts")

DB_SETTINGS = {
    "host": os.getenv("POSTGRES_HOST", "localhost"),
    "port": int(os.getenv("POSTGRES_PORT", "5432")),
    "user": os.getenv("POSTGRES_USER", "sentinel"),
    "password": os.getenv("POSTGRES_PASSWORD", ""),
    "dbname": os.getenv("POSTGRES_DB", "sentinelos"),
}