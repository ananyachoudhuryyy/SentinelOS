"""Settings shared by every SentinelOS component."""

import os

KAFKA_BOOTSTRAP_SERVERS = os.getenv("SENTINEL_KAFKA", "localhost:9092")
EVENTS_TOPIC = os.getenv("SENTINEL_TOPIC", "sentinel-events")

ALERTS_TOPIC = os.getenv("SENTINEL_ALERTS_TOPIC", "sentinel-alerts")