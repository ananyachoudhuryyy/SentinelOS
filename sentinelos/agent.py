"""SentinelOS Agent - collects events and publishes them to Kafka."""

import time

from confluent_kafka import Producer

from sentinelos import __version__, config
from sentinelos.collectors import system_watcher
from sentinelos.collectors.log_watcher import LogWatcher
from sentinelos.collectors.network_watcher import NetworkWatcher


def delivery_report(error, message) -> None:
    """Kafka calls this for every message, to say whether it was stored."""
    if error is not None:
        print(f"❌ Delivery failed: {error}")


def main() -> None:
    producer = Producer({"bootstrap.servers": config.KAFKA_BOOTSTRAP_SERVERS})
    log_watcher = LogWatcher()
    network_watcher = NetworkWatcher()

    print(
        f"SentinelOS Agent v{__version__} -> Kafka at {config.KAFKA_BOOTSTRAP_SERVERS}, "
        f"topic '{config.EVENTS_TOPIC}' (Ctrl+C to stop)\n"
    )

    try:
        while True:
            events = (
                system_watcher.collect()
                + network_watcher.collect()
                + log_watcher.collect()
            )
            for event in events:
                producer.produce(
                    config.EVENTS_TOPIC,
                    key=event.host,
                    value=event.to_json(),
                    callback=delivery_report,
                )
            producer.poll(0)

            types = ", ".join(event.event_type for event in events)
            print(f"{time.strftime('%H:%M:%S')}  sent {len(events)} events: {types}")
            time.sleep(5)

    except KeyboardInterrupt:
        print("\nStopping agent...")

    finally:
        remaining = producer.flush(10)
        print(f"Agent stopped. Unsent messages: {remaining}")


if __name__ == "__main__":
    main()