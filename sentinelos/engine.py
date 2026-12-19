"""SentinelOS Detection Engine - reads events from Kafka, runs rules, publishes alerts."""

import json

from confluent_kafka import Consumer, Producer

from sentinelos import __version__, config
from sentinelos.detection.rules import BruteForceRule, NewListeningPortRule, TrafficSpikeRule
from sentinelos.events import Event


def show_alert(alert: Event) -> None:
    """Print an alert so it stands out on the screen."""
    print("!" * 80)
    print(f"🚨 {alert.severity.upper()} ALERT - {alert.event_type}")
    print(f"   {alert.data['description']}")
    print(f"   Host     : {alert.host}")
    print(f"   Evidence : {len(alert.data['evidence'])} event(s)")
    print("!" * 80)


def main() -> None:
    consumer = Consumer(
        {
            "bootstrap.servers": config.KAFKA_BOOTSTRAP_SERVERS,
            "group.id": "sentinel-engine",
            "auto.offset.reset": "earliest",
        }
    )
    consumer.subscribe([config.EVENTS_TOPIC])
    producer = Producer({"bootstrap.servers": config.KAFKA_BOOTSTRAP_SERVERS})
    rules = [BruteForceRule(), NewListeningPortRule(), TrafficSpikeRule()]

    print(
        f"SentinelOS Engine v{__version__} <- Kafka at {config.KAFKA_BOOTSTRAP_SERVERS}, "
        f"reading '{config.EVENTS_TOPIC}', alerts to '{config.ALERTS_TOPIC}' (Ctrl+C to stop)\n"
    )

    processed = 0
    try:
        while True:
            message = consumer.poll(1.0)
            if message is None:
                continue
            if message.error():
                print(f"⚠️  Kafka error: {message.error()}")
                continue

            event = Event(**json.loads(message.value()))
            processed += 1

            for rule in rules:
                alert = rule.check(event)
                if alert is None:
                    continue
                alert.host = event.host
                show_alert(alert)
                producer.produce(config.ALERTS_TOPIC, key=alert.host, value=alert.to_json())

            producer.poll(0)
            if processed % 20 == 0:
                print(f"... {processed} events checked")

    except KeyboardInterrupt:
        print("\nStopping engine...")

    finally:
        consumer.close()
        remaining = producer.flush(10)
        print(f"Engine stopped. Events checked: {processed}. Unsent alerts: {remaining}")


if __name__ == "__main__":
    main()