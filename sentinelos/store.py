"""SentinelOS Storage Writer - saves events and alerts from Kafka into PostgreSQL."""

import json

import psycopg
from confluent_kafka import Consumer
from psycopg.types.json import Jsonb

from sentinelos import __version__, config

TABLES = {config.EVENTS_TOPIC: "events", config.ALERTS_TOPIC: "alerts"}


def insert_sql(table: str) -> str:
    """Build the INSERT statement for one table."""
    return f"""
        INSERT INTO {table} (event_id, event_type, source, severity, host, timestamp, data)
        VALUES (%(event_id)s, %(event_type)s, %(source)s, %(severity)s,
                %(host)s, %(timestamp)s, %(data)s)
        ON CONFLICT (event_id) DO NOTHING
    """


def main() -> None:
    consumer = Consumer(
        {
            "bootstrap.servers": config.KAFKA_BOOTSTRAP_SERVERS,
            "group.id": "sentinel-storage",
            "auto.offset.reset": "earliest",
            "enable.auto.commit": False,
        }
    )
    consumer.subscribe(list(TABLES))

    saved = 0
    with psycopg.connect(**config.DB_SETTINGS) as conn:
        print(
            f"SentinelOS Storage v{__version__}: Kafka {list(TABLES)} -> "
            f"PostgreSQL '{config.DB_SETTINGS['dbname']}' (Ctrl+C to stop)\n"
        )
        try:
            while True:
                message = consumer.poll(1.0)
                if message is None:
                    continue
                if message.error():
                    print(f"⚠️  Kafka error: {message.error()}")
                    continue

                row = json.loads(message.value())
                row["data"] = Jsonb(row["data"])
                table = TABLES[message.topic()]

                conn.execute(insert_sql(table), row)
                conn.commit()
                consumer.commit(message=message, asynchronous=False)

                saved += 1
                if table == "alerts":
                    print(f"💾 saved alert: {row['event_type']}")
                elif saved % 50 == 0:
                    print(f"... {saved} rows saved")

        except KeyboardInterrupt:
            print("\nStopping storage writer...")

        finally:
            consumer.close()
            print(f"Storage stopped. Rows saved this run: {saved}")


if __name__ == "__main__":
    main()