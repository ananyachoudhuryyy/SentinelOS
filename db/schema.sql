-- Every event from every collector
CREATE TABLE IF NOT EXISTS events (
    event_id   UUID PRIMARY KEY,
    event_type TEXT NOT NULL,
    source     TEXT NOT NULL,
    severity   TEXT NOT NULL,
    host       TEXT NOT NULL,
    timestamp  TIMESTAMPTZ NOT NULL,
    data       JSONB NOT NULL
);

-- Alerts raised by the detection engine
CREATE TABLE IF NOT EXISTS alerts (
    event_id   UUID PRIMARY KEY,
    event_type TEXT NOT NULL,
    source     TEXT NOT NULL,
    severity   TEXT NOT NULL,
    host       TEXT NOT NULL,
    timestamp  TIMESTAMPTZ NOT NULL,
    data       JSONB NOT NULL,
    status     TEXT NOT NULL DEFAULT 'open'
);

CREATE INDEX IF NOT EXISTS events_time_idx ON events (timestamp DESC);
CREATE INDEX IF NOT EXISTS events_type_idx ON events (event_type);
CREATE INDEX IF NOT EXISTS alerts_time_idx ON alerts (timestamp DESC);