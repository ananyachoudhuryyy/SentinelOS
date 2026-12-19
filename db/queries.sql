-- q1 : What has SentinelOS seen?
SELECT event_type, count(*) FROM events GROUP BY event_type ORDER BY count(*) DESC;

-- q2 : What has SentinelOS alerted on?
SELECT timestamp, severity, status, data->>'description' AS description
FROM alerts ORDER BY timestamp DESC;

--q3 : Peak CPU in last hour
SELECT max((data->>'cpu_percent')::float) AS peak_cpu
FROM events
WHERE event_type = 'system.snapshot' AND timestamp > now() - interval '1 hour';

--q4 : evidence track

SELECT a.data->>'description' AS alert, e.timestamp, e.event_type
FROM alerts a
CROSS JOIN LATERAL jsonb_array_elements_text(a.data->'evidence') AS ev(id)
JOIN events e ON e.event_id = ev.id::uuid
WHERE a.event_type = 'alert.new_listening_port';

-- q5: Close an alert

UPDATE alerts SET status = 'closed' WHERE data->>'description' LIKE '%4444%';
SELECT status, count(*) FROM alerts GROUP BY status;