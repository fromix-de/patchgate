-- Hourly aggregates for the dashboard. They are written together with the
-- raw log entries and kept independently of the log retention.
-- hour is the Unix time (seconds) of the start of the hour.

CREATE TABLE stats_traffic (
    hour      INTEGER NOT NULL,
    client_ip TEXT    NOT NULL,
    host      TEXT    NOT NULL,
    denied    INTEGER NOT NULL,
    requests  INTEGER NOT NULL,
    PRIMARY KEY (hour, client_ip, host, denied)
) WITHOUT ROWID;

CREATE TABLE stats_results (
    hour        INTEGER NOT NULL,
    result_code TEXT    NOT NULL,
    method      TEXT    NOT NULL,
    denied      INTEGER NOT NULL,
    requests    INTEGER NOT NULL,
    PRIMARY KEY (hour, result_code, method, denied)
) WITHOUT ROWID;

-- Backfill from the log entries that are still stored.
INSERT INTO stats_traffic (hour, client_ip, host, denied, requests)
SELECT (ts_ms / 3600000) * 3600, client_ip, host, denied, COUNT(*)
FROM log_entries
GROUP BY 1, 2, 3, 4;

INSERT INTO stats_results (hour, result_code, method, denied, requests)
SELECT (ts_ms / 3600000) * 3600, result_code, method, denied, COUNT(*)
FROM log_entries
GROUP BY 1, 2, 3, 4;
