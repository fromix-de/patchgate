-- System events (Squid rejected a configuration, TLS inspection not in
-- effect, ...) as they occur, for the daily notification. Repeats of the
-- same event within one hour are counted in one row.
CREATE TABLE system_events (
    id       INTEGER PRIMARY KEY,
    kind     TEXT    NOT NULL,
    detail   TEXT    NOT NULL DEFAULT '',
    hour     INTEGER NOT NULL,
    first_at INTEGER NOT NULL,
    last_at  INTEGER NOT NULL,
    count    INTEGER NOT NULL DEFAULT 1
);
CREATE UNIQUE INDEX system_events_unique ON system_events (kind, detail, hour);
CREATE INDEX system_events_last_at ON system_events (last_at);
