-- Blocked destinations an administrator decided not to approve. They stay
-- blocked and logged; the overview no longer lists them as open decisions.
-- Without client and group the entry applies to all hosts.
CREATE TABLE ignored (
    id         INTEGER PRIMARY KEY,
    client_id  INTEGER REFERENCES clients (id) ON DELETE CASCADE,
    group_id   INTEGER REFERENCES groups (id) ON DELETE CASCADE,
    kind       TEXT    NOT NULL CHECK (kind IN ('domain', 'wildcard')),
    value      TEXT    NOT NULL,
    note       TEXT    NOT NULL DEFAULT '',
    created_by TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    CHECK (client_id IS NULL OR group_id IS NULL)
);
CREATE UNIQUE INDEX ignored_unique ON ignored (COALESCE(client_id, 0), COALESCE(group_id, 0), kind, value);

-- Open decisions and anomalies read the denied entries of the last day.
CREATE INDEX log_entries_denied_ts ON log_entries (denied, ts_ms);
