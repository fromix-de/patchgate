-- Tables of patchGate, next to those of the core (libgate, store).

-- TLS inspection of a client:
--   inherit: decrypt when one of the client's groups decrypts
--   bump:    always decrypt (except global exceptions, tunnel ports and
--            "never decrypt" presets)
--   splice:  never decrypt, even when a group decrypts
ALTER TABLE clients ADD COLUMN tls_mode TEXT NOT NULL DEFAULT 'inherit'
    CHECK (tls_mode IN ('inherit', 'bump', 'splice'));
ALTER TABLE groups ADD COLUMN tls_bump INTEGER NOT NULL DEFAULT 0;

-- tls_mode applies to the destinations of the preset:
--   inherit: as the client or group says
--   bump:    always decrypt (with the same exceptions as above)
--   splice:  never decrypt
CREATE TABLE presets (
    id          INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL UNIQUE,
    description TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL,
    tls_mode    TEXT    NOT NULL DEFAULT 'inherit' CHECK (tls_mode IN ('inherit', 'bump', 'splice'))
);

CREATE TABLE preset_rules (
    id        INTEGER PRIMARY KEY,
    preset_id INTEGER NOT NULL REFERENCES presets (id) ON DELETE CASCADE,
    kind      TEXT    NOT NULL CHECK (kind IN ('domain', 'wildcard', 'url', 'prefix')),
    value     TEXT    NOT NULL,
    note      TEXT    NOT NULL DEFAULT '',
    UNIQUE (preset_id, kind, value)
);

CREATE TABLE preset_assignments (
    id         INTEGER PRIMARY KEY,
    preset_id  INTEGER NOT NULL REFERENCES presets (id) ON DELETE CASCADE,
    client_id  INTEGER REFERENCES clients (id) ON DELETE CASCADE,
    group_id   INTEGER REFERENCES groups (id) ON DELETE CASCADE,
    created_by TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    CHECK ((client_id IS NULL) <> (group_id IS NULL)),
    UNIQUE (preset_id, client_id),
    UNIQUE (preset_id, group_id)
);

-- port and protocol override the port table for this rule. tls_bump: a domain
-- or wildcard rule asks for its destination to be decrypted (all paths
-- allowed), even when the client or group does not decrypt. "Never" still
-- wins: tunnel rules and ports, global exceptions, "never decrypt" presets
-- and clients with TLS mode "splice" are passed through.
CREATE TABLE rules (
    id         INTEGER PRIMARY KEY,
    client_id  INTEGER REFERENCES clients (id) ON DELETE CASCADE,
    group_id   INTEGER REFERENCES groups (id) ON DELETE CASCADE,
    kind       TEXT    NOT NULL CHECK (kind IN ('domain', 'wildcard', 'url', 'prefix')),
    value      TEXT    NOT NULL,
    port       INTEGER NOT NULL DEFAULT 0 CHECK (port BETWEEN 0 AND 65535),
    protocol   TEXT    NOT NULL DEFAULT '' CHECK (protocol IN ('', 'http', 'https', 'ftp', 'tunnel')),
    expires_at INTEGER,
    created_by TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    tls_bump   INTEGER NOT NULL DEFAULT 0 CHECK (tls_bump IN (0, 1)),
    CHECK ((client_id IS NULL) <> (group_id IS NULL)),
    CHECK ((port = 0) = (protocol = ''))
);
CREATE INDEX rules_client ON rules (client_id);
CREATE INDEX rules_group ON rules (group_id);
CREATE INDEX rules_expires ON rules (expires_at) WHERE expires_at IS NOT NULL;

-- Destinations that are never decrypted, for every client.
CREATE TABLE tls_exceptions (
    id         INTEGER PRIMARY KEY,
    kind       TEXT    NOT NULL CHECK (kind IN ('domain', 'wildcard')),
    value      TEXT    NOT NULL,
    note       TEXT    NOT NULL DEFAULT '',
    created_by TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE (kind, value)
);

-- Allowed destination ports and the protocol expected on them.
CREATE TABLE ports (
    port     INTEGER PRIMARY KEY CHECK (port BETWEEN 1 AND 65535),
    protocol TEXT    NOT NULL CHECK (protocol IN ('http', 'https', 'ftp', 'tunnel')),
    note     TEXT    NOT NULL DEFAULT ''
);

CREATE TABLE log_entries (
    id          INTEGER PRIMARY KEY,
    ts_ms       INTEGER NOT NULL,
    elapsed_ms  INTEGER NOT NULL,
    client_ip   TEXT    NOT NULL,
    result_code TEXT    NOT NULL,
    http_status INTEGER NOT NULL,
    method      TEXT    NOT NULL,
    url         TEXT    NOT NULL,
    host        TEXT    NOT NULL,
    mime        TEXT    NOT NULL,
    denied      INTEGER NOT NULL,
    bump_mode   TEXT    NOT NULL DEFAULT '-',
    err_code    TEXT    NOT NULL DEFAULT '-'
);
CREATE INDEX log_entries_ts ON log_entries (ts_ms);
CREATE INDEX log_entries_client ON log_entries (client_ip, id);
CREATE INDEX log_entries_denied ON log_entries (denied, id);
-- Open decisions and anomalies read the denied entries of the last day.
CREATE INDEX log_entries_denied_ts ON log_entries (denied, ts_ms);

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

-- tls: how the connection was handled, empty without TLS inspection.
CREATE TABLE stats_results (
    hour        INTEGER NOT NULL,
    result_code TEXT    NOT NULL,
    method      TEXT    NOT NULL,
    denied      INTEGER NOT NULL,
    tls         TEXT    NOT NULL DEFAULT '',
    requests    INTEGER NOT NULL,
    PRIMARY KEY (hour, result_code, method, denied, tls)
) WITHOUT ROWID;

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

-- Blocked destinations marked as done in "Open". Denied requests to host up
-- to log entry until_id no longer count as open; newer ones do again.
CREATE TABLE dismissed (
    host       TEXT    PRIMARY KEY,
    until_id   INTEGER NOT NULL,
    created_by TEXT    NOT NULL,
    created_at INTEGER NOT NULL
);
