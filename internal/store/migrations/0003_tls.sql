-- TLS inspection (SSL-Bump), port/protocol table, prefix rules and rule
-- level port/protocol overrides.

-- Rules: new kind "prefix" and an optional port/protocol override.
CREATE TABLE rules_new (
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
    CHECK ((client_id IS NULL) <> (group_id IS NULL)),
    CHECK ((port = 0) = (protocol = ''))
);
INSERT INTO rules_new (id, client_id, group_id, kind, value, expires_at, created_by, created_at)
SELECT id, client_id, group_id, kind, value, expires_at, created_by, created_at FROM rules;
DROP TABLE rules;
ALTER TABLE rules_new RENAME TO rules;
CREATE INDEX rules_client ON rules (client_id);
CREATE INDEX rules_group ON rules (group_id);
CREATE INDEX rules_expires ON rules (expires_at) WHERE expires_at IS NOT NULL;

CREATE TABLE preset_rules_new (
    id        INTEGER PRIMARY KEY,
    preset_id INTEGER NOT NULL REFERENCES presets (id) ON DELETE CASCADE,
    kind      TEXT    NOT NULL CHECK (kind IN ('domain', 'wildcard', 'url', 'prefix')),
    value     TEXT    NOT NULL,
    note      TEXT    NOT NULL DEFAULT '',
    UNIQUE (preset_id, kind, value)
);
INSERT INTO preset_rules_new (id, preset_id, kind, value, note)
SELECT id, preset_id, kind, value, note FROM preset_rules;
DROP TABLE preset_rules;
ALTER TABLE preset_rules_new RENAME TO preset_rules;

-- TLS decisions.
ALTER TABLE clients ADD COLUMN tls_bump INTEGER NOT NULL DEFAULT 0;
ALTER TABLE groups ADD COLUMN tls_bump INTEGER NOT NULL DEFAULT 0;
ALTER TABLE presets ADD COLUMN tls_no_bump INTEGER NOT NULL DEFAULT 0;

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

-- Log fields of the extended log format.
ALTER TABLE log_entries ADD COLUMN bump_mode TEXT NOT NULL DEFAULT '-';
ALTER TABLE log_entries ADD COLUMN err_code TEXT NOT NULL DEFAULT '-';

-- Statistics by TLS handling.
CREATE TABLE stats_results_new (
    hour        INTEGER NOT NULL,
    result_code TEXT    NOT NULL,
    method      TEXT    NOT NULL,
    denied      INTEGER NOT NULL,
    tls         TEXT    NOT NULL DEFAULT '',
    requests    INTEGER NOT NULL,
    PRIMARY KEY (hour, result_code, method, denied, tls)
) WITHOUT ROWID;
INSERT INTO stats_results_new (hour, result_code, method, denied, tls, requests)
SELECT hour, result_code, method, denied, '', requests FROM stats_results;
DROP TABLE stats_results;
ALTER TABLE stats_results_new RENAME TO stats_results;
