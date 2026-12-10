CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    username      TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    role          TEXT    NOT NULL CHECK (role IN ('admin', 'viewer')),
    language      TEXT    NOT NULL DEFAULT '',
    created_at    INTEGER NOT NULL
);

CREATE TABLE clients (
    id             INTEGER PRIMARY KEY,
    address        TEXT    NOT NULL UNIQUE,
    alias          TEXT    NOT NULL DEFAULT '',
    ptr            TEXT    NOT NULL DEFAULT '',
    ptr_expires_at INTEGER NOT NULL DEFAULT 0,
    created_at     INTEGER NOT NULL,
    last_seen_at   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE groups (
    id          INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL UNIQUE,
    description TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL
);

CREATE TABLE client_groups (
    client_id INTEGER NOT NULL REFERENCES clients (id) ON DELETE CASCADE,
    group_id  INTEGER NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    PRIMARY KEY (client_id, group_id)
);
CREATE INDEX client_groups_group ON client_groups (group_id);

CREATE TABLE presets (
    id          INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL UNIQUE,
    description TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE TABLE preset_rules (
    id        INTEGER PRIMARY KEY,
    preset_id INTEGER NOT NULL REFERENCES presets (id) ON DELETE CASCADE,
    kind      TEXT    NOT NULL CHECK (kind IN ('domain', 'wildcard', 'url')),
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

CREATE TABLE rules (
    id         INTEGER PRIMARY KEY,
    client_id  INTEGER REFERENCES clients (id) ON DELETE CASCADE,
    group_id   INTEGER REFERENCES groups (id) ON DELETE CASCADE,
    kind       TEXT    NOT NULL CHECK (kind IN ('domain', 'wildcard', 'url')),
    value      TEXT    NOT NULL,
    expires_at INTEGER,
    created_by TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    CHECK ((client_id IS NULL) <> (group_id IS NULL))
);
CREATE INDEX rules_client ON rules (client_id);
CREATE INDEX rules_group ON rules (group_id);
CREATE INDEX rules_expires ON rules (expires_at) WHERE expires_at IS NOT NULL;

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
    denied      INTEGER NOT NULL
);
CREATE INDEX log_entries_ts ON log_entries (ts_ms);
CREATE INDEX log_entries_client ON log_entries (client_ip, id);
CREATE INDEX log_entries_denied ON log_entries (denied, id);

CREATE TABLE audit_log (
    id          INTEGER PRIMARY KEY,
    ts          INTEGER NOT NULL,
    username    TEXT    NOT NULL,
    remote_addr TEXT    NOT NULL,
    action      TEXT    NOT NULL,
    details     TEXT    NOT NULL
);
CREATE INDEX audit_log_ts ON audit_log (ts);
