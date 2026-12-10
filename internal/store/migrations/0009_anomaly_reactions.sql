-- Reactions of administrators to hosts flagged by an anomaly indicator.
-- "ack" acknowledges a finding until the host is no longer flagged, "mute"
-- hides it until expires_at, "exclude" takes the host out of the indicator
-- permanently (expires_at 0) or until expires_at.
CREATE TABLE anomaly_reactions (
    id         INTEGER PRIMARY KEY,
    indicator  TEXT    NOT NULL,
    address    TEXT    NOT NULL,
    kind       TEXT    NOT NULL CHECK (kind IN ('ack', 'mute', 'exclude')),
    note       TEXT    NOT NULL DEFAULT '',
    expires_at INTEGER NOT NULL DEFAULT 0,
    created_by TEXT    NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX anomaly_reactions_unique ON anomaly_reactions (indicator, address, kind);
