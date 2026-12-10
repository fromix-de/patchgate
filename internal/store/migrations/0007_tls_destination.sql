-- TLS inspection per destination.
--
-- rules.tls_bump: a domain or wildcard rule of a client or group can ask for
-- its destination to be decrypted (all paths allowed), even when the
-- client or group does not decrypt. "Never" still wins: tunnel rules and
-- ports, global exceptions, "never decrypt" presets and clients with TLS
-- mode "splice" are passed through.
ALTER TABLE rules ADD COLUMN tls_bump INTEGER NOT NULL DEFAULT 0 CHECK (tls_bump IN (0, 1));

-- presets.tls_mode replaces the "never decrypt" switch with a three-way
-- choice for the preset's destinations:
--   inherit: as the client or group says
--   bump:    always decrypt (with the same "never wins" order as above)
--   splice:  never decrypt
ALTER TABLE presets ADD COLUMN tls_mode TEXT NOT NULL DEFAULT 'inherit'
    CHECK (tls_mode IN ('inherit', 'bump', 'splice'));
UPDATE presets SET tls_mode = 'splice' WHERE tls_no_bump = 1;
ALTER TABLE presets DROP COLUMN tls_no_bump;
