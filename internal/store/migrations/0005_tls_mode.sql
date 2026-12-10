-- TLS inspection per client becomes a three-way choice:
--   inherit: decrypt when one of the client's groups decrypts
--   bump:    always decrypt (except global exceptions, tunnel ports and
--            "never decrypt" presets)
--   splice:  never decrypt, even when a group decrypts
-- Clients that had decryption switched on keep it; all others inherit,
-- which is what an unchecked switch meant before.
ALTER TABLE clients ADD COLUMN tls_mode TEXT NOT NULL DEFAULT 'inherit'
    CHECK (tls_mode IN ('inherit', 'bump', 'splice'));
UPDATE clients SET tls_mode = 'bump' WHERE tls_bump = 1;
ALTER TABLE clients DROP COLUMN tls_bump;
