-- When a device was revoked, Unix seconds, as its revocation says (services/chat/E2EE.md §4.2): what it signed before
-- stays its account's, what the server recorded after is refused. 0 for the rows made before this column: revoked
-- for all time.
ALTER TABLE zeyt_revoked ADD COLUMN revoked_at INTEGER NOT NULL DEFAULT 0;
