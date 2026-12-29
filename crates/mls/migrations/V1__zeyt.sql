-- Zeyt's tables beside OpenMLS's own (PROTOCOL.md §11). The whole database is SQLCipher: nothing here is in the clear
-- on disk. Applied migrations are never edited.

-- This device: its certificate, the public half of its MLS signature key (the private half is in OpenMLS's
-- signature_keys) and the server's external-sender key the app shipped with.
CREATE TABLE zeyt_device (
    id            INTEGER PRIMARY KEY CHECK (id = 1),
    cert          BLOB NOT NULL,
    signer_public BLOB NOT NULL,
    server_key    BLOB NOT NULL
) STRICT;

-- Devices whose revocation this device has seen: never accepted as leaves.
CREATE TABLE zeyt_revoked (
    account_id TEXT NOT NULL,
    device_id  BLOB NOT NULL,
    PRIMARY KEY (account_id, device_id)
) STRICT, WITHOUT ROWID;

-- What Zeyt keeps per group beside OpenMLS's state: the content ring, the ring of a commit the server has not
-- accepted yet, and the epoch of the last removal (content waits for a ring made at or after it).
CREATE TABLE zeyt_groups (
    group_id      BLOB PRIMARY KEY,
    ring          BLOB,
    pending_ring  BLOB,
    removal_epoch INTEGER NOT NULL
) STRICT;
