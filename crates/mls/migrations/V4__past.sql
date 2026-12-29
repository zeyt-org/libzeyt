-- What an account keeps to read with after its account key was replaced (PROTOCOL.md §9.6): its groups of the earlier
-- key, which it left for good, and the copy keys of its earlier keys. Nothing here writes or joins anything.
CREATE TABLE zeyt_past_groups (
    group_id BLOB PRIMARY KEY,
    content  BLOB NOT NULL
) STRICT;

CREATE TABLE zeyt_past_copy_keys (
    account_key_version INTEGER PRIMARY KEY,
    secret              BLOB NOT NULL
) STRICT;

-- The revocations this device has seen, as they were signed: the earliest of each device by each account key. What the
-- account keeps of its earlier groups goes with them, and whoever reads it checks them again.
CREATE TABLE zeyt_revocations (
    account_id  TEXT NOT NULL,
    device_id   BLOB NOT NULL,
    account_key BLOB NOT NULL,
    revocation  BLOB NOT NULL,
    PRIMARY KEY (account_id, device_id, account_key)
) STRICT;

-- How many revocations of its account's devices this device knew when it last began to read the group's log and came to
-- its end. Behind that, a device may have come in that was revoked since: nothing is sealed before the group is read.
ALTER TABLE zeyt_groups ADD COLUMN read_revocations INTEGER NOT NULL DEFAULT 0;
