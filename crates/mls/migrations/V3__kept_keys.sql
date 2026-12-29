-- The copy of the ring's keys (PROTOCOL.md §9.5). `kept`: keys restored while some version is still missing; they open
-- what they sealed, and nothing is written with them. Empty once the group has its whole ring. `restored`: the ring
-- itself was put together from copies, so nothing is written until there is a version made after that.
ALTER TABLE zeyt_groups ADD COLUMN kept BLOB;
ALTER TABLE zeyt_groups ADD COLUMN restored INTEGER NOT NULL DEFAULT 0;
-- The request the server has not answered yet (a new group, this device's way in, a commit): after a lost answer or a
-- crash it is sent again as it was. Written in the transaction of the change it belongs to.
ALTER TABLE zeyt_groups ADD COLUMN outgoing BLOB;
-- A new random number with every write of the group: whoever holds it with another one holds its past, and writes
-- nothing.
ALTER TABLE zeyt_groups ADD COLUMN stamp INTEGER NOT NULL DEFAULT 0;
