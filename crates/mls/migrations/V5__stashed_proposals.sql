-- Server Remove proposals temporarily set aside during a pending commit so discard() survives a restart.
ALTER TABLE zeyt_groups ADD COLUMN stashed_proposals BLOB;
