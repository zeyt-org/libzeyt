// SPDX-License-Identifier: Apache-2.0
//! What a device keeps of its protected chats. The server has only ciphertext, so
//! what the device has opened must not lie in the clear on its disk either: the opened messages, the messages that
//! wait to be sent and the index the search runs on live here, in one SQLCipher database — every page encrypted, the
//! index and the journal included — under a raw 256-bit key from the Keychain or Keystore.
//!
//! The vault knows nothing of what a message is: the app gives each one as bytes of its own making, with the words to
//! find it by. It is a place to keep, not a part of the protocol.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::path::Path;

use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use rusqlite::{Connection, OptionalExtension as _, params};
use zeroize::Zeroizing;

/// What can go wrong.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VaultError {
    /// A wrong argument.
    #[error("invalid {0}")]
    Invalid(&'static str),
    /// The database failed; the text is SQLite's.
    #[error("storage: {0}")]
    Storage(String),
    /// The database does not open with this key (or is not a vault).
    #[error("the key does not open this vault")]
    WrongKey,
    /// The file is broken past its first page. Said by [`Vault::open`] and [`Vault::pending`] alone, and never of a file
    /// that is busy or cannot be read now.
    #[error("the vault is damaged: {0}")]
    Damaged(String),
}

/// The crate's result.
pub type Result<T, E = VaultError> = std::result::Result<T, E>;

fn sql(error: rusqlite::Error) -> VaultError {
    VaultError::Storage(error.to_string())
}

/// What a failure while opening the file, or reading its queue, says of it. Only a page that does not decrypt or is not
/// what it should be is damage; no space, no access and a lock say nothing of the file.
fn opening(error: rusqlite::Error) -> VaultError {
    match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase) => {
            VaultError::Damaged(error.to_string())
        }
        _ => sql(error),
    }
}

/// The HKDF-SHA256 info of the file's key.
const KEY_INFO: &[u8] = b"zeyt-vault-v1";

struct KeyLength;

impl KeyType for KeyLength {
    fn len(&self) -> usize {
        32
    }
}

/// A message as the app keeps it: its id and place in its chat's order, the bytes the app reads it back from, and the
/// words it is found by (empty: not searched).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The message's id in its chat.
    pub id: i64,
    /// Where it stands in the chat: newer is greater.
    pub sort: i64,
    /// The message, as the app wrote it.
    pub body: Vec<u8>,
    /// What the search finds it by.
    pub text: String,
    /// What it is, as the app counts it — bits of its own making (a photo, a file, a voice message, a link): the
    /// lists «Медиа», «Файлы» and the like are read by them ([`Vault::tagged`]). 0: in none.
    pub tags: u32,
}

/// A message the search found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// Its chat.
    pub conversation: i64,
    /// The message, as the app wrote it.
    pub body: Vec<u8>,
}

/// The vault of one account on this device.
#[derive(Debug)]
pub struct Vault {
    connection: Connection,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS messages (
    conversation INTEGER NOT NULL,
    id           INTEGER NOT NULL,
    sort         INTEGER NOT NULL,
    body         BLOB NOT NULL,
    PRIMARY KEY (conversation, id)
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS messages_order ON messages (conversation, sort DESC);
-- The words of each message, for the search: FTS5 inside the same encrypted file. `key` is conversation:id.
CREATE VIRTUAL TABLE IF NOT EXISTS words USING fts5(key UNINDEXED, text, tokenize = 'unicode61 remove_diacritics 2');
CREATE TABLE IF NOT EXISTS pending (
    key   TEXT PRIMARY KEY,
    place INTEGER NOT NULL,
    body  BLOB NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS notes (
    name  TEXT PRIMARY KEY,
    value BLOB NOT NULL
) STRICT;
";

/// The search. `words.key` is taken apart rather than put together from `messages`: only then is each message found by
/// its primary key, and not by reading the whole table for every word found. The bodies are read last, for the page alone.
const SEARCH: &str = "
WITH found AS (
    SELECT CAST(substr(key, 1, instr(key, ':') - 1) AS INTEGER) AS conversation,
           CAST(substr(key, instr(key, ':') + 1) AS INTEGER) AS id
      FROM words WHERE words MATCH ?1
), page AS (
    SELECT m.conversation, m.id, m.sort
      FROM found CROSS JOIN messages m ON m.conversation = found.conversation AND m.id = found.id
     WHERE ?2 IS NULL OR found.conversation = ?2
     ORDER BY m.sort DESC LIMIT ?3 OFFSET ?4
)
SELECT m.conversation, m.body
  FROM page CROSS JOIN messages m ON m.conversation = page.conversation AND m.id = page.id
 ORDER BY page.sort DESC";

impl Vault {
    /// Opens (or makes) the vault at `path` for the device whose 32-byte storage key is `device_key` (the one its MLS
    /// database opens with, kept in the Keychain or Keystore): the file's own key is derived from it, so the two
    /// files never share a key. [`VaultError::WrongKey`] if the key is not this file's; a file that is plain SQLite
    /// is refused rather than read. [`VaultError::Damaged`] if it is broken.
    pub fn open(path: &Path, device_key: &[u8]) -> Result<Self> {
        if device_key.len() != 32 {
            return Err(VaultError::Invalid("vault key"));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        Salt::new(HKDF_SHA256, &[])
            .extract(device_key)
            .expand(&[KEY_INFO], KeyLength)
            .and_then(|okm| okm.fill(key.as_mut()))
            .map_err(|_| VaultError::Storage("hkdf".to_owned()))?;
        let connection = Connection::open(path).map_err(sql)?;
        connection
            .busy_timeout(std::time::Duration::from_secs(10))
            .map_err(sql)?;
        let mut pragma = Zeroizing::new(String::with_capacity(84));
        pragma.push_str("PRAGMA key = \"x'");
        for byte in key.as_ref() {
            use std::fmt::Write as _;
            let _ = write!(&mut *pragma, "{byte:02x}");
        }
        pragma.push_str("'\";");
        connection.execute_batch(&pragma).map_err(sql)?;
        // Without SQLCipher the key pragma is silently ignored and the file would be plain SQLite: refuse instead.
        let cipher: Option<String> = connection
            .query_row("PRAGMA cipher_version;", [], |row| row.get(0))
            .map_err(sql)?;
        if cipher.is_none_or(|version| version.is_empty()) {
            return Err(VaultError::Storage("SQLite without SQLCipher".to_owned()));
        }
        // The first read decrypts page 1: a wrong key or a foreign file fails here, before anything is written. Only
        // that says so. The apps delete a file of another key, with what was not sent yet: one that is busy or cannot
        // be read now is kept.
        connection
            .query_row("SELECT count(*) FROM sqlite_master;", [], |row| {
                row.get::<_, i64>(0)
            })
            .map_err(|error| match error.sqlite_error_code() {
                Some(rusqlite::ErrorCode::NotADatabase) => VaultError::WrongKey,
                _ => opening(error),
            })?;
        connection
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = NORMAL;
                 PRAGMA secure_delete = ON;",
            )
            .map_err(opening)?;
        connection.execute_batch(SCHEMA).map_err(opening)?;
        // The schema's later steps, each once (`user_version` is how far this file has come), under an immediate
        // write lock so two concurrent openers never race to run the same ALTER TABLE.
        connection
            .execute_batch("BEGIN IMMEDIATE;")
            .map_err(opening)?;
        let migrated = (|| -> Result<()> {
            let version: i64 = connection
                .query_row("PRAGMA user_version;", [], |row| row.get(0))
                .map_err(opening)?;
            if version < 1 {
                // 1: what a message is, for the lists by kind.
                connection
                    .execute_batch(
                        "ALTER TABLE messages ADD COLUMN tags INTEGER NOT NULL DEFAULT 0;
                         CREATE INDEX messages_tagged ON messages (conversation, sort DESC) WHERE tags <> 0;
                         PRAGMA user_version = 1;",
                    )
                    .map_err(opening)?;
            }
            if version < 2 {
                // 2: the search index forgets a word with the message it was in. FTS5 otherwise only notes a deletion
                // beside the entry, which stays in the index's pages until they are merged with others, whatever
                // `PRAGMA secure_delete` does to the pages SQLite frees. The setting is kept in the file.
                connection
                    .execute_batch(
                        "INSERT INTO words (words, rank) VALUES ('secure-delete', 1);
                         PRAGMA user_version = 2;",
                    )
                    .map_err(opening)?;
            }
            Ok(())
        })();
        if let Err(error) = migrated {
            let _ = connection.execute_batch("ROLLBACK;");
            return Err(error);
        }
        connection.execute_batch("COMMIT;").map_err(opening)?;
        Ok(Self { connection })
    }

    fn key(conversation: i64, id: i64) -> String {
        format!("{conversation}:{id}")
    }

    fn immediate_tx(&self) -> Result<rusqlite::Transaction<'_>> {
        rusqlite::Transaction::new_unchecked(
            &self.connection,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(sql)
    }

    /// Keeps messages of a chat, replacing the ones it already has by id (an edit, a reaction): all of them or none.
    pub fn put(&self, conversation: i64, records: &[Record]) -> Result<()> {
        let transaction = self.immediate_tx()?;
        for record in records {
            let key = Self::key(conversation, record.id);
            // The index has no way to a message's words but to read through all of them, so they are looked for only
            // when the message was here before: words are kept and forgotten together with their message.
            let known: bool = transaction
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM messages WHERE conversation = ?1 AND id = ?2)",
                    params![conversation, record.id],
                    |row| row.get(0),
                )
                .map_err(sql)?;
            transaction
                .execute(
                    "INSERT INTO messages (conversation, id, sort, body, tags) VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT (conversation, id) DO UPDATE SET sort = excluded.sort, body = excluded.body, tags = excluded.tags",
                    params![conversation, record.id, record.sort, record.body, record.tags],
                )
                .map_err(sql)?;
            if known {
                transaction
                    .execute("DELETE FROM words WHERE key = ?1", [&key])
                    .map_err(sql)?;
            }
            if !record.text.trim().is_empty() {
                transaction
                    .execute(
                        "INSERT INTO words (key, text) VALUES (?1, ?2)",
                        params![key, record.text],
                    )
                    .map_err(sql)?;
            }
        }
        transaction.commit().map_err(sql)
    }

    /// A page of a chat's messages, the newest first: those before `before` in the chat's order, or the latest.
    pub fn page(&self, conversation: i64, before: Option<i64>, limit: u32) -> Result<Vec<Vec<u8>>> {
        let mut statement = self
            .connection
            .prepare("SELECT body FROM messages WHERE conversation = ?1 AND sort < ?2 ORDER BY sort DESC LIMIT ?3")
            .map_err(sql)?;
        let rows = statement
            .query_map(
                params![conversation, before.unwrap_or(i64::MAX), limit.min(500)],
                |row| row.get(0),
            )
            .map_err(sql)?;
        rows.collect::<std::result::Result<_, _>>().map_err(sql)
    }

    /// A page of a chat's messages of the kinds in `mask` (any of its bits), the newest first: those before `before`
    /// in the chat's order, or the latest.
    pub fn tagged(
        &self,
        conversation: i64,
        mask: u32,
        before: Option<i64>,
        limit: u32,
    ) -> Result<Vec<Vec<u8>>> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT body FROM messages WHERE conversation = ?1 AND tags <> 0 AND (tags & ?2) <> 0 AND sort < ?3
                  ORDER BY sort DESC LIMIT ?4",
            )
            .map_err(sql)?;
        let rows = statement
            .query_map(
                params![
                    conversation,
                    mask,
                    before.unwrap_or(i64::MAX),
                    limit.min(500)
                ],
                |row| row.get(0),
            )
            .map_err(sql)?;
        rows.collect::<std::result::Result<_, _>>().map_err(sql)
    }

    /// The oldest kept message of the chat by its order, if any: how far back the device has it.
    pub fn oldest(&self, conversation: i64) -> Result<Option<i64>> {
        self.connection
            .query_row(
                "SELECT min(sort) FROM messages WHERE conversation = ?1",
                [conversation],
                |row| row.get(0),
            )
            .map_err(sql)
    }

    /// One message, if the vault has it.
    pub fn get(&self, conversation: i64, id: i64) -> Result<Option<Vec<u8>>> {
        self.connection
            .query_row(
                "SELECT body FROM messages WHERE conversation = ?1 AND id = ?2",
                params![conversation, id],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql)
    }

    /// How many messages of the chat are kept.
    pub fn count(&self, conversation: i64) -> Result<u64> {
        let count: i64 = self
            .connection
            .query_row(
                "SELECT count(*) FROM messages WHERE conversation = ?1",
                [conversation],
                |row| row.get(0),
            )
            .map_err(sql)?;
        Ok(count.max(0) as u64)
    }

    /// Forgets messages (deleted for everyone, or by the person here): their bodies and their words.
    pub fn remove(&self, conversation: i64, ids: &[i64]) -> Result<()> {
        let transaction = self.immediate_tx()?;
        for id in ids {
            transaction
                .execute(
                    "DELETE FROM messages WHERE conversation = ?1 AND id = ?2",
                    params![conversation, id],
                )
                .map_err(sql)?;
            transaction
                .execute(
                    "DELETE FROM words WHERE key = ?1",
                    [Self::key(conversation, *id)],
                )
                .map_err(sql)?;
        }
        transaction.commit().map_err(sql)
    }

    /// Forgets a whole chat.
    pub fn remove_conversation(&self, conversation: i64) -> Result<()> {
        let transaction = self.immediate_tx()?;
        transaction
            .execute(
                "DELETE FROM words WHERE key GLOB ?1",
                [format!("{conversation}:*")],
            )
            .map_err(sql)?;
        transaction
            .execute(
                "DELETE FROM messages WHERE conversation = ?1",
                [conversation],
            )
            .map_err(sql)?;
        transaction.commit().map_err(sql)
    }

    /// The messages whose words hold every word of `query` (the last one as a beginning), the newest first; in one
    /// chat or in all of them. What the person typed is never read as the index's own query language.
    pub fn search(
        &self,
        query: &str,
        conversation: Option<i64>,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<Hit>> {
        let words: Vec<String> = query
            .split(|c: char| !c.is_alphanumeric())
            .filter(|word| !word.is_empty())
            .take(16)
            .map(|word| format!("\"{}\"", word.replace('"', "")))
            .collect();
        let Some((last, rest)) = words.split_last() else {
            return Ok(Vec::new());
        };
        let matching = rest
            .iter()
            .cloned()
            .chain([format!("{last}*")])
            .collect::<Vec<_>>()
            .join(" AND ");
        let mut statement = self.connection.prepare(SEARCH).map_err(sql)?;
        let rows = statement
            .query_map(
                params![matching, conversation, limit.min(200), offset],
                |row| {
                    Ok(Hit {
                        conversation: row.get(0)?,
                        body: row.get(1)?,
                    })
                },
            )
            .map_err(sql)?;
        rows.collect::<std::result::Result<_, _>>().map_err(sql)
    }

    /// Keeps a message that waits to be sent, by its key; a second one with the key replaces the first in its place.
    pub fn put_pending(&self, key: &str, body: &[u8]) -> Result<()> {
        self.connection
            .execute(
                "INSERT INTO pending (key, place, body) VALUES (?1, (SELECT COALESCE(MAX(place), 0) + 1 FROM pending), ?2)
                 ON CONFLICT (key) DO UPDATE SET body = excluded.body",
                params![key, body],
            )
            .map_err(sql)?;
        Ok(())
    }

    /// The messages that wait to be sent, in the order they were written. [`VaultError::Damaged`] if their pages are broken.
    pub fn pending(&self) -> Result<Vec<Vec<u8>>> {
        let mut statement = self
            .connection
            .prepare("SELECT body FROM pending ORDER BY place")
            .map_err(opening)?;
        let rows = statement.query_map([], |row| row.get(0)).map_err(opening)?;
        rows.collect::<std::result::Result<_, _>>().map_err(opening)
    }

    /// Takes a message out of the queue (sent, or given up).
    pub fn remove_pending(&self, key: &str) -> Result<()> {
        self.connection
            .execute("DELETE FROM pending WHERE key = ?1", [key])
            .map_err(sql)?;
        Ok(())
    }

    /// A small value by name (how far a chat's history was fetched for the search, and the like); empty forgets it.
    pub fn set_note(&self, name: &str, value: &[u8]) -> Result<()> {
        if value.is_empty() {
            self.connection
                .execute("DELETE FROM notes WHERE name = ?1", [name])
                .map_err(sql)?;
        } else {
            self.connection
                .execute(
                    "INSERT INTO notes (name, value) VALUES (?1, ?2) ON CONFLICT (name) DO UPDATE SET value = excluded.value",
                    params![name, value],
                )
                .map_err(sql)?;
        }
        Ok(())
    }

    /// The value kept by `name`.
    pub fn note(&self, name: &str) -> Result<Option<Vec<u8>>> {
        self.connection
            .query_row("SELECT value FROM notes WHERE name = ?1", [name], |row| {
                row.get(0)
            })
            .optional()
            .map_err(sql)
    }

    /// Forgets everything (the account signed out); the file stays, empty. The search index is built anew from its
    /// now empty table: one that noted deletions before it learnt to forget still has those words in its pages, and
    /// `VACUUM` would copy them as they are.
    pub fn wipe(&self) -> Result<()> {
        self.connection
            .execute_batch(
                "DELETE FROM messages; DELETE FROM words; INSERT INTO words (words) VALUES ('rebuild');
                 DELETE FROM pending; DELETE FROM notes; VACUUM; PRAGMA wal_checkpoint(TRUNCATE);",
            )
            .map_err(sql)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [0x5a; 32];

    fn file(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("zeyt-vault-unit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(format!("{name}.db"));
        let _ = std::fs::remove_file(&file);
        file
    }

    fn record(id: i64, text: &str) -> Record {
        Record {
            id,
            sort: id,
            body: Vec::new(),
            text: text.to_owned(),
            tags: 0,
        }
    }

    /// Whether a page of the search index holds `word`. The index keeps a word's letters as they are (the first word
    /// of a page whole, the next ones without what they share with the one before), so a word that begins like no
    /// other here is found by its bytes.
    fn indexed(vault: &Vault, word: &str) -> bool {
        let mut statement = vault
            .connection
            .prepare("SELECT block FROM words_data")
            .unwrap();
        let blocks: Vec<Vec<u8>> = statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(|block| block.unwrap())
            .collect();
        blocks
            .iter()
            .any(|block| block.windows(word.len()).any(|at| at == word.as_bytes()))
    }

    #[test]
    fn the_words_of_a_forgotten_message_leave_the_index() {
        let vault = Vault::open(&file("forgotten"), &KEY).unwrap();
        vault
            .put(
                7,
                &[
                    record(1, "apple banana"),
                    record(2, "xylophone"),
                    record(3, "quince"),
                ],
            )
            .unwrap();
        vault.put(8, &[record(1, "walnut")]).unwrap();
        assert!(indexed(&vault, "xylophone"));
        // Removed, edited, gone with its chat: each leaves nothing of the message in the index's pages.
        vault.remove(7, &[2]).unwrap();
        assert!(!indexed(&vault, "xylophone"));
        vault.put(7, &[record(3, "medlar")]).unwrap();
        assert!(!indexed(&vault, "quince"));
        assert!(indexed(&vault, "medlar"));
        vault.remove_conversation(7).unwrap();
        for word in ["apple", "banana", "medlar"] {
            assert!(!indexed(&vault, word), "{word}");
        }
        // What is still kept is still found.
        assert!(indexed(&vault, "walnut"));
        assert_eq!(vault.search("walnut", None, 10, 0).unwrap().len(), 1);
        assert!(vault.search("xylophone", None, 10, 0).unwrap().is_empty());
    }

    #[test]
    fn a_vault_of_an_earlier_build_learns_to_forget_and_a_wipe_leaves_nothing() {
        let file = file("earlier");
        let vault = Vault::open(&file, &KEY).unwrap();
        // As an earlier build left a vault: its index notes a deletion and keeps the word.
        vault
            .connection
            .execute_batch(
                "INSERT INTO words (words, rank) VALUES ('secure-delete', 0); PRAGMA user_version = 1;",
            )
            .unwrap();
        vault
            .put(
                7,
                &[
                    record(1, "apple"),
                    record(2, "xylophone"),
                    record(3, "quince"),
                ],
            )
            .unwrap();
        vault.remove(7, &[2]).unwrap();
        assert!(vault.search("xylophone", None, 10, 0).unwrap().is_empty());
        assert!(indexed(&vault, "xylophone"));
        drop(vault);

        // Opened by this build, it forgets what is deleted from now on.
        let vault = Vault::open(&file, &KEY).unwrap();
        vault.remove(7, &[3]).unwrap();
        assert!(!indexed(&vault, "quince"));
        assert_eq!(vault.search("apple", None, 10, 0).unwrap().len(), 1);
        // And a wipe leaves nothing, of what was deleted before either.
        vault.wipe().unwrap();
        for word in ["apple", "xylophone", "quince"] {
            assert!(!indexed(&vault, word), "{word}");
        }
        vault.put(7, &[record(4, "walnut")]).unwrap();
        assert_eq!(vault.search("walnut", None, 10, 0).unwrap().len(), 1);
    }

    #[test]
    fn the_search_never_reads_through_all_messages() {
        let dir = std::env::temp_dir().join(format!("zeyt-vault-plan-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault = Vault::open(&dir.join("plan.db"), &[0x5a; 32]).unwrap();
        let mut statement = vault
            .connection
            .prepare(&format!("EXPLAIN QUERY PLAN {SEARCH}"))
            .unwrap();
        let plan: Vec<String> = statement
            .query_map(params!["\"a\"*", None::<i64>, 50, 0], |row| row.get(3))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        let messages: Vec<&String> = plan.iter().filter(|step| step.contains(" m ")).collect();
        assert_eq!(messages.len(), 2, "{plan:?}");
        for step in messages {
            assert!(
                step.contains("SEARCH m USING PRIMARY KEY (conversation=? AND id=?)"),
                "{plan:?}"
            );
        }
        drop(statement);
        drop(vault);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
