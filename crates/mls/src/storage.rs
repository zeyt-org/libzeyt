// SPDX-License-Identifier: Apache-2.0
//! The device's database: SQLCipher with a raw 256-bit key, OpenMLS's own SQLite storage and Zeyt's
//! tables on the same connection, every operation one transaction.

use std::path::Path;

use openmls_libcrux_crypto::CryptoProvider as Crypto;
use openmls_sqlite_storage::{Codec, SqliteStorageProvider};
use openmls_traits::OpenMlsProvider;
use rusqlite::Connection;
use zeroize::Zeroizing;

use crate::{MlsError, Result};

mod embedded {
    refinery::embed_migrations!("migrations");
}

/// How OpenMLS's values are written: JSON, as OpenMLS's own storages do.
#[derive(Debug, Default)]
pub(crate) struct JsonCodec;

impl Codec for JsonCodec {
    type Error = serde_json::Error;

    fn to_vec<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(value)
    }

    fn from_slice<T: serde::de::DeserializeOwned>(slice: &[u8]) -> Result<T, Self::Error> {
        serde_json::from_slice(slice)
    }
}

/// OpenMLS's provider over one transaction of the device's database.
pub(crate) struct Provider<'a> {
    crypto: &'a Crypto,
    storage: SqliteStorageProvider<JsonCodec, &'a Connection>,
    connection: &'a Connection,
}

impl<'a> Provider<'a> {
    pub(crate) fn new(crypto: &'a Crypto, connection: &'a Connection) -> Self {
        Self {
            crypto,
            storage: SqliteStorageProvider::new(connection),
            connection,
        }
    }

    /// The transaction's connection, for Zeyt's tables.
    pub(crate) fn sql(&self) -> &Connection {
        self.connection
    }
}

impl<'a> OpenMlsProvider for Provider<'a> {
    type CryptoProvider = Crypto;
    type RandProvider = Crypto;
    type StorageProvider = SqliteStorageProvider<JsonCodec, &'a Connection>;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        self.crypto
    }
}

pub(crate) fn sql(error: rusqlite::Error) -> MlsError {
    MlsError::Storage(error.to_string())
}

/// What a failure while opening the database says of it. Only a page that does not decrypt or is not what it should be is
/// damage; no space, no access and a lock say nothing of the file.
pub(crate) fn opening(error: rusqlite::Error) -> MlsError {
    match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase) => {
            MlsError::Damaged(error.to_string())
        }
        _ => sql(error),
    }
}

/// The same of the migrations, which wrap SQLite's error in their own.
fn migrating(error: &(dyn std::error::Error + 'static)) -> MlsError {
    let mut cause = Some(error);
    while let Some(one) = cause {
        if let Some(rusqlite::Error::SqliteFailure(code, _)) = one.downcast_ref()
            && code.code == rusqlite::ErrorCode::DatabaseCorrupt
        {
            return MlsError::Damaged(error.to_string());
        }
        cause = one.source();
    }
    MlsError::Storage(error.to_string())
}

/// Opens (or creates) the database at `path` with its key, checks it is SQLCipher and the key is right, and brings the
/// schema up to date.
pub(crate) fn open(path: &Path, key: &[u8]) -> Result<Connection> {
    if key.len() != 32 {
        return Err(MlsError::Invalid("storage key"));
    }
    let mut connection = Connection::open(path).map_err(sql)?;
    // Two may have the file open (the app's engine made anew, an app extension): one waits for the other instead of
    // failing, from the first read on.
    connection
        .busy_timeout(std::time::Duration::from_secs(10))
        .map_err(sql)?;
    let mut pragma = Zeroizing::new(String::with_capacity(84));
    pragma.push_str("PRAGMA key = \"x'");
    for byte in key {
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
        return Err(MlsError::Storage("SQLite without SQLCipher".to_owned()));
    }
    // The first read decrypts page 1: a wrong key or a foreign file fails here, before anything is written. Only that
    // says so: a file that is busy or cannot be read now is still this device's.
    connection
        .query_row("SELECT count(*) FROM sqlite_master;", [], |row| {
            row.get::<_, i64>(0)
        })
        .map_err(|error| match error.sqlite_error_code() {
            Some(rusqlite::ErrorCode::NotADatabase) => MlsError::WrongStorageKey,
            _ => opening(error),
        })?;
    connection
        .execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA secure_delete = ON;
             PRAGMA foreign_keys = ON;",
        )
        .map_err(opening)?;
    SqliteStorageProvider::<JsonCodec, &mut Connection>::new(&mut connection)
        .run_migrations()
        .map_err(|error| migrating(&error))?;
    let mut runner = embedded::migrations::runner();
    runner.set_migration_table_name("zeyt_mls_migrations");
    runner
        .run(&mut connection)
        .map_err(|error| migrating(&error))?;
    Ok(connection)
}
