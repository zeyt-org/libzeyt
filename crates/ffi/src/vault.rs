// SPDX-License-Identifier: Apache-2.0
//! What a device keeps of its protected chats, for Swift and Kotlin (`zeyt-vault`):
//! the opened messages, the queue of what waits to be sent and the search index, in one SQLCipher file whose key the
//! app keeps in the Keychain or Keystore. Every call touches the disk: the apps make them off the main thread.

use std::sync::{Arc, Mutex, MutexGuard};

use zeyt_vault::{Record, Vault as Store, VaultError as Failure};

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum VaultError {
    /// A wrong argument.
    #[error("{reason}")]
    Invalid { reason: String },
    /// The database failed.
    #[error("{reason}")]
    Storage { reason: String },
    /// The key does not open this file.
    #[error("{reason}")]
    WrongKey { reason: String },
    /// The file is broken past its first page: said by `open` and `pending`. One that is busy or cannot be read now is
    /// `Storage`.
    #[error("{reason}")]
    Damaged { reason: String },
}

impl From<Failure> for VaultError {
    fn from(error: Failure) -> Self {
        let reason = error.to_string();
        match error {
            Failure::Invalid(_) => Self::Invalid { reason },
            Failure::Storage(_) => Self::Storage { reason },
            Failure::WrongKey => Self::WrongKey { reason },
            Failure::Damaged(_) => Self::Damaged { reason },
        }
    }
}

/// A message as the app keeps it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VaultRecord {
    pub id: i64,
    /// Where it stands in its chat: newer is greater.
    pub sort: i64,
    /// The message, as the app wrote it.
    pub body: Vec<u8>,
    /// What the search finds it by; empty: not searched.
    pub text: String,
    /// What it is, in bits of the app's own making: the lists by kind read them (`tagged`). 0: in none.
    pub tags: u32,
}

/// A message the search found.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VaultHit {
    pub conversation: i64,
    pub body: Vec<u8>,
}

/// The vault of one account on this device.
#[derive(Debug, uniffi::Object)]
pub struct Vault(Mutex<Store>);

impl Vault {
    fn store(&self) -> Result<MutexGuard<'_, Store>, VaultError> {
        self.0.lock().map_err(|_| VaultError::Storage {
            reason: "an earlier call panicked".to_owned(),
        })
    }
}

#[uniffi::export]
impl Vault {
    /// Opens (or makes) the vault at `path` for the device whose 32-byte storage key is `key`; the file's own key is
    /// derived from it.
    #[uniffi::constructor]
    pub fn open(path: String, key: Vec<u8>) -> Result<Arc<Self>, VaultError> {
        Ok(Arc::new(Self(Mutex::new(Store::open(
            path.as_ref(),
            &key,
        )?))))
    }

    /// Keeps messages of a chat, replacing the ones it already has by id.
    pub fn put(&self, conversation: i64, records: Vec<VaultRecord>) -> Result<(), VaultError> {
        let records: Vec<Record> = records
            .into_iter()
            .map(|r| Record {
                id: r.id,
                sort: r.sort,
                body: r.body,
                text: r.text,
                tags: r.tags,
            })
            .collect();
        Ok(self.store()?.put(conversation, &records)?)
    }

    /// A page of a chat's messages, the newest first: those before `before` in the chat's order, or the latest.
    pub fn page(
        &self,
        conversation: i64,
        before: Option<i64>,
        limit: u32,
    ) -> Result<Vec<Vec<u8>>, VaultError> {
        Ok(self.store()?.page(conversation, before, limit)?)
    }

    /// A page of a chat's messages of the kinds in `mask` (any of its bits), the newest first.
    pub fn tagged(
        &self,
        conversation: i64,
        mask: u32,
        before: Option<i64>,
        limit: u32,
    ) -> Result<Vec<Vec<u8>>, VaultError> {
        Ok(self.store()?.tagged(conversation, mask, before, limit)?)
    }

    /// The oldest kept message of the chat by its order, if any.
    pub fn oldest(&self, conversation: i64) -> Result<Option<i64>, VaultError> {
        Ok(self.store()?.oldest(conversation)?)
    }

    pub fn get(&self, conversation: i64, id: i64) -> Result<Option<Vec<u8>>, VaultError> {
        Ok(self.store()?.get(conversation, id)?)
    }

    pub fn count(&self, conversation: i64) -> Result<u64, VaultError> {
        Ok(self.store()?.count(conversation)?)
    }

    pub fn remove(&self, conversation: i64, ids: Vec<i64>) -> Result<(), VaultError> {
        Ok(self.store()?.remove(conversation, &ids)?)
    }

    pub fn remove_conversation(&self, conversation: i64) -> Result<(), VaultError> {
        Ok(self.store()?.remove_conversation(conversation)?)
    }

    /// The messages whose words hold every word of `query`, the newest first; in one chat or in all.
    pub fn search(
        &self,
        query: String,
        conversation: Option<i64>,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<VaultHit>, VaultError> {
        Ok(self
            .store()?
            .search(&query, conversation, limit, offset)?
            .into_iter()
            .map(|hit| VaultHit {
                conversation: hit.conversation,
                body: hit.body,
            })
            .collect())
    }

    /// Keeps a message that waits to be sent, by its key.
    pub fn put_pending(&self, key: String, body: Vec<u8>) -> Result<(), VaultError> {
        Ok(self.store()?.put_pending(&key, &body)?)
    }

    /// The messages that wait to be sent, in the order they were written.
    pub fn pending(&self) -> Result<Vec<Vec<u8>>, VaultError> {
        Ok(self.store()?.pending()?)
    }

    pub fn remove_pending(&self, key: String) -> Result<(), VaultError> {
        Ok(self.store()?.remove_pending(&key)?)
    }

    /// A small value by name; empty forgets it.
    pub fn set_note(&self, name: String, value: Vec<u8>) -> Result<(), VaultError> {
        Ok(self.store()?.set_note(&name, &value)?)
    }

    pub fn note(&self, name: String) -> Result<Option<Vec<u8>>, VaultError> {
        Ok(self.store()?.note(&name)?)
    }

    /// Forgets everything: the account signed out.
    pub fn wipe(&self) -> Result<(), VaultError> {
        Ok(self.store()?.wipe()?)
    }
}
