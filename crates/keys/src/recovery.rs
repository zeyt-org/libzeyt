// SPDX-License-Identifier: Apache-2.0
//! The recovery code and the backup it opens.
//!
//! The code is 20 random bytes (160 bits), shown once as 32 letters and digits in 8 groups of 4. Argon2id turns it into
//! the backup's key, AES-256-GCM seals the account key with it; `accounts` keeps only the sealed backup. The code is
//! random, so not even the server can guess it; Argon2id is a second fence, not the first.
//!
//! ```text
//! backup = header | nonce (12) | ciphertext | tag (16)
//! header = 1 (format) | Argon2id memory, KiB (u32) | passes (u32) | lanes (u8) | salt (16)
//! key = Argon2id(code bytes, salt, parameters), 32 bytes
//! AAD = "zeyt-backup-v1" | 0x00 | account id (short) | header
//! contents = 1 | account id (short) | account key version (u32) | account key seed (32)
//!          | verified people (u16 count, each: account id (short) | account key (32))
//! ```
//!
//! A passkey keeps a second copy of the same contents. Its secret
//! is what the passkey's PRF extension answers — 32 random-looking bytes only the passkey gives, after Face ID or the
//! like — so no Argon2id is needed, HKDF-SHA256 makes the key:
//!
//! ```text
//! backup = header | nonce (12) | ciphertext | tag (16)
//! header = 2 (format) | salt (16)
//! key = HKDF-SHA256(salt, passkey secret, "zeyt-passkey-backup-v1"), 32 bytes
//! AAD = "zeyt-passkey-backup-v1" | 0x00 | account id (short) | header
//! ```

use argon2::{Algorithm, Argon2, Block, Params, Version};
use zeroize::Zeroizing;

use crate::account::{AccountPublic, AccountSecret};
use crate::wire::{self, Reader, Writer};
use crate::{KeyError, PUBLIC_KEY_BYTES, Result, base32};

const FORMAT: u8 = 1;
const CODE_BYTES: usize = 20;
const SALT_BYTES: usize = 16;
const BACKUP_KEY_LABEL: &[u8] = b"zeyt-backup-v1";
const AAD_LABEL: &[u8] = b"zeyt-backup-v1\0";
const PASSKEY_FORMAT: u8 = 2;
const PASSKEY_LABEL: &[u8] = b"zeyt-passkey-backup-v1";
const PASSKEY_AAD_LABEL: &[u8] = b"zeyt-passkey-backup-v1\0";
/// What a passkey's PRF answers.
pub const PASSKEY_SECRET_BYTES: usize = 32;
const VERIFIED_MOST: usize = 10_000;

/// A recovery code. Only the person keeps it.
pub struct RecoveryCode(Zeroizing<[u8; CODE_BYTES]>);

impl std::fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryCode(..)")
    }
}

impl RecoveryCode {
    /// A new random code.
    pub fn generate() -> Result<Self> {
        Ok(Self(crate::random()?))
    }

    /// The code as the person typed it: case, spaces and dashes do not matter.
    pub fn parse(text: &str) -> Result<Self> {
        let bytes = Zeroizing::new(base32::decode(text).ok_or(KeyError::BadCode)?);
        let bytes: [u8; CODE_BYTES] = bytes.as_slice().try_into().map_err(|_| KeyError::BadCode)?;
        Ok(Self(Zeroizing::new(bytes)))
    }

    /// The code's 20 bytes, for a key set of its own derived from the same visible code (the storage:
    /// its own salt and labels). Never stored or sent.
    pub fn secret_bytes(&self) -> &[u8; CODE_BYTES] {
        &self.0
    }

    /// The code to show: 8 groups of 4, `ABCD-EFGH-…`.
    pub fn to_text(&self) -> Zeroizing<String> {
        let plain = Zeroizing::new(base32::encode(self.0.as_ref()));
        let groups: Vec<&str> = plain
            .as_bytes()
            .chunks(4)
            .filter_map(|chunk| std::str::from_utf8(chunk).ok())
            .collect();
        Zeroizing::new(groups.join("-"))
    }
}

/// Argon2id's cost. A backup carries its own, within bounds a malicious server cannot push to exhaust the phone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupParams {
    /// Memory, KiB.
    pub memory_kib: u32,
    /// Passes over the memory.
    pub passes: u32,
    /// Parallel lanes.
    pub lanes: u8,
}

impl BackupParams {
    /// What new backups use: 64 MiB, 3 passes, 1 lane.
    pub const DEFAULT: Self = Self {
        memory_kib: 64 * 1024,
        passes: 3,
        lanes: 1,
    };

    fn check(self) -> Result<Self> {
        let ok = (8 * 1024..=256 * 1024).contains(&self.memory_kib)
            && (1..=10).contains(&self.passes)
            && (1..=4).contains(&self.lanes);
        if ok {
            Ok(self)
        } else {
            Err(KeyError::Invalid("backup parameters"))
        }
    }
}

/// What the backup keeps.
#[derive(Debug)]
pub struct BackupContents {
    /// The account.
    pub account_id: String,
    /// The account key's version.
    pub account_key_version: u32,
    /// The account key.
    pub account: AccountSecret,
    /// People whose keys the person verified, so a new device keeps the checks.
    pub verified: Vec<(String, AccountPublic)>,
}

/// Seals a backup with the default cost.
pub fn seal_backup(code: &RecoveryCode, contents: &BackupContents) -> Result<Vec<u8>> {
    seal_backup_with(code, contents, BackupParams::DEFAULT)
}

/// Seals a backup with the given cost (tests use the cheapest allowed).
pub fn seal_backup_with(
    code: &RecoveryCode,
    contents: &BackupContents,
    params: BackupParams,
) -> Result<Vec<u8>> {
    let params = params.check()?;
    let salt = crate::random::<SALT_BYTES>()?;
    let header = Writer::new()
        .u8(FORMAT)
        .u32(params.memory_kib)
        .u32(params.passes)
        .u8(params.lanes)
        .bytes(salt.as_ref())
        .finish();
    let plain = plain_of(contents)?;
    let key = derive(code, salt.as_ref(), params)?;
    let sealed = crate::seal_aead(&key, &aad(&contents.account_id, &header)?, &plain)?;
    Ok([header, sealed].concat())
}

/// Opens the backup of `account_id`. A wrong code, another account's backup or a changed byte is
/// [`KeyError::BadCode`]: the server learns nothing it can tell apart.
pub fn open_backup(code: &RecoveryCode, backup: &[u8], account_id: &str) -> Result<BackupContents> {
    const WHAT: &str = "backup";
    let mut reader = Reader::new(backup, WHAT);
    if reader.u8()? != FORMAT {
        return Err(KeyError::Malformed(WHAT));
    }
    let params = BackupParams {
        memory_kib: reader.u32()?,
        passes: reader.u32()?,
        lanes: reader.u8()?,
    }
    .check()?;
    let salt = reader.array::<SALT_BYTES>()?;
    let header = &backup[..backup.len() - reader.rest().len()];
    let aad = aad(account_id, header)?;
    // Validate minimum AEAD payload size (12-byte nonce + 16-byte tag) before running Argon2id.
    if reader.rest().len() < 12 + 16 {
        return Err(KeyError::BadCode);
    }
    let key = derive(code, &salt, params)?;
    let plain = crate::open_aead(&key, &aad, reader.rest())?;

    contents_of(&plain, account_id)
}

/// The secret a passkey gives for this account's copy: the first output of its PRF extension.
pub struct PasskeySecret(Zeroizing<[u8; PASSKEY_SECRET_BYTES]>);

impl std::fmt::Debug for PasskeySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PasskeySecret(..)")
    }
}

impl PasskeySecret {
    /// The PRF's output as the system gave it; anything but 32 bytes is not one.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes: [u8; PASSKEY_SECRET_BYTES] =
            bytes.try_into().map_err(|_| KeyError::Invalid("passkey secret"))?;
        Ok(Self(Zeroizing::new(bytes)))
    }

    /// The secret's bytes, for a key set of its own derived from the same passkey (the storage: its own salt and
    /// labels, as with [`RecoveryCode::secret_bytes`]). Never stored or sent.
    pub fn secret_bytes(&self) -> &[u8; PASSKEY_SECRET_BYTES] {
        &self.0
    }
}

/// Seals the copy a passkey opens.
pub fn seal_backup_passkey(secret: &PasskeySecret, contents: &BackupContents) -> Result<Vec<u8>> {
    let salt = crate::random::<SALT_BYTES>()?;
    let header = Writer::new().u8(PASSKEY_FORMAT).bytes(salt.as_ref()).finish();
    let plain = plain_of(contents)?;
    let key = crate::hkdf(salt.as_ref(), secret.0.as_ref(), PASSKEY_LABEL)?;
    let sealed = crate::seal_aead(&key, &passkey_aad(&contents.account_id, &header)?, &plain)?;
    Ok([header, sealed].concat())
}

/// Opens the passkey's copy of `account_id`. Another passkey, another account's copy or a changed byte is
/// [`KeyError::BadCode`].
pub fn open_backup_passkey(
    secret: &PasskeySecret,
    backup: &[u8],
    account_id: &str,
) -> Result<BackupContents> {
    const WHAT: &str = "backup";
    let mut reader = Reader::new(backup, WHAT);
    if reader.u8()? != PASSKEY_FORMAT {
        return Err(KeyError::Malformed(WHAT));
    }
    let salt = reader.array::<SALT_BYTES>()?;
    let header = &backup[..backup.len() - reader.rest().len()];
    let key = crate::hkdf(&salt, secret.0.as_ref(), PASSKEY_LABEL)?;
    let plain = crate::open_aead(&key, &passkey_aad(account_id, header)?, reader.rest())?;
    contents_of(&plain, account_id)
}

fn passkey_aad(account_id: &str, header: &[u8]) -> Result<Vec<u8>> {
    Ok(Writer::new()
        .bytes(PASSKEY_AAD_LABEL)
        .short(wire::account_id(account_id)?)
        .bytes(header)
        .finish())
}

/// The contents as bytes, the same under the code and under a passkey.
fn plain_of(contents: &BackupContents) -> Result<Zeroizing<Vec<u8>>> {
    if contents.verified.len() > VERIFIED_MOST {
        return Err(KeyError::Invalid("verified people"));
    }
    let account_id = wire::account_id(&contents.account_id)?;
    let mut verified_ids = Vec::with_capacity(contents.verified.len());
    let mut capacity = 1 + 1 + account_id.len() + 4 + 32 + 2;
    for (id, _) in &contents.verified {
        let id = wire::account_id(id)?;
        capacity += 1 + id.len() + PUBLIC_KEY_BYTES;
        verified_ids.push(id);
    }
    let mut writer = Writer::with_capacity(capacity);
    writer
        .u8(FORMAT)
        .short(account_id)
        .u32(contents.account_key_version)
        .bytes(contents.account.seed());
    let count =
        u16::try_from(contents.verified.len()).map_err(|_| KeyError::Invalid("verified people"))?;
    writer.bytes(&count.to_be_bytes());
    for (id, (_, key)) in verified_ids.into_iter().zip(&contents.verified) {
        writer.short(id).bytes(key.as_bytes());
    }
    Ok(Zeroizing::new(writer.finish()))
}

fn contents_of(plain: &[u8], account_id: &str) -> Result<BackupContents> {
    const WHAT: &str = "backup";
    let mut reader = Reader::new(plain, WHAT);
    if reader.u8()? != FORMAT {
        return Err(KeyError::Malformed(WHAT));
    }
    let inner_id = wire::read_account_id(&mut reader)?;
    if inner_id != account_id {
        return Err(KeyError::Mismatch("account"));
    }
    let account_key_version = reader.u32()?;
    let seed = Zeroizing::new(reader.array::<32>()?);
    let account = AccountSecret::from_seed(seed.as_ref())?;
    let count = u16::from_be_bytes(reader.array()?);
    let mut verified = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let id = wire::read_account_id(&mut reader)?;
        let key = AccountPublic::from_bytes(&reader.array::<PUBLIC_KEY_BYTES>()?)?;
        verified.push((id, key));
    }
    reader.end()?;
    Ok(BackupContents {
        account_id: inner_id,
        account_key_version,
        account,
        verified,
    })
}

fn aad(account_id: &str, header: &[u8]) -> Result<Vec<u8>> {
    Ok(Writer::new()
        .bytes(AAD_LABEL)
        .short(wire::account_id(account_id)?)
        .bytes(header)
        .finish())
}

fn derive(code: &RecoveryCode, salt: &[u8], params: BackupParams) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(
        params.memory_kib,
        params.passes,
        u32::from(params.lanes),
        Some(32),
    )
    .map_err(|_| KeyError::Invalid("backup parameters"))?;
    let mut stretched = Zeroizing::new([0u8; 32]);
    // The memory Argon2id fills is made of the code: it is wiped before it is freed, which `hash_password_into` does
    // not do with the memory it allocates itself. What argon2 keeps aside (the first hash, the last block) its
    // `zeroize` feature wipes.
    let mut memory = Zeroizing::new(vec![Block::default(); params.block_count()]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(
            code.0.as_ref(),
            salt,
            stretched.as_mut(),
            memory.as_mut_slice(),
        )
        .map_err(|_| KeyError::Failed("argon2"))?;
    crate::hkdf(salt, stretched.as_ref(), BACKUP_KEY_LABEL)
}
