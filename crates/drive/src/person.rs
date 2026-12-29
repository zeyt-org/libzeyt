// SPDX-License-Identifier: Apache-2.0
//! The person's key by generations (Keybase's per-user key). It is an HPKE key pair from a random
//! seed: roots and folders are sealed for its public half, so a device seals for it without holding it. Each
//! generation is sealed for every full device and for the recovery code, and carries the earlier generations.
//!
//! ```text
//! signed generation = 1 | account id (short) | generation (4) | public key (32) — by a device
//! copy for a device = HPKE(device key, info = label, aad = account | generation | recipient) of the seed
//! copy for the code = 1 | memory (4) | passes (4) | lanes (1) | salt (16) | HPKE(code key, …) of the seed
//! history = AES-GCM(key from the new seed, aad = account | generation) of (generation (4) | seed (32))*
//! ```

use argon2::{Algorithm, Argon2, Params, Version};
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::{Deserializable as _, Kem as _, OpModeR, OpModeS, Serializable as _};
use zeroize::Zeroizing;
use zeyt_keys::recovery::RecoveryCode;

use crate::device::{DeviceKeys, DevicePublic, Kem};
use crate::wire::{Reader, Writer, account_id};
use crate::{DriveError, Key, Result, SystemRng};

const FORMAT: u8 = 1;
const GENERATION_LABEL: &str = "zeyt-drive-person-v1";
const HPKE_LABEL: &[u8] = b"zeyt-drive-person-hpke-v1";
const COPY_INFO: &[u8] = b"zeyt-drive-person-copy-v1";
const CODE_LABEL: &[u8] = b"zeyt-drive-code-v1";
const HISTORY_LABEL: &[u8] = b"zeyt-drive-person-history-v1";
const LOCK_LABEL: &str = "zeyt-drive-code-lock-v1";
const HEADER_BYTES: usize = 1 + 4 + 4 + 1 + SALT_BYTES;
const SALT_BYTES: usize = 16;
const ENCAPPED: usize = 32;
const HISTORY_MOST: usize = 1000;

/// One generation of the person's key.
#[derive(Clone)]
pub struct PersonKey {
    seed: Key,
    public: [u8; 32],
}

impl std::fmt::Debug for PersonKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersonKey").field("public", &self.public).finish_non_exhaustive()
    }
}

/// What the server keeps of a generation, besides its copies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonGeneration {
    /// 1, 2, …
    pub generation: u32,
    /// The HPKE public key.
    pub public_key: [u8; 32],
    /// The author device's signature.
    pub signature: [u8; 64],
}

impl PersonKey {
    /// A new generation.
    pub fn generate() -> Result<Self> {
        Self::from_seed(&Key::generate()?)
    }

    /// From its seed.
    pub fn from_seed(seed: &Key) -> Result<Self> {
        let ikm = crate::hkdf(HPKE_LABEL, seed.as_bytes(), b"")?;
        let (_, public) = Kem::derive_keypair(ikm.as_ref());
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&public.to_bytes());
        Ok(Self { seed: seed.clone(), public: bytes })
    }

    /// The seed, for the device's keychain only.
    pub fn seed(&self) -> &Key {
        &self.seed
    }

    /// The public key folders are sealed for.
    pub fn public_key(&self) -> &[u8; 32] {
        &self.public
    }

    pub(crate) fn hpke_secret(&self) -> Result<<Kem as hpke::Kem>::PrivateKey> {
        let ikm = crate::hkdf(HPKE_LABEL, self.seed.as_bytes(), b"")?;
        Ok(Kem::derive_keypair(ikm.as_ref()).0)
    }

    /// The generation as the author device publishes it.
    pub fn publish(&self, device: &DeviceKeys, account: &str, generation: u32) -> Result<PersonGeneration> {
        let signature = device.sign(GENERATION_LABEL, &generation_body(account, generation, &self.public)?);
        Ok(PersonGeneration { generation, public_key: self.public, signature })
    }

    /// A copy of this generation for one of the person's devices.
    pub fn seal_for_device(&self, account: &str, generation: u32, recipient: &str, device: &DevicePublic) -> Result<Vec<u8>> {
        seal_hpke(&device.hpke, &copy_aad(account, generation, recipient)?, self.seed.as_bytes())
    }

    /// Opens a copy sealed for this device and checks it is the published generation.
    pub fn open_for_device(
        sealed: &[u8],
        device: &DeviceKeys,
        account: &str,
        published: &PersonGeneration,
        recipient: &str,
    ) -> Result<Self> {
        let seed = open_hpke(device.hpke_secret(), &copy_aad(account, published.generation, recipient)?, sealed)?;
        Self::checked(&seed, published)
    }

    /// The copy the recovery code opens (the same visible code, the storage's own salt and labels).
    pub fn seal_for_code(&self, account: &str, generation: u32, code: &CodeKey) -> Result<Vec<u8>> {
        let header = code.header();
        let sealed = seal_hpke(&code.public, &[copy_aad(account, generation, "code")?, header.clone()].concat(), self.seed.as_bytes())?;
        Ok([header, sealed].concat())
    }

    /// A copy for the code made from its lock alone: a device that never saw the code seals a new generation for it
    /// (after a device is removed). The lock must be checked first ([`CodeLock::verify`]).
    pub fn seal_for_lock(&self, account: &str, generation: u32, lock: &CodeLock) -> Result<Vec<u8>> {
        let sealed = seal_hpke(&lock.public, &[copy_aad(account, generation, "code")?, lock.header.clone()].concat(), self.seed.as_bytes())?;
        Ok([lock.header.clone(), sealed].concat())
    }

    /// Opens the code's copy.
    pub fn open_with_code(sealed: &[u8], code: &RecoveryCode, account: &str, published: &PersonGeneration) -> Result<Self> {
        let aad_prefix = copy_aad(account, published.generation, "code")?;
        if sealed.len() < HEADER_BYTES + ENCAPPED + 16 {
            return Err(DriveError::Malformed("code copy"));
        }
        let (key, header_length) = CodeKey::from_header(code, sealed)?;
        let (header, body) = sealed.split_at(header_length);
        let aad = [aad_prefix, header.to_vec()].concat();
        let seed = open_hpke(&key.secret, &aad, body)?;
        Self::checked(&seed, published)
    }

    fn checked(seed: &[u8], published: &PersonGeneration) -> Result<Self> {
        let key = Self::from_seed(&Key::from_bytes(seed)?)?;
        if key.public != published.public_key {
            return Err(DriveError::Mismatch("person key"));
        }
        Ok(key)
    }

    /// The earlier generations, sealed with this one.
    pub fn seal_history(&self, account: &str, generation: u32, earlier: &[(u32, PersonKey)]) -> Result<Vec<u8>> {
        if earlier.is_empty() || earlier.len() > HISTORY_MOST {
            return Err(DriveError::Invalid("history"));
        }
        let mut writer = Writer::new();
        for (number, key) in earlier {
            if *number == 0 || *number >= generation {
                return Err(DriveError::Invalid("history"));
            }
            writer.u32(*number).bytes(key.seed.as_bytes());
        }
        let plain = Zeroizing::new(writer.finish());
        let key = self.seed.derive(HISTORY_LABEL, b"")?;
        crate::seal(&key, &history_aad(account, generation)?, &plain)
    }

    /// Opens the history and checks each generation against what was published.
    pub fn open_history(&self, sealed: &[u8], account: &str, generation: u32, published: &[PersonGeneration]) -> Result<Vec<(u32, PersonKey)>> {
        if generation <= 1 {
            return Err(DriveError::Invalid("history"));
        }
        let key = self.seed.derive(HISTORY_LABEL, b"")?;
        let plain = crate::open(&key, &history_aad(account, generation)?, sealed, "history")?;
        if plain.len() % 36 != 0 {
            return Err(DriveError::Malformed("history"));
        }
        let mut out = Vec::new();
        let mut reader = Reader::new(&plain, "history");
        while !reader.rest().is_empty() {
            let number = reader.u32()?;
            let seed = Key::from_bytes(reader.take(32)?)?;
            let published_gen = published.iter().find(|p| p.generation == number).ok_or(DriveError::Mismatch("history"))?;
            out.push((number, Self::checked(seed.as_bytes(), published_gen)?));
        }
        let mut numbers: Vec<u32> = out.iter().map(|(n, _)| *n).collect();
        numbers.sort_unstable();
        if !crate::wire::exactly_below(&numbers, generation) {
            return Err(DriveError::Mismatch("history"));
        }
        out.sort_by_key(|(n, _)| *n);
        Ok(out)
    }
}

#[cfg(feature = "fuzzing")]
impl PersonKey {
    /// For the fuzzer only: `plain` sealed as the history of `generation` is, for the reader behind AES-GCM in
    /// [`PersonKey::open_history`].
    #[doc(hidden)]
    pub fn fuzz_history(&self, account: &str, generation: u32, plain: &[u8]) -> Result<Vec<u8>> {
        crate::seal(&self.seed.derive(HISTORY_LABEL, b"")?, &history_aad(account, generation)?, plain)
    }
}

impl PersonGeneration {
    /// Checks the author's signature over the generation.
    pub fn verify(&self, account: &str, author: &DevicePublic) -> Result<()> {
        author.verify(GENERATION_LABEL, &generation_body(account, self.generation, &self.public_key)?, &self.signature)
    }
}

fn generation_body(account: &str, generation: u32, public: &[u8; 32]) -> Result<Vec<u8>> {
    if generation == 0 {
        return Err(DriveError::Invalid("generation"));
    }
    Ok(Writer::new().u8(FORMAT).short(account_id(account)?).u32(generation).bytes(public).finish())
}

fn copy_aad(account: &str, generation: u32, recipient: &str) -> Result<Vec<u8>> {
    if recipient.is_empty() || recipient.len() > 80 {
        return Err(DriveError::Invalid("recipient"));
    }
    Ok(Writer::new().u8(FORMAT).short(account_id(account)?).u32(generation).short(recipient.as_bytes()).finish())
}

fn history_aad(account: &str, generation: u32) -> Result<Vec<u8>> {
    Ok(Writer::new().u8(FORMAT).short(account_id(account)?).u32(generation).finish())
}

fn seal_hpke(public: &[u8; 32], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let public = <Kem as hpke::Kem>::PublicKey::from_bytes(public).map_err(|_| DriveError::Invalid("public key"))?;
    let (encapped, ciphertext) =
        hpke::single_shot_seal::<AesGcm256, HkdfSha256, Kem, _>(&OpModeS::Base, &public, COPY_INFO, plain, aad, &mut SystemRng)
            .map_err(|_| DriveError::Failed("hpke seal"))?;
    Ok([encapped.to_bytes().as_slice(), &ciphertext].concat())
}

pub(crate) fn open_hpke(secret: &<Kem as hpke::Kem>::PrivateKey, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.len() < ENCAPPED {
        return Err(DriveError::Malformed("copy"));
    }
    let (encapped, ciphertext) = sealed.split_at(ENCAPPED);
    let encapped = <Kem as hpke::Kem>::EncappedKey::from_bytes(encapped).map_err(|_| DriveError::Malformed("copy"))?;
    hpke::single_shot_open::<AesGcm256, HkdfSha256, Kem>(&OpModeR::Base, secret, &encapped, COPY_INFO, ciphertext, aad)
        .map(Zeroizing::new)
        .map_err(|_| DriveError::Sealed("copy"))
}

pub(crate) fn seal_to(public: &[u8; 32], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    seal_hpke(public, aad, plain)
}

/// The recovery code's key for the storage: Argon2id with its own salt and cost, then HKDF to an HPKE key pair.
pub struct CodeKey {
    secret: <Kem as hpke::Kem>::PrivateKey,
    public: [u8; 32],
    salt: [u8; SALT_BYTES],
    params: (u32, u32, u8),
}

impl std::fmt::Debug for CodeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CodeKey(..)")
    }
}

impl CodeKey {
    /// 64 MiB, 3 passes, 1 lane, as the chats' backup.
    pub const DEFAULT: (u32, u32, u8) = (64 * 1024, 3, 1);

    /// A new key for `code` with a fresh salt; `params` is (memory KiB, passes, lanes).
    pub fn new(code: &RecoveryCode, params: (u32, u32, u8)) -> Result<Self> {
        Self::derive(code, *crate::random::<SALT_BYTES>()?, params)
    }

    fn derive(code: &RecoveryCode, salt: [u8; SALT_BYTES], params: (u32, u32, u8)) -> Result<Self> {
        let (memory, passes, lanes) = params;
        let ok = (8 * 1024..=256 * 1024).contains(&memory) && (1..=10).contains(&passes) && (1..=4).contains(&lanes);
        if !ok {
            return Err(DriveError::Invalid("code parameters"));
        }
        let argon = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(memory, passes, u32::from(lanes), Some(32)).map_err(|_| DriveError::Invalid("code parameters"))?,
        );
        let mut stretched = Zeroizing::new([0u8; 32]);
        argon.hash_password_into(code.secret_bytes(), &salt, stretched.as_mut()).map_err(|_| DriveError::Failed("argon2"))?;
        let ikm = crate::hkdf(CODE_LABEL, stretched.as_ref(), b"")?;
        let (secret, public) = Kem::derive_keypair(ikm.as_ref());
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&public.to_bytes());
        Ok(Self { secret, public: bytes, salt, params })
    }

    /// The public half with its salt and cost: what later generations are sealed for.
    pub fn lock(&self) -> CodeLock {
        CodeLock { header: self.header(), public: self.public }
    }

    fn header(&self) -> Vec<u8> {
        Writer::new().u8(FORMAT).u32(self.params.0).u32(self.params.1).u8(self.params.2).bytes(&self.salt).finish()
    }

    fn from_header(code: &RecoveryCode, sealed: &[u8]) -> Result<(Self, usize)> {
        let mut reader = Reader::new(sealed, "code copy");
        if reader.u8()? != FORMAT {
            return Err(DriveError::Malformed("code copy"));
        }
        let params = (reader.u32()?, reader.u32()?, reader.u8()?);
        let salt = reader.array::<SALT_BYTES>()?;
        Ok((Self::derive(code, salt, params)?, HEADER_BYTES))
    }
}

/// The recovery code's public key, salt and cost, signed by the person's device that knew the code. Any device of the
/// person seals a new generation for the code with it; opening still takes the code. Without the signature a server
/// could hand its own key and receive the next generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeLock {
    header: Vec<u8>,
    public: [u8; 32],
}

impl CodeLock {
    /// Header (format, cost, salt) and the public key.
    pub fn to_bytes(&self) -> Vec<u8> {
        [self.header.as_slice(), &self.public].concat()
    }

    /// Reads a lock; a cost outside the allowed range is refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes, "code lock");
        if reader.u8()? != FORMAT {
            return Err(DriveError::Malformed("code lock"));
        }
        let (memory, passes, lanes) = (reader.u32()?, reader.u32()?, reader.u8()?);
        let ok = (8 * 1024..=256 * 1024).contains(&memory) && (1..=10).contains(&passes) && (1..=4).contains(&lanes);
        if !ok {
            return Err(DriveError::Invalid("code parameters"));
        }
        let _salt = reader.array::<SALT_BYTES>()?;
        let public = reader.array::<32>()?;
        reader.end()?;
        Ok(Self { header: bytes[..HEADER_BYTES].to_vec(), public })
    }

    /// The device's word that this is the person's code, for this account.
    pub fn sign(&self, device: &DeviceKeys, account: &str) -> Result<[u8; 64]> {
        Ok(device.sign(LOCK_LABEL, &self.body(account)?))
    }

    /// Checks the signing device's word; whether that device is the person's is the caller's check.
    pub fn verify(&self, account: &str, author: &DevicePublic, signature: &[u8]) -> Result<()> {
        author.verify(LOCK_LABEL, &self.body(account)?, signature)
    }

    fn body(&self, account: &str) -> Result<Vec<u8>> {
        Ok(Writer::new().u8(FORMAT).short(account_id(account)?).bytes(&self.to_bytes()).finish())
    }
}
