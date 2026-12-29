// SPDX-License-Identifier: Apache-2.0
//! The key of a shared folder or file: Proton Drive's share key, made by generations as
//! Keybase's per-team key is — the same way as the person key ([`crate::person`]). Each generation is an HPKE key pair
//! from a random seed, published with the author device's signature; a copy of the seed is sealed for each member's
//! person key; a new generation carries the earlier ones.
//!
//! Inside a share nothing chains through folders (Keybase KBFS, Tresorit): every node key, name, file seal and
//! attribute is sealed straight with the generation's **seal key**, so a member removed before generation g+1 opens
//! nothing sealed with it. Names are hashed with the **names key** of generation 1, which never changes, so the server
//! keeps names unique across generations (Proton keeps a folder's hash key apart in the same way).
//!
//! ```text
//! signed generation = 1 | share (16) | generation (4) | public key (32) — by a device
//! copy for a member = HPKE(member's person key, info = "zeyt-drive-share-copy-v1",
//!                          aad = 1 | share | generation | account (short) | person generation) of the seed
//! history = AES-GCM(HKDF(seed, "zeyt-drive-share-history-v1"), aad = 1 | share | generation)
//!                     of (generation (4) | seed (32))*
//! seal key = HKDF(seed, "zeyt-drive-share-seal-v1", share) — the parent key of every node, the node key
//!                                                                       of every file seal and attribute
//! names key = HKDF(seed of generation 1, "zeyt-drive-share-names-v1", share)
//! ```

use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::{Deserializable as _, Kem as _, OpModeR, OpModeS, Serializable as _};
use zeroize::Zeroizing;

use crate::device::{DeviceKeys, DevicePublic, Kem};
use crate::node::NodeKey;
use crate::person::PersonKey;
use crate::wire::{Reader, Writer, account_id};
use crate::{DriveError, ID_BYTES, Key, Result, SystemRng};

const FORMAT: u8 = 1;
const GENERATION_LABEL: &str = "zeyt-drive-share-v1";
const HPKE_LABEL: &[u8] = b"zeyt-drive-share-hpke-v1";
const COPY_INFO: &[u8] = b"zeyt-drive-share-copy-v1";
const HISTORY_LABEL: &[u8] = b"zeyt-drive-share-history-v1";
const SEAL_LABEL: &[u8] = b"zeyt-drive-share-seal-v1";
const NAMES_LABEL: &[u8] = b"zeyt-drive-share-names-v1";
const CUT_LABEL: &str = "zeyt-drive-share-cut-v1";
const ENCAPPED: usize = 32;
const HISTORY_MOST: usize = 10_000;

/// A share's id: its volume's, 16 bytes of a UUID.
pub type ShareId = [u8; ID_BYTES];

/// One generation of a share key.
#[derive(Clone)]
pub struct ShareKey {
    seed: Key,
    public: [u8; 32],
}

impl std::fmt::Debug for ShareKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareKey").field("public", &self.public).finish_non_exhaustive()
    }
}

/// What the server keeps of a generation, besides its copies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareGeneration {
    /// 1, 2, …
    pub generation: u32,
    /// The HPKE public key: what a copy's seed must give.
    pub public_key: [u8; 32],
    /// The author device's signature.
    pub signature: [u8; 64],
}

impl ShareKey {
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

    /// The public key of the generation.
    pub fn public_key(&self) -> &[u8; 32] {
        &self.public
    }

    /// The key everything in the share is sealed with in this generation: the parent key of every node
    /// ([`crate::node::Parent::Share`]) and the node key of every file seal and attribute.
    pub fn seal_key(&self, share: &ShareId) -> Result<NodeKey> {
        self.seed.derive(SEAL_LABEL, share)
    }

    /// The key names are hashed with. Callers take it from generation 1 only.
    pub fn names_key(&self, share: &ShareId) -> Result<NodeKey> {
        self.seed.derive(NAMES_LABEL, share)
    }

    /// The generation as the author device publishes it.
    pub fn publish(&self, device: &DeviceKeys, share: &ShareId, generation: u32) -> Result<ShareGeneration> {
        let signature = device.sign(GENERATION_LABEL, &generation_body(share, generation, &self.public)?);
        Ok(ShareGeneration { generation, public_key: self.public, signature })
    }

    /// A copy for a member, sealed for their person key of `person_generation`. The caller checked that public key
    /// first: its generation signed by the member's device, the device by the member's account key.
    pub fn seal_for_member(
        &self,
        share: &ShareId,
        generation: u32,
        account: &str,
        person_generation: u32,
        person_public: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let aad = copy_aad(share, generation, account, person_generation)?;
        let public = <Kem as hpke::Kem>::PublicKey::from_bytes(person_public).map_err(|_| DriveError::Invalid("public key"))?;
        let (encapped, ciphertext) =
            hpke::single_shot_seal::<AesGcm256, HkdfSha256, Kem, _>(&OpModeS::Base, &public, COPY_INFO, self.seed.as_bytes(), &aad, &mut SystemRng)
                .map_err(|_| DriveError::Failed("hpke seal"))?;
        Ok([encapped.to_bytes().as_slice(), &ciphertext].concat())
    }

    /// Opens the member's copy with their person key and checks it is the published generation: a copy made for
    /// another member, share, generation or person key does not open.
    pub fn open_for_member(
        sealed: &[u8],
        share: &ShareId,
        account: &str,
        person_generation: u32,
        person: &PersonKey,
        published: &ShareGeneration,
    ) -> Result<Self> {
        if sealed.len() < ENCAPPED {
            return Err(DriveError::Malformed("share copy"));
        }
        let aad = copy_aad(share, published.generation, account, person_generation)?;
        let (encapped, ciphertext) = sealed.split_at(ENCAPPED);
        let encapped = <Kem as hpke::Kem>::EncappedKey::from_bytes(encapped).map_err(|_| DriveError::Malformed("share copy"))?;
        let seed = hpke::single_shot_open::<AesGcm256, HkdfSha256, Kem>(&OpModeR::Base, &person.hpke_secret()?, &encapped, COPY_INFO, ciphertext, &aad)
            .map(Zeroizing::new)
            .map_err(|_| DriveError::Sealed("share copy"))?;
        Self::checked(&seed, published)
    }

    pub(crate) fn checked(seed: &[u8], published: &ShareGeneration) -> Result<Self> {
        let key = Self::from_seed(&Key::from_bytes(seed)?)?;
        if key.public != published.public_key {
            return Err(DriveError::Mismatch("share key"));
        }
        Ok(key)
    }

    /// The earlier generations, sealed with this one, so every member of the new generation reads what is older.
    pub fn seal_history(&self, share: &ShareId, generation: u32, earlier: &[(u32, ShareKey)]) -> Result<Vec<u8>> {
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
        crate::seal(&self.seed.derive(HISTORY_LABEL, b"")?, &history_aad(share, generation), &plain)
    }

    /// Opens the history and checks each generation against what was published.
    ///
    /// Unlike the person key's and a node's, a share's history may leave a generation out: one whose copies were sealed
    /// wrong, which no member opens. The manager's device that repairs it makes the next generation from the last one
    /// it opens and cannot put that one in (point 7; Keybase). What is in it is still checked: each
    /// number once, between 1 and `generation` − 1, at most HISTORY_MOST, each key the one published for its number.
    /// Only the share's key has this repair; the person key and node keys keep the whole range.
    pub fn open_history(&self, sealed: &[u8], share: &ShareId, generation: u32, published: &[ShareGeneration]) -> Result<Vec<(u32, ShareKey)>> {
        if generation <= 1 {
            return Err(DriveError::Invalid("history"));
        }
        let plain = crate::open(&self.seed.derive(HISTORY_LABEL, b"")?, &history_aad(share, generation), sealed, "history")?;
        if plain.is_empty() || plain.len() % 36 != 0 || plain.len() / 36 > HISTORY_MOST {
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
        out.sort_by_key(|(n, _)| *n);
        let in_range = out.iter().all(|(n, _)| (1..generation).contains(n));
        if !in_range || out.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(DriveError::Mismatch("history"));
        }
        Ok(out)
    }
}

#[cfg(feature = "fuzzing")]
impl ShareKey {
    /// For the fuzzer only: `plain` sealed as the history of `generation` is, for the reader behind AES-GCM in
    /// [`ShareKey::open_history`].
    #[doc(hidden)]
    pub fn fuzz_history(&self, share: &ShareId, generation: u32, plain: &[u8]) -> Result<Vec<u8>> {
        crate::seal(&self.seed.derive(HISTORY_LABEL, b"")?, &history_aad(share, generation), plain)
    }
}

impl ShareGeneration {
    /// Checks the author's signature; whether the author is a device of a member allowed to make it is the caller's
    /// check, against the device records.
    pub fn verify(&self, share: &ShareId, author: &DevicePublic) -> Result<()> {
        author.verify(GENERATION_LABEL, &generation_body(share, self.generation, &self.public_key)?, &self.signature)
    }
}

fn generation_body(share: &ShareId, generation: u32, public: &[u8; 32]) -> Result<Vec<u8>> {
    if generation == 0 {
        return Err(DriveError::Invalid("generation"));
    }
    Ok(Writer::new().u8(FORMAT).bytes(share).u32(generation).bytes(public).finish())
}

fn copy_aad(share: &ShareId, generation: u32, account: &str, person_generation: u32) -> Result<Vec<u8>> {
    if generation == 0 || person_generation == 0 {
        return Err(DriveError::Invalid("generation"));
    }
    Ok(Writer::new().u8(FORMAT).bytes(share).u32(generation).short(account_id(account)?).u32(person_generation).finish())
}

fn history_aad(share: &ShareId, generation: u32) -> Vec<u8> {
    Writer::new().u8(FORMAT).bytes(share).u32(generation).finish()
}

/// Where a removed device of a member was cut off in a share (the design notes for the person's own volume; for a share by design): the share's journal epoch and head, signed by another device of the same person.
/// Members refuse anything that device signed in the share after that place, whatever the server hands them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareCut {
    /// The removed device (`DeviceRecord::author`).
    pub removed: String,
    /// The share's journal epoch at the cut.
    pub epoch: u64,
    /// The share's journal head at the cut: nothing of the removed device after it is believed.
    pub seq: u64,
    /// The remover's Ed25519 signature.
    pub signature: [u8; 64],
}

impl ShareCut {
    /// Signed by the device that removed `removed`, of the same `account`.
    pub fn issue(device: &DeviceKeys, share: &ShareId, account: &str, removed: &str, epoch: u64, seq: u64) -> Result<Self> {
        let signature = device.sign(CUT_LABEL, &cut_body(share, account, removed, epoch, seq)?);
        Ok(Self { removed: removed.into(), epoch, seq, signature })
    }

    /// Checks the remover's signature; that the remover is a device of `account` is the caller's check.
    pub fn verify(&self, share: &ShareId, account: &str, remover: &DevicePublic) -> Result<()> {
        remover.verify(CUT_LABEL, &cut_body(share, account, &self.removed, self.epoch, self.seq)?, &self.signature)
    }
}

fn cut_body(share: &ShareId, account: &str, removed: &str, epoch: u64, seq: u64) -> Result<Vec<u8>> {
    if removed.is_empty() || removed.len() > 64 {
        return Err(DriveError::Invalid("removed device"));
    }
    Ok(Writer::new().u8(FORMAT).bytes(share).short(account_id(account)?).short(removed.as_bytes()).u64(epoch).u64(seq).finish())
}
