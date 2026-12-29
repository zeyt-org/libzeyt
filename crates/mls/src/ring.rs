// SPDX-License-Identifier: Apache-2.0
//! The content key ring: lasting keys that content is sealed with, handed to every epoch anew under a
//! key only that epoch's members can export. A newcomer reads everything; whoever left does not get the newer versions.
//!
//! ```text
//! wrapping key = MLS-Exporter("zeyt ring", group id, 32) of the epoch
//! sealed ring = 1 (format) | epoch (u64) | newest version (u32) | nonce (12) | AES-256-GCM(ring) | tag (16)
//! AAD = "zeyt-ring-v1" | 0x00 | group id (u16 length) | 1 | epoch | newest version
//! ring = count (u32) | each: version (u32) | created at epoch (u64) | key (32)
//! ```
//!
//! A group chat seals not the whole ring but its part made since the newest commit that brought an account in, with
//! format 2 in the same header: whoever joined gets the version made for them and later ones, never an earlier one. On a
//! device such a ring may start above 1 and miss versions it never got; the account's copies fill them in.
//!
//! ```text
//! content = nonce (12) | AES-256-GCM(plaintext) | tag (16),
//!                AAD "zeyt-entry-v1" | 0x00 | group id (u16 length) | entry id (u16 length) | version (u32)
//! ```

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom as _, SystemRandom};
use zeroize::Zeroizing;

use crate::{MlsError, Result};

const FORMAT: u8 = 1;
/// A part of the ring: what a group chat seals for an epoch.
const PART_FORMAT: u8 = 2;
/// The exporter label of the ring's wrapping key.
pub(crate) const EXPORTER_LABEL: &str = "zeyt ring";
const RING_AAD: &[u8] = b"zeyt-ring-v1\0";
const ENTRY_AAD: &[u8] = b"zeyt-entry-v1\0";
pub(crate) const VERSIONS_MOST: usize = 100_000;

/// One version of the ring.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Version {
    pub(crate) version: u32,
    pub(crate) created_epoch: u64,
    pub(crate) key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Version")
            .field("version", &self.version)
            .field("created_epoch", &self.created_epoch)
            .finish_non_exhaustive()
    }
}

/// The versions a device knows, oldest first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Ring(Vec<Version>);

impl Ring {
    /// A ring with its first version, made with the group.
    pub(crate) fn first(epoch: u64) -> Result<Self> {
        Ok(Self(vec![Version {
            version: 1,
            created_epoch: epoch,
            key: random_key()?,
        }]))
    }

    /// A ring of these versions, if they are a whole one: from 1 on without gaps, each made after the one before.
    pub(crate) fn whole(versions: Vec<Version>) -> Option<Self> {
        let numbered = versions
            .iter()
            .enumerate()
            .all(|(i, v)| v.version as usize == i + 1);
        let in_order = versions
            .windows(2)
            .all(|pair| pair[0].created_epoch < pair[1].created_epoch);
        (!versions.is_empty() && versions.len() <= VERSIONS_MOST && numbered && in_order)
            .then_some(Self(versions))
    }

    pub(crate) fn newest(&self) -> Option<&Version> {
        self.0.last()
    }

    pub(crate) fn get(&self, version: u32) -> Option<&Version> {
        self.0.iter().find(|v| v.version == version)
    }

    /// Every version, oldest first.
    pub(crate) fn versions(&self) -> &[Version] {
        &self.0
    }

    /// The ring with a new version for content after `epoch` (a commit that removes someone).
    pub(crate) fn advanced(&self, epoch: u64) -> Result<Self> {
        let next = match self.newest() {
            Some(v) => v
                .version
                .checked_add(1)
                .ok_or(MlsError::State("ring version limit"))?,
            None => 1,
        };
        if next as usize > VERSIONS_MOST {
            return Err(MlsError::State("ring version limit"));
        }
        let mut versions = self.0.clone();
        versions.push(Version {
            version: next,
            created_epoch: epoch,
            key: random_key()?,
        });
        Ok(Self(versions))
    }

    /// A ring of a group chat on a device: versions in order, each made after the one before, possibly from above 1 and
    /// with gaps.
    pub(crate) fn part(versions: Vec<Version>) -> Option<Self> {
        let in_order = versions.windows(2).all(|pair| {
            pair[0].version < pair[1].version && pair[0].created_epoch < pair[1].created_epoch
        });
        let bounds_ok = versions
            .iter()
            .all(|v| v.version >= 1 && (v.version as usize) <= VERSIONS_MOST);
        (!versions.is_empty() && versions.len() <= VERSIONS_MOST && bounds_ok && in_order)
            .then_some(Self(versions))
    }

    /// The versions made at `epoch` or after.
    pub(crate) fn since(&self, epoch: u64) -> Self {
        Self(
            self.0
                .iter()
                .filter(|v| v.created_epoch >= epoch)
                .cloned()
                .collect(),
        )
    }

    /// This ring with the versions of `part` it lacks, if they agree: every version both know has the same key and
    /// epoch, the part's newest is not older than this ring's, and the whole is still in order.
    pub(crate) fn merged(&self, part: &Ring) -> Option<Self> {
        let agree = part.0.iter().all(|theirs| {
            self.get(theirs.version).is_none_or(|mine| {
                mine.created_epoch == theirs.created_epoch
                    && crate::same(mine.key.as_ref(), theirs.key.as_ref())
            })
        });
        let newest = |ring: &Ring| ring.newest().map_or(0, |v| v.version);
        if !agree || newest(part) < newest(self) {
            return None;
        }
        let mut versions = self.0.clone();
        for theirs in &part.0 {
            if self.get(theirs.version).is_none() {
                versions.push(theirs.clone());
            }
        }
        versions.sort_by_key(|v| v.version);
        Self::part(versions)
    }

    /// Whether `other` keeps every version this ring knows, unchanged (both key and created epoch): a ring only grows.
    pub(crate) fn is_kept_by(&self, other: &Ring) -> bool {
        self.0.iter().all(|mine| {
            other.get(mine.version).is_some_and(|theirs| {
                theirs.created_epoch == mine.created_epoch
                    && crate::same(theirs.key.as_ref(), mine.key.as_ref())
            })
        })
    }

    pub(crate) fn to_plain(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(4 + self.0.len() * 44));
        out.extend_from_slice(&(self.0.len() as u32).to_be_bytes());
        for version in &self.0 {
            out.extend_from_slice(&version.version.to_be_bytes());
            out.extend_from_slice(&version.created_epoch.to_be_bytes());
            out.extend_from_slice(version.key.as_ref());
        }
        out
    }

    pub(crate) fn from_plain(bytes: &[u8]) -> Result<Self> {
        let ring = Self::read_plain(bytes)?;
        // Versions count up from 1 without gaps and with strictly increasing creation epochs.
        Self::whole(ring.0).ok_or(MlsError::Malformed("ring"))
    }

    /// A group chat's ring as a device keeps it, or a part sealed for an epoch ([`Ring::part`]).
    pub(crate) fn from_plain_part(bytes: &[u8]) -> Result<Self> {
        Self::part(Self::read_plain(bytes)?.0).ok_or(MlsError::Malformed("ring"))
    }

    fn read_plain(bytes: &[u8]) -> Result<Self> {
        const BAD: MlsError = MlsError::Malformed("ring");
        let (count, mut rest) = bytes.split_first_chunk::<4>().ok_or(BAD)?;
        let count = u32::from_be_bytes(*count) as usize;
        if count == 0 || count > VERSIONS_MOST || rest.len() != count * 44 {
            return Err(BAD);
        }
        let mut versions = Vec::with_capacity(count);
        while let Some((chunk, tail)) = rest.split_first_chunk::<44>() {
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(&chunk[12..]);
            versions.push(Version {
                version: u32::from_be_bytes(chunk[..4].try_into().map_err(|_| BAD)?),
                created_epoch: u64::from_be_bytes(chunk[4..12].try_into().map_err(|_| BAD)?),
                key,
            });
            rest = tail;
        }
        Ok(Self(versions))
    }

    /// Seals the ring for the members of `epoch`.
    pub(crate) fn seal(&self, wrapping_key: &[u8], group_id: &[u8], epoch: u64) -> Result<Vec<u8>> {
        self.seal_as(FORMAT, wrapping_key, group_id, epoch)
    }

    /// Seals this part of a group chat's ring for the members of `epoch`.
    pub(crate) fn seal_part(
        &self,
        wrapping_key: &[u8],
        group_id: &[u8],
        epoch: u64,
    ) -> Result<Vec<u8>> {
        if self.0.is_empty() {
            return Err(MlsError::State("no version since the last join"));
        }
        self.seal_as(PART_FORMAT, wrapping_key, group_id, epoch)
    }

    fn seal_as(
        &self,
        format: u8,
        wrapping_key: &[u8],
        group_id: &[u8],
        epoch: u64,
    ) -> Result<Vec<u8>> {
        let newest = self.newest().map_or(0, |v| v.version);
        let mut header = vec![format];
        header.extend_from_slice(&epoch.to_be_bytes());
        header.extend_from_slice(&newest.to_be_bytes());
        let aad = ring_aad(group_id, &header)?;
        let sealed = seal(wrapping_key, &aad, &self.to_plain())?;
        Ok([header, sealed].concat())
    }

    /// Opens a ring sealed for `epoch`.
    pub(crate) fn open(
        sealed: &[u8],
        wrapping_key: &[u8],
        group_id: &[u8],
        epoch: u64,
    ) -> Result<Self> {
        Self::open_as(FORMAT, sealed, wrapping_key, group_id, epoch)
    }

    /// Opens a part of a group chat's ring sealed for `epoch`.
    pub(crate) fn open_part(
        sealed: &[u8],
        wrapping_key: &[u8],
        group_id: &[u8],
        epoch: u64,
    ) -> Result<Self> {
        Self::open_as(PART_FORMAT, sealed, wrapping_key, group_id, epoch)
    }

    fn open_as(
        format: u8,
        sealed: &[u8],
        wrapping_key: &[u8],
        group_id: &[u8],
        epoch: u64,
    ) -> Result<Self> {
        if sealed.len() < 13 || sealed[0] != format {
            return Err(MlsError::Malformed("sealed ring"));
        }
        let (header, body) = sealed.split_at(13);
        let sealed_epoch = u64::from_be_bytes(
            header[1..9]
                .try_into()
                .map_err(|_| MlsError::Malformed("sealed ring"))?,
        );
        if sealed_epoch != epoch {
            return Err(MlsError::Mismatch("ring epoch"));
        }
        let newest = u32::from_be_bytes(
            header[9..13]
                .try_into()
                .map_err(|_| MlsError::Malformed("sealed ring"))?,
        );
        let plain = open(wrapping_key, &ring_aad(group_id, header)?, body)?;
        let ring = if format == FORMAT {
            Self::from_plain(&plain)?
        } else {
            Self::from_plain_part(&plain)?
        };
        if ring.newest().map(|v| v.version) != Some(newest) {
            return Err(MlsError::Malformed("ring"));
        }
        Ok(ring)
    }
}

/// A key restored from the account's copy, and whether a device of the account itself vouches for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeptKey {
    pub(crate) version: Version,
    pub(crate) own: bool,
}

/// Restored keys that do not make a whole ring yet, by version:
///
/// ```text
/// kept = count (u32) | each: version (u32) | created at epoch (u64) | key (32) | own (u8: 0 or 1)
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Kept(pub(crate) Vec<KeptKey>);

impl Kept {
    const ENTRY_BYTES: usize = 45;

    pub(crate) fn get(&self, version: u32) -> Option<&Version> {
        self.0
            .iter()
            .map(|kept| &kept.version)
            .find(|kept| kept.version == version)
    }

    /// Whether `ring` has every key the account's own devices vouch for, unchanged. What only others put in the copy
    /// does not stand against a ring the group's members hand out.
    pub(crate) fn is_kept_by(&self, ring: &Ring) -> bool {
        self.0.iter().filter(|kept| kept.own).all(|kept| {
            ring.get(kept.version.version)
                .is_some_and(|theirs| crate::same(theirs.key.as_ref(), kept.version.key.as_ref()))
        })
    }

    pub(crate) fn to_plain(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(4 + self.0.len() * Self::ENTRY_BYTES));
        out.extend_from_slice(&(self.0.len() as u32).to_be_bytes());
        for KeptKey { version, own } in &self.0 {
            out.extend_from_slice(&version.version.to_be_bytes());
            out.extend_from_slice(&version.created_epoch.to_be_bytes());
            out.extend_from_slice(version.key.as_ref());
            out.push(u8::from(*own));
        }
        out
    }

    pub(crate) fn from_plain(bytes: &[u8]) -> Result<Self> {
        const BAD: MlsError = MlsError::Malformed("kept keys");
        let (count, rest) = bytes.split_first_chunk::<4>().ok_or(BAD)?;
        let count = u32::from_be_bytes(*count) as usize;
        if count > VERSIONS_MOST || rest.len() != count * Self::ENTRY_BYTES {
            return Err(BAD);
        }
        rest.chunks_exact(Self::ENTRY_BYTES)
            .map(|chunk| {
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&chunk[12..44]);
                Ok(KeptKey {
                    version: Version {
                        version: u32::from_be_bytes(chunk[..4].try_into().map_err(|_| BAD)?),
                        created_epoch: u64::from_be_bytes(
                            chunk[4..12].try_into().map_err(|_| BAD)?,
                        ),
                        key,
                    },
                    own: match chunk[44] {
                        0 => false,
                        1 => true,
                        _ => return Err(BAD),
                    },
                })
            })
            .collect::<Result<_>>()
            .map(Self)
    }
}

fn ring_aad(group_id: &[u8], header: &[u8]) -> Result<Vec<u8>> {
    let length = u16::try_from(group_id.len()).map_err(|_| MlsError::Invalid("group id"))?;
    Ok([RING_AAD, &length.to_be_bytes(), group_id, header].concat())
}

fn entry_aad(group_id: &[u8], entry_id: &[u8], version: u32) -> Result<Vec<u8>> {
    let group_length = u16::try_from(group_id.len()).map_err(|_| MlsError::Invalid("group id"))?;
    let entry_length = u16::try_from(entry_id.len()).map_err(|_| MlsError::Invalid("entry id"))?;
    Ok([
        ENTRY_AAD,
        &group_length.to_be_bytes(),
        group_id,
        &entry_length.to_be_bytes(),
        entry_id,
        &version.to_be_bytes(),
    ]
    .concat())
}

/// Seals a piece of content (a file's key and description, later a message) with the ring's newest version.
pub(crate) fn seal_entry(
    ring: &Ring,
    group_id: &[u8],
    entry_id: &[u8],
    plaintext: &[u8],
) -> Result<(u32, Vec<u8>)> {
    let newest = ring.newest().ok_or(MlsError::State("no ring"))?;
    let sealed = seal(
        newest.key.as_ref(),
        &entry_aad(group_id, entry_id, newest.version)?,
        plaintext,
    )?;
    Ok((newest.version, sealed))
}

/// Opens content sealed with `version` of the ring.
pub(crate) fn open_entry(
    version: &Version,
    group_id: &[u8],
    entry_id: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    open(
        version.key.as_ref(),
        &entry_aad(group_id, entry_id, version.version)?,
        sealed,
    )
}

fn random_key() -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    SystemRandom::new()
        .fill(key.as_mut())
        .map_err(|_| MlsError::Failed("random"))?;
    Ok(key)
}

/// A number nobody chose, for [`crate::Group`]'s stamp.
pub(crate) fn random_number() -> Result<i64> {
    let mut bytes = [0u8; 8];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| MlsError::Failed("random"))?;
    Ok(i64::from_le_bytes(bytes))
}

fn aead(key: &[u8]) -> Result<LessSafeKey> {
    Ok(LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, key).map_err(|_| MlsError::Failed("aead key"))?,
    ))
}

fn seal(key: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| MlsError::Failed("random"))?;
    let mut out = Zeroizing::new(plaintext.to_vec());
    aead(key)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut *out,
        )
        .map_err(|_| MlsError::Failed("aead seal"))?;
    Ok([&nonce[..], &out].concat())
}

fn open(key: &[u8], aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.len() < NONCE_LEN + AES_256_GCM.tag_len() {
        return Err(MlsError::Undecryptable);
    }
    let (nonce, body) = sealed.split_at(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| MlsError::Undecryptable)?;
    let mut buffer = Zeroizing::new(body.to_vec());
    let length = aead(key)?
        .open_in_place(nonce, Aad::from(aad), buffer.as_mut_slice())
        .map_err(|_| MlsError::Undecryptable)?
        .len();
    buffer.truncate(length);
    Ok(buffer)
}
