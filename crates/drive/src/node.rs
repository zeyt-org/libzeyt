// SPDX-License-Identifier: Apache-2.0
//! A folder or file in the tree (Proton Drive's node): its key sealed under its parent's, its name encrypted under the
//! parent, the keyed hash the server keeps names unique by, and the author device's signature over all of it. The
//! root's key is sealed for the person's key. Moving or renaming a node seals the same key again for the new parent.
//!
//! ```text
//! node key = AES-GCM(HKDF(parent key, "zeyt-drive-node-key-v1"), aad = parent id | item id) of the key
//!           | root: HPKE(person key, aad = 1 | account | generation | "root") of the key
//! name = AES-GCM(HKDF(parent key, "zeyt-drive-name-v1"), aad = parent id | item id) of the UTF-8 name
//! name hash = HMAC-SHA256(HKDF(parent key, "zeyt-drive-name-hash-v1"), NFC(lowercase(name)))
//! signature = Ed25519 by the author over 2 | kind | item id | parent id | generation (4) | parent's generation (4)
//!             | name | name hash | node key | history
//! history = AES-GCM(HKDF(node key, "zeyt-drive-node-history-v1"), aad = 2 | item id | generation)
//!             of (generation (4) | key (32))*, every earlier generation
//! ```
//!
//! Names are unique regardless of case, as in Dropbox and the file systems of Mac and Windows.
//!
//! **Generations** (Keybase's lazy key rotation and its `prev` chain): after a device is removed, a node's
//! key is replaced before anything new is sealed under it, by the first device that writes there. The new generation
//! carries the earlier ones sealed under it, so whoever holds the newest opens everything sealed before, and the removed
//! device, which knew the earlier keys only, opens nothing sealed since. A seal names the generation of the parent's
//! key it was made under; seals of format 1 (before generations) are generation 1 under generation 1.
//!
//! Inside a share ([`Parent::Share`]) the parent key is the share key's seal key for its generation,
//! not the parent folder's, and names are hashed with the share's names key: the same layout without a chain, so a
//! member removed before a generation opens nothing sealed with it. The share key's generation is the seal's parent
//! generation.

use unicode_normalization::UnicodeNormalization as _;
use zeroize::Zeroizing;

use crate::device::{DeviceKeys, DevicePublic};
use crate::person::{PersonKey, open_hpke, seal_to};
use crate::wire::{Reader, Writer, account_id};
use crate::{DriveError, ID_BYTES, Key, Result};

const FORMAT: u8 = 1;
const NODE_LABEL: &str = "zeyt-drive-node-v1";
const KEY_LABEL: &[u8] = b"zeyt-drive-node-key-v1";
const NAME_LABEL: &[u8] = b"zeyt-drive-name-v1";
const HASH_LABEL: &[u8] = b"zeyt-drive-name-hash-v1";
const HISTORY_LABEL: &[u8] = b"zeyt-drive-node-history-v1";
const GENERATIONS: u8 = 2;
const HISTORY_MOST: usize = 1000;
const NAME_MOST: usize = 255;
const ROOT_ID: [u8; ID_BYTES] = [0; ID_BYTES];

/// A node's key.
pub type NodeKey = Key;

/// Where a node is: the root (sealed for the person's key) or under a folder.
#[derive(Debug, Clone, Copy)]
pub enum Parent<'a> {
    /// The volume's root.
    Root {
        /// The account.
        account: &'a str,
        /// The person's key generation the root is sealed for.
        generation: u32,
    },
    /// A folder.
    Folder {
        /// Its id.
        id: [u8; ID_BYTES],
        /// Its key, of the generation the seal is made or was made under.
        key: &'a NodeKey,
        /// That key's generation: 1, 2, …
        generation: u32,
    },
    /// A folder of a share, or its root (the zero id): sealed straight with the share key ([`crate::share`]).
    Share {
        /// The parent folder's id.
        id: [u8; ID_BYTES],
        /// The seal key of the share key's generation the node is sealed with.
        seal: &'a NodeKey,
        /// That generation.
        generation: u32,
        /// The share's names key (from generation 1).
        names: &'a NodeKey,
    },
}

/// A folder or a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A folder.
    Folder,
    /// A file.
    File,
}

/// What the device sends for a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeSeal {
    /// The encrypted name.
    pub name: Vec<u8>,
    /// The keyed name hash.
    pub name_hash: [u8; 32],
    /// The node key, sealed for the parent.
    pub node_key: Vec<u8>,
    /// The author's signature.
    pub signature: [u8; 64],
    /// The key's generation, the parent's it is sealed under and the earlier keys; None in a seal of format 1.
    pub generations: Option<Generations>,
}

/// Which generations a seal is made with (signed with the rest).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generations {
    /// The node key's generation: 1 for a new node, one more at each replacement.
    pub node: u32,
    /// The generation of the parent's key the node key and name are sealed under; for the root, the person key's.
    pub parent: u32,
    /// The earlier generations sealed under this one; None for generation 1.
    pub history: Option<Vec<u8>>,
}

/// A node opened and checked.
#[derive(Debug)]
pub struct OpenedNode {
    /// Its name.
    pub name: String,
    /// Its key.
    pub key: NodeKey,
    /// The key's generation.
    pub generation: u32,
    /// The earlier generations, oldest first, from the history: what was sealed under them still opens.
    pub earlier: Vec<(u32, NodeKey)>,
}

/// Checks a name: 1 to 255 bytes, no `/`, `\`, NUL, control characters or Unicode BiDi controls, not `.` or `..`.
pub fn check_name(name: &str) -> Result<()> {
    let bad_char = |c: char| {
        matches!(
            c,
            '/' | '\\' | '\0' | '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        ) || c.is_control()
    };
    let ok = !name.is_empty() && name.len() <= NAME_MOST && !name.chars().any(bad_char) && name != "." && name != "..";
    ok.then_some(()).ok_or(DriveError::Invalid("name"))
}

/// The keyed hash of `name` under a folder. Names that differ only in case or Unicode form have the same hash.
pub fn name_hash(parent: &NodeKey, name: &str) -> Result<[u8; 32]> {
    let folded: String = name.nfc().collect::<String>().to_lowercase().nfc().collect();
    let key = parent.derive(HASH_LABEL, b"")?;
    let tag = ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key.as_bytes()), folded.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    Ok(out)
}

impl Parent<'_> {
    fn id(&self) -> [u8; ID_BYTES] {
        match self {
            Parent::Root { .. } => ROOT_ID,
            Parent::Folder { id, .. } | Parent::Share { id, .. } => *id,
        }
    }

    fn generation(&self) -> u32 {
        match self {
            Parent::Root { generation, .. } | Parent::Folder { generation, .. } | Parent::Share { generation, .. } => *generation,
        }
    }

    fn root_aad(account: &str, generation: u32) -> Result<Vec<u8>> {
        Ok(Writer::new().u8(FORMAT).short(account_id(account)?).u32(generation).bytes(b"root").finish())
    }

    /// The key names are encrypted under: the parent's, the share's seal key, or for the root its own.
    fn name_key<'k>(&'k self, own: &'k NodeKey) -> &'k NodeKey {
        match self {
            Parent::Root { .. } => own,
            Parent::Folder { key, .. } => key,
            Parent::Share { seal, .. } => seal,
        }
    }

    /// The key names are hashed under: as [`Self::name_key`], but in a share its names key, the same in every generation.
    fn hash_key<'k>(&'k self, own: &'k NodeKey) -> &'k NodeKey {
        match self {
            Parent::Share { names, .. } => names,
            _ => self.name_key(own),
        }
    }
}

fn signed_body(kind: Kind, item: &[u8; ID_BYTES], parent: &[u8; ID_BYTES], seal: &NodeSeal) -> Vec<u8> {
    let kind = match kind {
        Kind::Folder => 1,
        Kind::File => 2,
    };
    let Some(generations) = &seal.generations else {
        return Writer::new()
            .u8(FORMAT)
            .u8(kind)
            .bytes(item)
            .bytes(parent)
            .long(&seal.name)
            .bytes(&seal.name_hash)
            .long(&seal.node_key)
            .finish();
    };
    Writer::new()
        .u8(GENERATIONS)
        .u8(kind)
        .bytes(item)
        .bytes(parent)
        .u32(generations.node)
        .u32(generations.parent)
        .long(&seal.name)
        .bytes(&seal.name_hash)
        .long(&seal.node_key)
        .long(generations.history.as_deref().unwrap_or_default())
        .finish()
}

#[cfg(test)]
pub(crate) const NODE_LABEL_FOR_TESTS: &str = NODE_LABEL;

#[cfg(test)]
pub(crate) fn signed_body_for_tests(kind: Kind, item: &[u8; ID_BYTES], parent: &[u8; ID_BYTES], seal: &NodeSeal) -> Vec<u8> {
    signed_body(kind, item, parent, seal)
}

fn history_aad(item: &[u8; ID_BYTES], generation: u32) -> Vec<u8> {
    Writer::new().u8(GENERATIONS).bytes(item).u32(generation).finish()
}

/// The earlier generations of a node's key, sealed under the new one (Keybase's `prev`).
fn seal_history(key: &NodeKey, item: &[u8; ID_BYTES], generation: u32, earlier: &[(u32, NodeKey)]) -> Result<Option<Vec<u8>>> {
    let mut numbers: Vec<u32> = earlier.iter().map(|(n, _)| *n).collect();
    numbers.sort_unstable();
    if earlier.len() > HISTORY_MOST || !crate::wire::exactly_below(&numbers, generation) {
        return Err(DriveError::Invalid("history"));
    }
    if generation == 1 {
        return Ok(None);
    }
    let mut writer = Writer::new();
    for (number, earlier) in earlier {
        writer.u32(*number).bytes(earlier.as_bytes());
    }
    let plain = Zeroizing::new(writer.finish());
    Ok(Some(crate::seal(&key.derive(HISTORY_LABEL, b"")?, &history_aad(item, generation), &plain)?))
}

fn open_history(key: &NodeKey, item: &[u8; ID_BYTES], generation: u32, sealed: Option<&[u8]>) -> Result<Vec<(u32, NodeKey)>> {
    let Some(sealed) = sealed else {
        return if generation == 1 { Ok(vec![]) } else { Err(DriveError::Mismatch("history")) };
    };
    if generation == 1 {
        return Err(DriveError::Malformed("history"));
    }
    let plain = crate::open(&key.derive(HISTORY_LABEL, b"")?, &history_aad(item, generation), sealed, "history")?;
    if plain.len() % 36 != 0 {
        return Err(DriveError::Malformed("history"));
    }
    let mut out = Vec::new();
    let mut reader = Reader::new(&plain, "history");
    while !reader.rest().is_empty() {
        out.push((reader.u32()?, Key::from_bytes(reader.take(32)?)?));
    }
    let mut numbers: Vec<u32> = out.iter().map(|(n, _)| *n).collect();
    numbers.sort_unstable();
    if !crate::wire::exactly_below(&numbers, generation) {
        return Err(DriveError::Mismatch("history"));
    }
    out.sort_by_key(|(n, _)| *n);
    Ok(out)
}

/// For the fuzzer only: a node under a folder or a share with its key of `generation` and `plain` as the history
/// sealed under it, signed by `device` — the history's reader in [`NodeSeal::open`] is behind that signature and
/// AES-GCM.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_history(device: &DeviceKeys, parent: Parent<'_>, item: [u8; ID_BYTES], kind: Kind, key: &NodeKey, generation: u32, plain: &[u8]) -> Result<NodeSeal> {
    let mut seal = NodeSeal::create(device, parent, None, item, kind, "a", key, 1, &[])?;
    let history = crate::seal(&key.derive(HISTORY_LABEL, b"")?, &history_aad(&item, generation), plain)?;
    seal.generations = Some(Generations { node: generation, parent: parent.generation(), history: Some(history) });
    seal.signature = device.sign(NODE_LABEL, &signed_body(kind, &item, &parent.id(), &seal));
    Ok(seal)
}

fn aad(parent: &[u8; ID_BYTES], item: &[u8; ID_BYTES]) -> Vec<u8> {
    [parent.as_slice(), item].concat()
}

impl NodeSeal {
    /// Seals a node: a new one, an existing one moved or renamed (the same `key`, a new parent or name), or one whose
    /// key is replaced (`generation` one more, `earlier` every generation before). `item` is the node's id; `person` is
    /// the person's key the root is sealed for, needed only for the root.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        device: &DeviceKeys,
        parent: Parent<'_>,
        person: Option<&PersonKey>,
        item: [u8; ID_BYTES],
        kind: Kind,
        name: &str,
        key: &NodeKey,
        generation: u32,
        earlier: &[(u32, NodeKey)],
    ) -> Result<Self> {
        check_name(name)?;
        if generation == 0 || parent.generation() == 0 {
            return Err(DriveError::Invalid("generation"));
        }
        let history = seal_history(key, &item, generation, earlier)?;
        let parent_id = parent.id();
        let aad = aad(&parent_id, &item);
        let node_key = match parent {
            Parent::Root { account, generation } => {
                let person = person.ok_or(DriveError::Invalid("person key"))?;
                seal_to(person.public_key(), &Parent::root_aad(account, generation)?, key.as_bytes())?
            }
            Parent::Folder { key: parent_key, .. } | Parent::Share { seal: parent_key, .. } => {
                crate::seal(&parent_key.derive(KEY_LABEL, b"")?, &aad, key.as_bytes())?
            }
        };
        let name_key = parent.name_key(key);
        let sealed_name = crate::seal(&name_key.derive(NAME_LABEL, b"")?, &aad, name.as_bytes())?;
        let generations = Generations { node: generation, parent: parent.generation(), history };
        let mut seal =
            NodeSeal { name: sealed_name, name_hash: name_hash(parent.hash_key(key), name)?, node_key, signature: [0; 64], generations: Some(generations) };
        seal.signature = device.sign(NODE_LABEL, &signed_body(kind, &item, &parent_id, &seal));
        Ok(seal)
    }

    /// The generation of the parent's key this seal was made under: the key [`NodeSeal::open`] needs.
    pub fn parent_generation(&self) -> u32 {
        self.generations.as_ref().map_or(1, |g| g.parent)
    }

    /// The generation of the node key it carries.
    pub fn generation(&self) -> u32 {
        self.generations.as_ref().map_or(1, |g| g.node)
    }

    /// Checks the author's signature, opens the key, its earlier generations and the name, and checks the name against
    /// its hash: a server that swapped names, keys, histories or hashes between nodes is caught here. `parent` must be
    /// the key of [`NodeSeal::parent_generation`].
    pub fn open(
        &self,
        author: &DevicePublic,
        parent: Parent<'_>,
        person: Option<&PersonKey>,
        item: [u8; ID_BYTES],
        kind: Kind,
    ) -> Result<OpenedNode> {
        let parent_id = parent.id();
        let aad = aad(&parent_id, &item);
        author.verify(NODE_LABEL, &signed_body(kind, &item, &parent_id, self), &self.signature)?;
        // A seal of format 1 was made under the parent's first key, except the root's (sealed for the generation of the
        // person key its place names, which the caller passes).
        let made_under = match (&self.generations, parent) {
            (None, Parent::Root { generation, .. }) => generation,
            _ => self.parent_generation(),
        };
        if parent.generation() != made_under || self.generation() == 0 {
            return Err(DriveError::Mismatch("generation"));
        }
        let key_bytes: Zeroizing<Vec<u8>> = match parent {
            Parent::Root { account, generation } => {
                let person = person.ok_or(DriveError::Invalid("person key"))?;
                open_hpke(&person.hpke_secret()?, &Parent::root_aad(account, generation)?, &self.node_key)?
            }
            Parent::Folder { key: parent_key, .. } | Parent::Share { seal: parent_key, .. } => {
                crate::open(&parent_key.derive(KEY_LABEL, b"")?, &aad, &self.node_key, "node key")?
            }
        };
        let key = Key::from_bytes(&key_bytes)?;
        let name_key = parent.name_key(&key);
        let name = crate::open(&name_key.derive(NAME_LABEL, b"")?, &aad, &self.name, "name")?;
        let name = String::from_utf8(name.to_vec()).map_err(|_| DriveError::Malformed("name"))?;
        check_name(&name).map_err(|_| DriveError::Malformed("name"))?;
        if name_hash(parent.hash_key(&key), &name)? != self.name_hash {
            return Err(DriveError::Mismatch("name hash"));
        }
        let generation = self.generation();
        let earlier = open_history(&key, &item, generation, self.generations.as_ref().and_then(|g| g.history.as_deref()))?;
        Ok(OpenedNode { name, key, generation, earlier })
    }
}
