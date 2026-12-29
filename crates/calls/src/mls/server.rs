// SPDX-License-Identifier: Apache-2.0
//! What the calls service does with a call's group, with RustCrypto and
//! without any secret of the group: it builds the public state from the creator's group info, signs `Add` and `Remove`
//! as the group's external sender, takes the first commit of each epoch that checks, and hands the ratchet tree to the
//! devices a commit welcomes. The state is a value the service keeps until the call ends ([`Group::to_bytes`]).

use std::collections::HashMap;

use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_memory_storage::MemoryStorage;
use openmls_rust_crypto::{OpenMlsRustCrypto, RustCrypto};
use openmls_traits::types::SignatureScheme;
use sha2::{Digest as _, Sha256};

use super::{
    CIPHERSUITE, CallMlsError, KEY_PACKAGE_MOST, LeafKeys, Result, changes, check_key_package,
    check_update_path, group_id, identity_of, leaves, mls, names_only, public_message,
    read_message, server_sender,
};

/// The service's external-sender key (`ZEYT_CALLS_MLS_KEY_FILE`): Ed25519.
pub struct ServerKey(SignatureKeyPair);

impl std::fmt::Debug for ServerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerKey").finish_non_exhaustive()
    }
}

impl ServerKey {
    /// The key of an Ed25519 seed.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self> {
        use ring::signature::KeyPair as _;
        let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(seed)
            .map_err(|_| CallMlsError::Invalid("an Ed25519 seed"))?;
        let public = pair.public_key().as_ref().to_vec();
        Ok(Self(SignatureKeyPair::from_raw(
            SignatureScheme::ED25519,
            seed.to_vec(),
            public,
        )))
    }

    /// A new random key (tests, a stand).
    pub fn generate() -> Result<Self> {
        SignatureKeyPair::new(SignatureScheme::ED25519)
            .map(Self)
            .map_err(mls)
    }

    /// The public key the devices get in `call_join` (`mls.external_sender`).
    #[must_use]
    pub fn public(&self) -> [u8; 32] {
        self.0.public().try_into().unwrap_or([0; 32])
    }
}

/// A commit the service took: the group's new epoch, the device that made it, and who came and went. A commit with
/// `added` and `removed` both empty carries no proposal: it is an update of its author's path,
/// which the service takes only from a newcomer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The epoch after the commit.
    pub epoch: u64,
    /// The identity of the committing device.
    pub author: String,
    /// Identities of the devices it added.
    pub added: Vec<String>,
    /// Identities of the devices it removed.
    pub removed: Vec<String>,
}

/// A proposal the service signed for the current epoch. `Add` binds the exact SHA-256 of the proposed `KeyPackage` so
/// a malicious member cannot substitute its own `KeyPackage` under the victim's identity.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Pending {
    Add {
        identity: String,
        key_package_hash: [u8; 32],
    },
    Remove(String),
}

/// A call's group as the service sees it: the public state of its current epoch and the proposals it signed for it.
pub struct Group {
    storage: MemoryStorage,
    public: PublicGroup,
    pending: Vec<Pending>,
    last_added_refs: Vec<KeyPackageRef>,
}

impl std::fmt::Debug for Group {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Group")
            .field("epoch", &self.epoch())
            .field("pending", &self.pending)
            .finish_non_exhaustive()
    }
}

/// The identity of a key package (`call_mls_key_package`) once it verifies: its signature, the suite, the size, and
/// what every group of a call asks of a leaf (its keys' lengths, what it says it supports, its lifetime).
pub fn key_package_identity(key_package: &[u8]) -> Result<String> {
    identity_of(read_key_package(key_package)?.leaf_node().credential())
}

fn read_key_package(bytes: &[u8]) -> Result<KeyPackage> {
    let MlsMessageBodyIn::KeyPackage(key_package) = read_message(bytes, KEY_PACKAGE_MOST)? else {
        return Err(CallMlsError::Malformed("key package"));
    };
    let key_package = key_package
        .validate(&RustCrypto::default(), ProtocolVersion::Mls10)
        .map_err(|_| CallMlsError::Refused("a key package that does not verify"))?;
    if key_package.ciphersuite() != CIPHERSUITE {
        return Err(CallMlsError::Refused("a key package of another suite"));
    }
    check_key_package(&key_package)?;
    Ok(key_package)
}

/// Verifies that a `welcome` message submitted alongside a commit parses as a well-formed MLS Welcome for our suite
/// with at least one encrypted secret (prevents trivial 1-byte garbage Welcome DoS against joining participants).
pub fn check_welcome(bytes: &[u8]) -> Result<()> {
    let MlsMessageBodyIn::Welcome(welcome) = read_message(bytes, super::MESSAGE_MOST)? else {
        return Err(CallMlsError::Malformed("welcome"));
    };
    if welcome.ciphersuite() != CIPHERSUITE {
        return Err(CallMlsError::Refused("a welcome of another suite"));
    }
    if welcome.secrets().is_empty() {
        return Err(CallMlsError::Malformed("welcome without secrets"));
    }
    Ok(())
}

fn key_package_digest(key_package: &KeyPackage) -> Result<[u8; 32]> {
    let serialized = key_package.tls_serialize_detached().map_err(mls)?;
    Ok(Sha256::digest(&serialized).into())
}

const STATE_VERSION: u8 = 2;

impl Group {
    /// The group of `call_id`, generation `generation`, from its creator's group info (`call_mls_group`, its tree in
    /// the `ratchet_tree` extension): epoch 0, the creator its only leaf, `key` its only external sender. Returns the
    /// group and the creator's identity, which the service compares with the device that sent it.
    pub fn create(
        call_id: &str,
        generation: u32,
        group_info: &[u8],
        key: &[u8; 32],
    ) -> Result<(Self, String)> {
        let server = server_sender(key)?;
        let MlsMessageBodyIn::GroupInfo(info) = read_message(group_info, super::MESSAGE_MOST)?
        else {
            return Err(CallMlsError::Malformed("group info"));
        };
        if info.group_id().as_slice() != group_id(call_id, generation).as_slice() {
            return Err(CallMlsError::Refused(
                "a group of another call or generation",
            ));
        }
        if info.epoch().as_u64() != 0 {
            return Err(CallMlsError::Refused("a new group is in epoch 0"));
        }
        if info.ciphersuite() != CIPHERSUITE {
            return Err(CallMlsError::Refused("a group of another suite"));
        }
        let tree = info
            .extensions()
            .ratchet_tree()
            .map(|extension| extension.ratchet_tree().clone())
            .ok_or(CallMlsError::Malformed("group info without its tree"))?;
        let storage = MemoryStorage::default();
        let (public, _) = PublicGroup::from_external(
            &RustCrypto::default(),
            &storage,
            tree,
            info,
            ProposalStore::new(),
        )
        .map_err(|_| CallMlsError::Refused("the group info does not verify"))?;
        if !names_only(public.group_context().extensions(), &server) {
            return Err(CallMlsError::Refused(
                "a group with another external sender",
            ));
        }
        let members = leaves(public.members())?;
        let [(_, creator)] = members.as_slice() else {
            return Err(CallMlsError::Refused("a new group has its creator alone"));
        };
        let creator = creator.clone();
        let group = Self {
            storage,
            public,
            pending: Vec::new(),
            last_added_refs: Vec::new(),
        };
        Ok((group, creator))
    }

    /// The group's epoch.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.public.group_context().epoch().as_u64()
    }

    /// Identities of every leaf.
    #[must_use]
    pub fn members(&self) -> Vec<String> {
        self.public
            .members()
            .filter_map(|member| identity_of(&member.credential).ok())
            .collect()
    }

    /// The ratchet tree of the current epoch, for `mls_welcome`.
    pub fn ratchet_tree(&self) -> Result<Vec<u8>> {
        self.public
            .export_ratchet_tree()
            .tls_serialize_detached()
            .map_err(mls)
    }

    /// The `Add` of the device of `identity` for the current epoch, signed as the external sender, for
    /// `mls_proposals`; the group keeps it until a commit is taken. The key package must verify, be of the suite and
    /// carry this identity; a device in the group already, or one already proposed, is refused, and so is a key
    /// package with a key some leaf of the group has: no device could commit it.
    pub fn propose_add(
        &mut self,
        key_package: &[u8],
        identity: &str,
        key: &ServerKey,
    ) -> Result<Vec<u8>> {
        let key_package = read_key_package(key_package)?;
        if identity_of(key_package.leaf_node().credential())? != identity {
            return Err(CallMlsError::Refused("a key package of another device"));
        }
        if self.members().iter().any(|member| member == identity) {
            return Err(CallMlsError::Refused("the device is in the call already"));
        }
        let already_proposed = self
            .pending
            .iter()
            .any(|p| matches!(p, Pending::Add { identity: id, .. } if id == identity));
        if already_proposed {
            return Err(CallMlsError::Refused("the device is proposed already"));
        }
        if !LeafKeys::of(self.public.members(), &[]).take(&key_package) {
            return Err(CallMlsError::Refused(
                "a key package with a key the group has already",
            ));
        }
        let key_package_hash = key_package_digest(&key_package)?;
        let pending = Pending::Add {
            identity: identity.to_owned(),
            key_package_hash,
        };
        let message = ExternalProposal::new_add::<OpenMlsRustCrypto>(
            key_package,
            self.public.group_id().clone(),
            self.public.group_context().epoch(),
            &key.0,
            SenderExtensionIndex::new(0),
        )
        .map_err(mls)?;
        let bytes = message.tls_serialize_detached().map_err(mls)?;
        self.pending.push(pending);
        Ok(bytes)
    }

    /// The `Remove` of a member's device for the current epoch, signed as the external sender; the group keeps it, and
    /// takes no commit of this epoch without it ([`CallMlsError::MissingRemovals`]).
    pub fn propose_remove(&mut self, identity: &str, key: &ServerKey) -> Result<Vec<u8>> {
        let leaf = leaves(self.public.members())?
            .into_iter()
            .find(|(_, member)| member == identity)
            .map(|(index, _)| index)
            .ok_or(CallMlsError::Invalid("not a member of the call"))?;
        let message = ExternalProposal::new_remove::<OpenMlsRustCrypto>(
            leaf,
            self.public.group_id().clone(),
            self.public.group_context().epoch(),
            &key.0,
            SenderExtensionIndex::new(0),
        )
        .map_err(mls)?;
        let bytes = message.tls_serialize_detached().map_err(mls)?;
        let pending = Pending::Remove(identity.to_owned());
        if !self.pending.contains(&pending) {
            self.pending.push(pending);
        }
        Ok(bytes)
    }

    /// Takes a commit (`call_mls_commit`) of the current epoch, as every member will check it — a member's signature,
    /// only adds and removals, each identity once — and against what the service proposed: every `Remove` it signed for
    /// the epoch is in it ([`CallMlsError::MissingRemovals`] otherwise), it adds and removes only devices the service
    /// proposed, and not its author. Adds it leaves out the service signs again for the next epoch. A commit of another epoch is
    /// [`CallMlsError::StaleEpoch`] (`stale_epoch`). On success the group moves to the next epoch and forgets the
    /// proposals of the last one (the service signs again whatever the commit left out).
    pub fn verify_commit(&mut self, commit: &[u8]) -> Result<Verified> {
        self.verify_commit_inner(commit, None, false)
    }

    /// Like [`Self::verify_commit`], but validates the accompanying `welcome` (when the commit adds members) before
    /// advancing the group's state, so a bad welcome leaves the group and its pending proposals intact.
    pub fn verify_commit_with_welcome(
        &mut self,
        commit: &[u8],
        welcome: Option<&[u8]>,
    ) -> Result<Verified> {
        self.verify_commit_inner(commit, welcome, true)
    }

    fn verify_commit_inner(
        &mut self,
        commit: &[u8],
        welcome: Option<&[u8]>,
        check_welcome: bool,
    ) -> Result<Verified> {
        let message = public_message(commit)?;
        let current = self.epoch();
        if message.epoch().as_u64() != current {
            return Err(CallMlsError::StaleEpoch {
                current,
                given: message.epoch().as_u64(),
            });
        }
        let processed = self
            .public
            .process_message(&RustCrypto::default(), message)
            .map_err(|_| CallMlsError::Refused("a commit that does not verify"))?;
        let Sender::Member(author_index) = *processed.sender() else {
            return Err(CallMlsError::Refused("a commit not by a member"));
        };
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            return Err(CallMlsError::Malformed("commit"));
        };
        check_update_path(&staged, author_index, self.public.members())?;
        let members = leaves(self.public.members())?;
        let applied = changes(&staged, &members, current)?;
        if applied.added.is_empty()
            && applied.removed.is_empty()
            && staged.update_path_leaf_node().is_none()
        {
            return Err(CallMlsError::Refused(
                "a commit with no proposals and no update path",
            ));
        }
        let author = members
            .iter()
            .find(|(index, _)| *index == author_index)
            .map(|(_, identity)| identity.clone())
            .ok_or(CallMlsError::Refused("a commit by no one"))?;
        // Every removal the service signed for the epoch is in it (whoever left loses the keys at once), and whatever
        // it carries is the service's. Adds it leaves out are signed again for the next epoch.
        let missing: Vec<String> = self
            .pending
            .iter()
            .filter_map(|pending| match pending {
                Pending::Remove(identity) if !applied.removed.contains(identity) => {
                    Some(identity.clone())
                }
                _ => None,
            })
            .collect();
        if !missing.is_empty() {
            return Err(CallMlsError::MissingRemovals(missing));
        }
        if applied.removed.contains(&author) {
            return Err(CallMlsError::Refused(
                "a commit that removes its own author",
            ));
        }
        for identity in &applied.removed {
            if !self.pending.contains(&Pending::Remove(identity.clone())) {
                return Err(CallMlsError::Refused(
                    "the commit removes a device the service did not propose",
                ));
            }
        }
        let provider = RustCrypto::default();
        let mut added_refs = Vec::new();
        for queued in staged.add_proposals() {
            let key_package = queued.add_proposal().key_package();
            let identity = identity_of(key_package.leaf_node().credential())?;
            let digest = key_package_digest(key_package)?;
            if !self.pending.contains(&Pending::Add {
                identity,
                key_package_hash: digest,
            }) {
                return Err(CallMlsError::Refused(
                    "the commit adds a device or key package the service did not propose",
                ));
            }
            let hash_ref = key_package.hash_ref(&provider).map_err(mls)?;
            added_refs.push(hash_ref);
        }
        if check_welcome {
            match (added_refs.is_empty(), welcome) {
                (false, Some(bytes)) => check_welcome_for_refs(bytes, &added_refs)?,
                (false, None) => return Err(CallMlsError::Malformed("welcome")),
                (true, Some(_)) => {
                    return Err(CallMlsError::Refused(
                        "a welcome for a commit that adds no one",
                    ));
                }
                (true, None) => {}
            }
        }
        self.public
            .merge_commit(&self.storage, *staged)
            .map_err(mls)?;
        self.pending.clear();
        self.last_added_refs = added_refs;
        Ok(Verified {
            epoch: applied.epoch,
            author,
            added: applied.added,
            removed: applied.removed,
        })
    }

    /// Verifies that `welcome` is well-formed for our suite and carries an `EncryptedGroupSecrets` entry for every
    /// `KeyPackageRef` added by the most recent [`Self::verify_commit`].
    pub fn check_last_welcome(&self, bytes: &[u8]) -> Result<()> {
        check_welcome_for_refs(bytes, &self.last_added_refs)
    }

    /// The state to keep: a version byte, the group id, the proposals of the epoch, then each key and value of
    /// OpenMLS's storage (keys in order), every piece after a 4-byte length, and SHA-256 of all that last: OpenMLS's
    /// memory storage panics on a value it cannot read, so a damaged state is refused before it gets there.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let values = self
            .storage
            .values
            .read()
            .map_err(|_| CallMlsError::Mls("the state's lock is poisoned".to_owned()))?;
        let mut out = vec![STATE_VERSION];
        let piece = |out: &mut Vec<u8>, bytes: &[u8]| -> Result<()> {
            let length = u32::try_from(bytes.len()).map_err(mls)?;
            out.extend_from_slice(&length.to_be_bytes());
            out.extend_from_slice(bytes);
            Ok(())
        };
        piece(&mut out, self.public.group_id().as_slice())?;
        piece(
            &mut out,
            &u32::try_from(self.pending.len())
                .map_err(mls)?
                .to_be_bytes(),
        )?;
        for pending in &self.pending {
            match pending {
                Pending::Add {
                    identity,
                    key_package_hash,
                } => {
                    out.push(b'a');
                    piece(&mut out, identity.as_bytes())?;
                    piece(&mut out, key_package_hash)?;
                }
                Pending::Remove(identity) => {
                    out.push(b'r');
                    piece(&mut out, identity.as_bytes())?;
                }
            }
        }
        let mut keys: Vec<&Vec<u8>> = values.keys().collect();
        keys.sort();
        piece(
            &mut out,
            &u32::try_from(keys.len()).map_err(mls)?.to_be_bytes(),
        )?;
        for key in keys {
            piece(&mut out, key)?;
            piece(&mut out, &values[key])?;
        }
        let digest = Sha256::digest(&out);
        out.extend_from_slice(&digest);
        Ok(out)
    }

    /// The state [`Self::to_bytes`] wrote.
    pub fn load(bytes: &[u8]) -> Result<Self> {
        let bad = || CallMlsError::Malformed("a kept state");
        let (bytes, digest) = bytes
            .split_at_checked(bytes.len().checked_sub(32).ok_or_else(bad)?)
            .ok_or_else(bad)?;
        if Sha256::digest(bytes).as_slice() != digest {
            return Err(bad());
        }
        let mut cursor = Cursor(bytes);
        if cursor.take(1)? != [STATE_VERSION] {
            return Err(bad());
        }
        let id = GroupId::from_slice(cursor.piece()?);
        let count = cursor.number()?;
        let mut pending = Vec::new();
        for _ in 0..count {
            let kind = cursor.take(1)?[0];
            let identity = String::from_utf8(cursor.piece()?.to_vec()).map_err(|_| bad())?;
            pending.push(match kind {
                b'a' => {
                    let hash: [u8; 32] = cursor.piece()?.try_into().map_err(|_| bad())?;
                    Pending::Add {
                        identity,
                        key_package_hash: hash,
                    }
                }
                b'r' => Pending::Remove(identity),
                _ => return Err(bad()),
            });
        }
        let count = cursor.number()?;
        let mut values = HashMap::with_capacity(count.min(1 << 16));
        for _ in 0..count {
            let key = cursor.piece()?.to_vec();
            let value = cursor.piece()?.to_vec();
            values.insert(key, value);
        }
        if !cursor.0.is_empty() {
            return Err(bad());
        }
        let storage = MemoryStorage::default();
        *storage.values.write().map_err(|_| bad())? = values;
        // A state of a build whose OpenMLS spells it otherwise must not take the service down with it.
        let loaded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            PublicGroup::load(&storage, &id)
        }))
        .map_err(|_| bad())?;
        let public = loaded.map_err(|_| bad())?.ok_or_else(bad)?;
        Ok(Self {
            storage,
            public,
            pending,
            last_added_refs: Vec::new(),
        })
    }
}

fn check_welcome_for_refs(bytes: &[u8], expected_refs: &[KeyPackageRef]) -> Result<()> {
    let MlsMessageBodyIn::Welcome(welcome) = read_message(bytes, super::MESSAGE_MOST)? else {
        return Err(CallMlsError::Malformed("welcome"));
    };
    if welcome.ciphersuite() != CIPHERSUITE {
        return Err(CallMlsError::Refused("a welcome of another suite"));
    }
    let secrets = welcome.secrets();
    if secrets.is_empty() {
        return Err(CallMlsError::Malformed("welcome without secrets"));
    }
    for expected in expected_refs {
        if !secrets
            .iter()
            .any(|secret| secret.new_member() == *expected)
        {
            return Err(CallMlsError::Refused(
                "a welcome missing an added member's key package secret",
            ));
        }
    }
    Ok(())
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        if self.0.len() < count {
            return Err(CallMlsError::Malformed("a kept state"));
        }
        let (head, tail) = self.0.split_at(count);
        self.0 = tail;
        Ok(head)
    }

    fn length(&mut self) -> Result<usize> {
        let bytes: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| CallMlsError::Malformed("a kept state"))?;
        usize::try_from(u32::from_be_bytes(bytes))
            .map_err(|_| CallMlsError::Malformed("a kept state"))
    }

    fn piece(&mut self) -> Result<&'a [u8]> {
        let length = self.length()?;
        self.take(length)
    }

    /// A count written as a piece of four bytes.
    fn number(&mut self) -> Result<usize> {
        let mut inner = Cursor(self.piece()?);
        let number = inner.length()?;
        if !inner.0.is_empty() {
            return Err(CallMlsError::Malformed("a kept state"));
        }
        Ok(number)
    }
}
