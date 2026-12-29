// SPDX-License-Identifier: Apache-2.0
//! A call's MLS group: one group per media room, one leaf per device in it, the hybrid
//! post-quantum suite 0x004F (X-Wing), the calls service as its only external sender. Nothing is stored: the group lives
//! as long as the call, in memory.
//!
//! - [`CallGroup`] (feature `device`, on by default): one device in one call — its key package, the group it creates
//!   or joins, the commits of the server's proposals under the rules of admission (section 5), the frame keys every
//!   sender's media is encrypted with, the emoji and the `party` rosters.
//! - [`server`] (feature `server`): what the calls service checks and signs, without any secret of the group.
//! - [`StandIn`] (feature `device`): the service's signatures on a device, for the apps' demonstration and tests.
//!
//! The server's proposals travel in a commit **by value**: the device that commits checks each one's signature against
//! the group's external sender, then proposes the same `Add` or `Remove` itself. Whoever applies the commit needs
//! nothing but the commit, whatever proposals reached it; the server compares what the commit adds and removes with
//! what it proposed ([`server::CallState::check_commit`]).

use std::collections::HashSet;

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use sha2::{Digest, Sha256};

#[cfg(feature = "device")]
mod group;
#[cfg(feature = "server")]
pub mod server;

#[cfg(feature = "device")]
pub use group::{CallGroup, StandIn};

/// The suite of every call's group, as of the chats' groups:
/// MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519 (0x004F).
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;
/// The credential the calls service signs its proposals with, as a call's group names its external sender.
pub const SERVER_IDENTITY: &[u8] = b"zeyt-calls-server";
/// The exporter label of a sender's frame key; its context is the sender's identity.
pub const FRAME_KEY_LABEL: &str = "zeyt-call-frame-key";
/// The most bytes of a key package.
pub const KEY_PACKAGE_MOST: usize = 4 * 1024;
/// The most bytes of a commit or a welcome.
pub const MESSAGE_MOST: usize = 1024 * 1024;
/// The most bytes of a ratchet tree.
pub const TREE_MOST: usize = 4 * 1024 * 1024;
/// The most bytes of a device's identity in the media room.
const IDENTITY_MOST: usize = 256;
/// The length of an HPKE public key of the suite: X-Wing's, an ML-KEM-768 key (1184 bytes) and an X25519 key (32).
const HPKE_KEY_BYTES: usize = 1216;

/// Why a call's group refused or failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CallMlsError {
    /// Bytes that are not what they claim: an MLS message, a tree, a roster.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// Valid bytes that the group's rules refuse: a proposal not signed by the server, a commit that changes more than
    /// who is in the call, a welcome of another group. The group stays where it was.
    #[error("refused: {0}")]
    Refused(&'static str),
    /// A commit adds devices of people this device does not admit: the group stays in its
    /// epoch, and the app leaves the call with «Не удалось защитить звонок».
    #[error("not admitted: {0:?}")]
    NotAdmitted(Vec<String>),
    /// The service's: a commit that leaves out removals it signed for the epoch (these devices). Whoever left loses the
    /// keys with the very next epoch, so the service refuses it and the device commits again.
    #[error("the commit leaves out the service's removals: {0:?}")]
    MissingRemovals(Vec<String>),
    /// A message of another epoch than the group's: a commit that lost the race, or one played back.
    #[error("the group is in epoch {current}, the message is of epoch {given}")]
    StaleEpoch {
        /// The group's epoch.
        current: u64,
        /// The epoch the message or the caller named.
        given: u64,
    },
    /// Not now: no group yet, or one already.
    #[error("not now: {0}")]
    State(&'static str),
    /// A wrong argument.
    #[error("invalid {0}")]
    Invalid(&'static str),
    /// MLS itself refused or failed; the text is OpenMLS's.
    #[error("mls: {0}")]
    Mls(String),
}

/// The module's result.
pub type Result<T, E = CallMlsError> = std::result::Result<T, E>;

fn mls(error: impl std::fmt::Display) -> CallMlsError {
    CallMlsError::Mls(error.to_string())
}

/// What a device sends for the server's proposals: the commit for everyone in the epoch, the welcome for the devices
/// it adds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    /// The commit (`MlsMessage`, a `PublicMessage`: the server checks it).
    pub commit: Vec<u8>,
    /// The welcome (`MlsMessage`) when the commit adds someone; its ratchet tree comes from the server apart.
    pub welcome: Option<Vec<u8>>,
}

/// What an applied commit changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    /// The group's epoch after it.
    pub epoch: u64,
    /// Identities of the devices it added.
    pub added: Vec<String>,
    /// Identities of the devices it removed.
    pub removed: Vec<String>,
    /// The fingerprint ([`fingerprint`]) of each device in `added`, in the same order. An identity that is both in
    /// `removed` and in `added` is another device in its place: the service can do that to anyone, and only the
    /// fingerprint tells it from the device that was there.
    pub added_fingerprints: Vec<[u8; 32]>,
}

/// Whom a device admits to the call's keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    /// Anyone the server let into the room: a group's video chat or voice channel.
    Room,
    /// Only devices of these people (`<user>` of `<user>:<session>`): a personal call (the two people) or a `party`
    /// (its accepted roster).
    People(Vec<String>),
}

impl Admission {
    /// Whether the device of `identity` may have the call's keys.
    #[must_use]
    pub fn admits(&self, identity: &str) -> bool {
        match self {
            Self::Room => true,
            Self::People(users) => users.iter().any(|user| user == user_of(identity)),
        }
    }

    /// Checks a whole resulting member list: every leaf must be admitted, and in `People` mode (`direct` / `party`)
    /// each person may hold at most one leaf (prevents silent phantom-leaf injection for an already-present user).
    pub fn check_members(&self, members: &[String]) -> Result<()> {
        let mut strangers: Vec<String> = members
            .iter()
            .filter(|identity| !self.admits(identity))
            .cloned()
            .collect();
        if let Self::People(_) = self {
            let mut seen_users: Vec<&str> = Vec::with_capacity(members.len());
            for identity in members {
                let user = user_of(identity);
                if seen_users.contains(&user) {
                    if !strangers.contains(identity) {
                        strangers.push(identity.clone());
                    }
                } else {
                    seen_users.push(user);
                }
            }
        }
        if strangers.is_empty() {
            Ok(())
        } else {
            Err(CallMlsError::NotAdmitted(strangers))
        }
    }
}

/// The person of a device's identity in the media room, `<user>:<session>` (the whole identity if it has no session).
#[must_use]
pub fn user_of(identity: &str) -> &str {
    identity.split_once(':').map_or(identity, |(user, _)| user)
}

/// The id of a call's group: the first 16 bytes of SHA-256(`"zeyt-call-group|" ‖ call_id ‖ "|" ‖ generation`), the
/// generation in decimal.
#[must_use]
pub fn group_id(call_id: &str, generation: u32) -> Vec<u8> {
    let digest = Sha256::digest(format!("zeyt-call-group|{call_id}|{generation}"));
    digest[..16].to_vec()
}

/// Rounds of SHA-512 stretching for the 24-bit call verification emoji (matches `zeyt-keys::SafetyNumber`), raising
/// split-group MITM grinding cost well past the call-setup window.
const EMOJI_ROUNDS: usize = 5_200;

/// The four emoji of an epoch: the first 24 bits of 5 200 rounds of
/// SHA-512(`"zeyt-call-emoji-v2|" ‖ call_id ‖ 0x00 ‖ epoch_authenticator`), six bits each, in `emoji::SET`.
#[must_use]
pub fn emoji(call_id: &str, epoch_authenticator: &[u8]) -> Vec<String> {
    use ring::digest::{Context, SHA512};
    let mut ctx = Context::new(&SHA512);
    ctx.update(b"zeyt-call-emoji-v2|");
    ctx.update(call_id.as_bytes());
    ctx.update(&[0]);
    ctx.update(epoch_authenticator);
    let mut digest = ctx.finish();
    for _ in 0..EMOJI_ROUNDS {
        let mut ctx = Context::new(&SHA512);
        ctx.update(digest.as_ref());
        ctx.update(epoch_authenticator);
        digest = ctx.finish();
    }
    let bits = digest
        .as_ref()
        .iter()
        .take(3)
        .fold(0_u32, |bits, byte| (bits << 8) | u32::from(*byte));
    (0..4)
        .map(|place| {
            let index = usize::try_from((bits >> (18 - place * 6)) & 63).unwrap_or(0);
            crate::emoji::SET[index].to_owned()
        })
        .collect()
}

/// What an app holds a member's device to: SHA-256 of its leaf's signature key. A device makes that key itself for
/// one call and no commit may change it, so the fingerprint of an identity stays for as long as the same device is
/// behind it, and is another once the leaf was removed and added again, by whoever.
#[must_use]
pub fn fingerprint(signature_key: &[u8]) -> [u8; 32] {
    Sha256::digest(signature_key).into()
}

/// The bytes of a leaf's HPKE key. OpenMLS gives them only as it writes them: after their length.
fn encryption_key(leaf: &LeafNode) -> Result<Vec<u8>> {
    let written = leaf.encryption_key().tls_serialize_detached().map_err(mls)?;
    let key = VLBytes::tls_deserialize_exact(written.as_slice()).map_err(mls)?;
    Ok(key.as_slice().to_vec())
}

/// Whether `key` is an HPKE public key of the suite that libcrux, which the devices seal with, seals to. One of
/// another length is not: OpenMLS does not look, and libcrux cuts a key before it looks at its length, so one too
/// short ends the thread that seals to it. Nor is one libcrux refuses, which fails the commit that seals to it: an
/// ML-KEM-768 half with a coefficient that is not below the modulus (FIPS 203 §7.2), or an X25519 half of small order,
/// whose shared secret is all zeros whatever the other key (RFC 7748 §6.1). The service has no libcrux, so both are
/// read off the bytes here; a device seals as well, to be sure.
fn hpke_key_fits(key: &[u8]) -> bool {
    /// ML-KEM's modulus.
    const Q: u16 = 3329;
    /// The coefficients of an ML-KEM-768 key, 12 bits each, two to every three bytes; a seed of 32 bytes follows.
    const PAIRS: usize = 3 * 256 / 2;
    if key.len() != HPKE_KEY_BYTES {
        return false;
    }
    let Some((mlkem, x25519)) = key.split_at_checked(HPKE_KEY_BYTES - 32) else {
        return false;
    };
    let Ok(point) = <[u8; 32]>::try_from(x25519) else {
        return false;
    };
    let below_the_modulus = mlkem.chunks_exact(3).take(PAIRS).all(|pair| match *pair {
        [low, middle, high] => {
            let first = u16::from(low) | (u16::from(middle & 0x0f) << 8);
            let second = u16::from(middle >> 4) | (u16::from(high) << 4);
            first < Q && second < Q
        }
        _ => false,
    });
    // X25519 by any scalar gives zeros for a point of small order and for no other: a clamped scalar is never a
    // multiple of the order of the curve's large subgroup, nor of its twist's.
    below_the_modulus && x25519_dalek::x25519([0x42; 32], point) != [0; 32]
}

/// Whether both HPKE keys of a key package are keys the devices seal to ([`hpke_key_fits`]): the commit that adds it
/// seals the welcome to its init key, and every commit after that to its leaf's key.
fn hpke_keys_fit(key_package: &KeyPackage) -> bool {
    hpke_key_fits(key_package.hpke_init_key().as_slice())
        && encryption_key(key_package.leaf_node()).is_ok_and(|key| hpke_key_fits(&key))
}

/// What a key package must be for a call's group to take its `Add`, beyond what [`KeyPackageIn::validate`] checks.
/// OpenMLS checks the rest of a commit as a whole, when it is built and when it is read: one such package among the
/// service's proposals would fail the commit of every device, with everything else proposed for the epoch.
fn check_key_package(key_package: &KeyPackage) -> Result<()> {
    if !hpke_keys_fit(key_package) {
        return Err(CallMlsError::Refused(
            "a key package with a key nothing can be sealed to",
        ));
    }
    let leaf = key_package.leaf_node();
    let capabilities = leaf.capabilities();
    if !capabilities.ciphersuites().contains(&CIPHERSUITE.into())
        || !capabilities.versions().contains(&ProtocolVersion::Mls10)
        || !capabilities.credentials().contains(&CredentialType::Basic)
    {
        return Err(CallMlsError::Refused(
            "a leaf that does not support the call's group",
        ));
    }
    // An extension a leaf carries is one it supports; `application_id` every leaf does.
    if !leaf.extensions().iter().all(|extension| {
        let kind = extension.extension_type();
        kind == ExtensionType::ApplicationId || capabilities.extensions().contains(&kind)
    }) {
        return Err(CallMlsError::Refused(
            "a leaf with an extension it does not support",
        ));
    }
    key_package
        .life_time()
        .validate()
        .map_err(|_| CallMlsError::Refused("a key package out of its lifetime"))
}

/// The keys MLS wants unique in a group (RFC 9420, section 12.2): those of the leaves that stay in it, and of the key
/// packages already taken for the same commit.
#[derive(Default)]
struct LeafKeys {
    signature: HashSet<Vec<u8>>,
    encryption: HashSet<Vec<u8>>,
    init: HashSet<Vec<u8>>,
}

impl LeafKeys {
    /// The keys of `members`, without the leaves at `leaving`, which the commit removes.
    fn of(members: impl Iterator<Item = Member>, leaving: &[LeafNodeIndex]) -> Self {
        let mut keys = Self::default();
        for member in members.filter(|member| !leaving.contains(&member.index)) {
            keys.signature.insert(member.signature_key);
            keys.encryption.insert(member.encryption_key);
        }
        keys
    }

    /// Takes the keys of `key_package`, unless one of them is here already: its signature or encryption key in a
    /// leaf, its init key in another package, or one key as an init key and as an encryption key.
    fn take(&mut self, key_package: &KeyPackage) -> bool {
        let leaf = key_package.leaf_node();
        let signature = leaf.signature_key().as_slice();
        let Ok(encryption) = encryption_key(leaf) else {
            return false;
        };
        let init = key_package.hpke_init_key().as_slice();
        if self.signature.contains(signature)
            || self.encryption.contains(&encryption)
            || self.init.contains(&encryption)
            || self.encryption.contains(init)
            || self.init.contains(init)
            || encryption == init
        {
            return false;
        }
        self.signature.insert(signature.to_vec());
        self.encryption.insert(encryption);
        self.init.insert(init.to_vec());
        true
    }
}

/// The calls service as a group's external sender: its Ed25519 public key under [`SERVER_IDENTITY`].
fn server_sender(server_key: &[u8]) -> Result<ExternalSender> {
    if server_key.len() != 32 {
        return Err(CallMlsError::Invalid(
            "the server's key is an Ed25519 public key",
        ));
    }
    Ok(ExternalSender::new(
        server_key.to_vec().into(),
        BasicCredential::new(SERVER_IDENTITY.to_vec()).into(),
    ))
}

/// Whether a group context carries only this server as its external sender and no other extensions.
fn names_only(extensions: &Extensions<GroupContext>, server: &ExternalSender) -> bool {
    Extensions::single(Extension::ExternalSenders(vec![server.clone()]))
        .is_ok_and(|expected| extensions == &expected)
}

/// The identity a leaf's credential carries: a basic credential of UTF-8.
fn identity_of(credential: &Credential) -> Result<String> {
    let basic = BasicCredential::try_from(credential.clone())
        .map_err(|_| CallMlsError::Refused("a leaf without a basic credential"))?;
    let identity = String::from_utf8(basic.identity().to_vec())
        .map_err(|_| CallMlsError::Refused("an identity that is not text"))?;
    check_identity(&identity)?;
    Ok(identity)
}

fn check_identity(identity: &str) -> Result<()> {
    if identity.is_empty()
        || identity.len() > IDENTITY_MOST
        || identity.starts_with(':')
        || identity.ends_with(':')
        || identity.contains('|')
        || identity.chars().any(char::is_control)
    {
        return Err(CallMlsError::Invalid("identity"));
    }
    Ok(())
}

fn read_message(bytes: &[u8], most: usize) -> Result<MlsMessageBodyIn> {
    if bytes.len() > most {
        return Err(CallMlsError::Malformed("an MLS message over its limit"));
    }
    Ok(MlsMessageIn::tls_deserialize_exact(bytes)
        .map_err(|_| CallMlsError::Malformed("MLS message"))?
        .extract())
}

/// A handshake in the clear (a proposal or a commit): the server checks every one.
fn public_message(bytes: &[u8]) -> Result<PublicMessageIn> {
    match read_message(bytes, MESSAGE_MOST)? {
        MlsMessageBodyIn::PublicMessage(message) => Ok(message),
        _ => Err(CallMlsError::Malformed("a handshake in the clear")),
    }
}

/// What a commit changes, while the tree is still the epoch's: only who is in the call, each identity once.
fn changes(
    staged: &StagedCommit,
    members: &[(LeafNodeIndex, String)],
    epoch: u64,
) -> Result<Applied> {
    for queued in staged.queued_proposals() {
        if !matches!(queued.proposal(), Proposal::Add(_) | Proposal::Remove(_)) {
            return Err(CallMlsError::Refused(
                "a commit that changes more than who is in the call",
            ));
        }
    }
    let mut removed = Vec::new();
    for queued in staged.remove_proposals() {
        let leaf = queued.remove_proposal().removed();
        let (_, identity) = members
            .iter()
            .find(|(index, _)| *index == leaf)
            .ok_or(CallMlsError::Refused("a removal of no one"))?;
        removed.push(identity.clone());
    }
    let mut added = Vec::new();
    let mut added_fingerprints = Vec::new();
    for queued in staged.add_proposals() {
        let key_package = queued.add_proposal().key_package();
        // Whoever applies this would seal to these keys with its next commit.
        if !hpke_keys_fit(key_package) {
            return Err(CallMlsError::Refused(
                "a key package with a key nothing can be sealed to",
            ));
        }
        let leaf = key_package.leaf_node();
        added.push(identity_of(leaf.credential())?);
        added_fingerprints.push(fingerprint(leaf.signature_key().as_slice()));
    }
    // One leaf per identity: the identity is the context of a sender's frame key.
    let mut after: Vec<&str> = members
        .iter()
        .map(|(_, identity)| identity.as_str())
        .filter(|identity| !removed.iter().any(|gone| gone == identity))
        .collect();
    for identity in &added {
        if after.contains(&identity.as_str()) {
            return Err(CallMlsError::Refused(
                "an identity that is in the call already",
            ));
        }
        after.push(identity);
    }
    Ok(Applied {
        epoch: epoch + 1,
        added,
        removed,
        added_fingerprints,
    })
}

/// An `UpdatePath` refreshes HPKE keys, never swapping the committer's identity or signing key.
fn check_update_path<'a>(
    staged: &StagedCommit,
    author: LeafNodeIndex,
    mut members: impl Iterator<Item = Member> + 'a,
) -> Result<()> {
    let Some(updated) = staged.update_path_leaf_node() else {
        return Ok(());
    };
    let existing = members
        .find(|member| member.index == author)
        .ok_or(CallMlsError::Refused("a commit by no one"))?;
    if updated.credential() != &existing.credential
        || updated.signature_key().as_slice() != existing.signature_key.as_slice()
    {
        return Err(CallMlsError::Refused(
            "a commit that changes its author's identity or signing key",
        ));
    }
    Ok(())
}

/// Every leaf's identity, each once.
fn leaves<'a>(members: impl Iterator<Item = Member> + 'a) -> Result<Vec<(LeafNodeIndex, String)>> {
    let mut out: Vec<(LeafNodeIndex, String)> = Vec::new();
    for member in members {
        let identity = identity_of(&member.credential)?;
        if out.iter().any(|(_, known)| *known == identity) {
            return Err(CallMlsError::Refused("two leaves of one identity"));
        }
        out.push((member.index, identity));
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_group_id_binds_the_call_and_its_generation() {
        assert_eq!(group_id("c1", 0).len(), 16);
        assert_ne!(group_id("c1", 0), group_id("c1", 1));
        assert_ne!(group_id("c1", 0), group_id("c2", 0));
        // The vector the apps check against (Swift, Kotlin).
        assert_eq!(
            group_id("c1", 0),
            Sha256::digest(b"zeyt-call-group|c1|0")[..16].to_vec()
        );
    }

    #[test]
    fn emoji_take_the_first_24_bits() {
        use ring::digest::{Context, SHA512};
        let auth = [1u8; 32];
        let a = emoji("c1", &auth);
        assert_eq!(a.len(), 4);
        assert_eq!(a, emoji("c1", &auth));
        assert_ne!(a, emoji("c1", &[2; 32]));
        assert_ne!(a, emoji("c2", &auth));
        // By hand: 5 200 rounds of SHA-512, first three bytes cut into four sixes.
        let mut ctx = Context::new(&SHA512);
        ctx.update(b"zeyt-call-emoji-v2|c1\0");
        ctx.update(&auth);
        let mut digest = ctx.finish();
        for _ in 0..EMOJI_ROUNDS {
            let mut ctx = Context::new(&SHA512);
            ctx.update(digest.as_ref());
            ctx.update(&auth);
            digest = ctx.finish();
        }
        let d = digest.as_ref();
        let first = usize::from(d[0] >> 2);
        assert_eq!(a[0], crate::emoji::SET[first]);
        let last = usize::from(d[2] & 63);
        assert_eq!(a[3], crate::emoji::SET[last]);
    }

    #[test]
    fn people_admission_rejects_phantom_second_leaf_for_same_user() {
        let admission = Admission::People(vec!["101".into(), "102".into()]);
        assert!(
            admission
                .check_members(&["101:a".into(), "102:b".into()])
                .is_ok()
        );
        assert_eq!(
            admission.check_members(&["101:a".into(), "102:b".into(), "102:evil".into()]),
            Err(CallMlsError::NotAdmitted(vec!["102:evil".into()]))
        );
    }

    #[test]
    fn admission_reads_the_person_of_a_device() {
        assert_eq!(user_of("101:abc"), "101");
        assert_eq!(user_of("101"), "101");
        assert_eq!(user_of("101:a:b"), "101");
        let two = Admission::People(vec!["101".to_owned(), "102".to_owned()]);
        assert!(two.admits("101:x"));
        assert!(two.admits("102:y"));
        assert!(!two.admits("103:x"));
        assert!(!two.admits("1010:x"));
        assert!(Admission::Room.admits("103:x"));
    }

    #[test]
    fn names_only_rejects_extra_group_context_extensions() {
        let server = server_sender(&[7u8; 32]).unwrap();
        let exact = Extensions::single(Extension::ExternalSenders(vec![server.clone()])).unwrap();
        assert!(names_only(&exact, &server));
        let extra = Extensions::from_vec(vec![
            Extension::ExternalSenders(vec![server.clone()]),
            Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(&[], &[], &[])),
        ])
        .unwrap();
        assert!(!names_only(&extra, &server));
    }

    /// What the service reads off a key's bytes is what libcrux does with the key: both agree on each of these.
    #[cfg(feature = "device")]
    #[test]
    fn a_key_libcrux_does_not_seal_to_is_told_by_its_bytes() {
        use openmls_libcrux_crypto::Provider;

        let provider = Provider::default();
        let seals = |key: &[u8]| {
            provider
                .crypto()
                .hpke_seal(CIPHERSUITE.hpke_config(), key, &[], &[], &[])
                .is_ok()
        };
        let good = provider
            .crypto()
            .derive_hpke_keypair(CIPHERSUITE.hpke_config(), &[7; 32])
            .unwrap()
            .public;
        assert_eq!(good.len(), HPKE_KEY_BYTES);
        let both = |key: &[u8], fits: bool, what: &str| {
            assert_eq!(seals(key), fits, "libcrux: {what}");
            assert_eq!(hpke_key_fits(key), fits, "by its bytes: {what}");
        };
        both(&good, true, "a key libcrux made");
        // A coefficient of the ML-KEM half, written as FIPS 203 packs it: the greatest below the modulus, the modulus
        // itself, and the most 12 bits hold.
        let with = |index: usize, value: u16| {
            let mut key = good.clone();
            let at = index / 2 * 3;
            let [low, high] = value.to_le_bytes();
            if index.is_multiple_of(2) {
                key[at] = low;
                key[at + 1] = (key[at + 1] & 0xf0) | high;
            } else {
                key[at + 1] = (key[at + 1] & 0x0f) | (low << 4);
                key[at + 2] = u8::try_from(value >> 4).unwrap();
            }
            key
        };
        for index in [0, 1, 2, 255, 256, 511, 512, 766, 767] {
            both(&with(index, 3328), true, &format!("coefficient {index} of 3328"));
            both(&with(index, 3329), false, &format!("coefficient {index} of 3329"));
            both(&with(index, 4095), false, &format!("coefficient {index} of 4095"));
        }
        // The seed after the coefficients is any bytes.
        let mut seed = good.clone();
        seed[1152..1184].copy_from_slice(&[0xff; 32]);
        both(&seed, true, "another seed");
        // The X25519 half: every encoding of a point of small order (0, 1, the two of order 8, p − 1, p, p + 1), with
        // the top bit, which X25519 does not read, clear and set; and points that are not.
        let one = {
            let mut point = [0; 32];
            point[0] = 1;
            point
        };
        let near_p = |first: u8| {
            let mut point = [0xff; 32];
            point[0] = first;
            point[31] = 0x7f;
            point
        };
        let small_order: [[u8; 32]; 7] = [
            [0; 32],
            one,
            [
                0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
                0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00,
            ],
            [
                0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b,
                0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57,
            ],
            near_p(0xec),
            near_p(0xed),
            near_p(0xee),
        ];
        for point in small_order {
            let mut key = good.clone();
            key[1184..].copy_from_slice(&point);
            both(&key, false, "a point of small order");
            key[1215] |= 0x80;
            both(&key, false, "a point of small order, the top bit set");
        }
        for first in 2..40u8 {
            let mut key = good.clone();
            key[1184..].copy_from_slice(&[first; 32]);
            both(&key, true, &format!("the point of {first}s"));
        }
        // Another length is told before libcrux sees the key: it does not survive one under 1184 bytes.
        for length in [0, 32, 1183, 1184, 1215, 1217] {
            let mut key = good.clone();
            key.resize(length, 0);
            assert!(!hpke_key_fits(&key), "{length} bytes");
        }
    }

    #[cfg(all(feature = "device", feature = "server"))]
    #[test]
    fn update_path_credential_swap_is_refused_by_server_and_members() {
        use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
        use openmls_basic_credential::SignatureKeyPair;
        use openmls_libcrux_crypto::Provider;
        use openmls_traits::types::SignatureScheme;

        let server_key = server::ServerKey::generate().unwrap();
        let mut alice = CallGroup::new("c1", 0, "alice:s1", &server_key.public()).unwrap();
        let info = alice.create().unwrap();
        let (mut srv, creator) =
            server::Group::create("c1", 0, &info, &server_key.public()).unwrap();
        assert_eq!(creator, "alice:s1");

        // Bob joins using raw OpenMLS so he can craft a malicious UpdatePath changing his leaf credential.
        let bob_provider = Provider::default();
        let bob_signer = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
        let bob_cred = CredentialWithKey {
            credential: BasicCredential::new(b"bob:s1".to_vec()).into(),
            signature_key: bob_signer.public().to_vec().into(),
        };
        let bob_kp = KeyPackage::builder()
            .leaf_node_capabilities(Capabilities::new(
                None,
                Some(&[CIPHERSUITE]),
                None,
                None,
                Some(&[CredentialType::Basic]),
            ))
            .build(CIPHERSUITE, &bob_provider, &bob_signer, bob_cred)
            .unwrap();
        let bob_kp_bytes = MlsMessageOut::from(bob_kp.key_package().clone())
            .tls_serialize_detached()
            .unwrap();

        let add_prop = srv.propose_add(&bob_kp_bytes, "bob:s1", &server_key).unwrap();
        let commit = alice
            .commit(0, &[add_prop], &Admission::Room)
            .unwrap()
            .unwrap();
        // Verify atomic verify_commit_with_welcome refuses a broken welcome without advancing epoch.
        assert!(
            srv.verify_commit_with_welcome(&commit.commit, Some(b"not a welcome"))
                .is_err()
        );
        assert_eq!(srv.epoch(), 0);
        // Valid welcome advances epoch.
        let verified = srv
            .verify_commit_with_welcome(&commit.commit, commit.welcome.as_deref())
            .unwrap();
        assert_eq!(verified.epoch, 1);
        assert_eq!(srv.epoch(), 1);
        let tree_bytes = srv.ratchet_tree().unwrap();
        alice
            .apply(0, &commit.commit, &Admission::Room)
            .unwrap();

        let MlsMessageBodyIn::Welcome(welcome) =
            read_message(commit.welcome.as_deref().unwrap(), MESSAGE_MOST).unwrap()
        else {
            panic!("welcome");
        };
        let tree = RatchetTreeIn::tls_deserialize_exact(&tree_bytes).unwrap();
        let join_cfg = MlsGroupJoinConfig::builder()
            .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(false)
            .build();
        let mut bob_mls = StagedWelcome::new_from_welcome(&bob_provider, &join_cfg, welcome, Some(tree))
            .unwrap()
            .into_group(&bob_provider)
            .unwrap();

        // Bob tries an UpdatePath commit swapping his BasicCredential to "alice:s1".
        let spoofed = CredentialWithKey {
            credential: BasicCredential::new(b"alice:s1".to_vec()).into(),
            signature_key: bob_signer.public().to_vec().into(),
        };
        let params = LeafNodeParameters::builder()
            .with_credential_with_key(spoofed)
            .build();
        let bundle = bob_mls
            .commit_builder()
            .force_self_update(true)
            .leaf_node_parameters(params)
            .load_psks(bob_provider.storage())
            .unwrap()
            .build(bob_provider.rand(), bob_provider.crypto(), &bob_signer, |_| true)
            .unwrap()
            .stage_commit(&bob_provider)
            .unwrap();
        let (evil_commit, _, _) = bundle.into_messages();
        let evil_bytes = evil_commit.tls_serialize_detached().unwrap();

        assert!(matches!(
            srv.verify_commit(&evil_bytes),
            Err(CallMlsError::Refused(_))
        ));
        assert_eq!(srv.epoch(), 1);
        assert!(matches!(
            alice.apply(1, &evil_bytes, &Admission::Room),
            Err(CallMlsError::Refused(_))
        ));
        assert_eq!(alice.epoch(), 1);
    }
}
