// SPDX-License-Identifier: Apache-2.0
//! One device in one call's group, on libcrux.

use std::collections::HashMap;

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::Provider;
use openmls_traits::types::SignatureScheme;

use super::{
    Admission, Applied, CIPHERSUITE, CallMlsError, Commit, FRAME_KEY_LABEL, LeafKeys, Result,
    TREE_MOST, changes, check_identity, check_key_package, check_update_path, encryption_key,
    fingerprint, group_id, identity_of, leaves, mls, names_only, public_message, read_message,
    server_sender,
};
use crate::{ROSTER_MOST, roster};

/// One device in one call's group. Everything lives in memory and ends with the object: a new generation of the
/// group (`mls_reset`) is a new object.
pub struct CallGroup {
    call_id: String,
    group_id: Vec<u8>,
    server: ExternalSender,
    provider: Provider,
    /// The leaf's signature key: ephemeral Ed25519, for this call alone.
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
    key_package: Vec<u8>,
    group: Option<MlsGroup>,
    /// This device's commit while the server has not answered.
    pending: Option<Vec<u8>>,
}

impl std::fmt::Debug for CallGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallGroup")
            .field("epoch", &self.epoch())
            .field("pending", &self.pending.is_some())
            .finish_non_exhaustive()
    }
}

/// [`CallMlsError::NotAdmitted`] when a commit results in any leaf `admission` does not admit (including a second leaf
/// for the same user in `People` mode).
fn not_admitted(
    members: &[(LeafNodeIndex, String)],
    applied: &Applied,
    admission: &Admission,
) -> Result<()> {
    let mut after: Vec<String> = members
        .iter()
        .map(|(_, id)| id.clone())
        .filter(|id| !applied.removed.contains(id))
        .collect();
    after.extend(applied.added.iter().cloned());
    admission.check_members(&after)
}

/// Past epochs whose application messages (rosters) still open: one sent just before a commit arrives after it.
const PAST_EPOCHS: usize = 2;

/// What every leaf supports: the external sender on top of MLS's defaults.
fn capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[CIPHERSUITE]),
        Some(&[ExtensionType::ExternalSenders]),
        None,
        Some(&[CredentialType::Basic]),
    )
}

/// Commits in the clear for the server to check and order, rosters encrypted; no tree in a welcome (it comes from the
/// server apart, checked against the tree hash).
fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(false)
        .max_past_epochs(PAST_EPOCHS)
        .build()
}

fn write(message: &MlsMessageOut) -> Result<Vec<u8>> {
    message.tls_serialize_detached().map_err(mls)
}

/// Whether this device does seal to both HPKE keys of a key package that [`check_key_package`] let through, where
/// their lengths were checked: a key libcrux refuses would fail the commit that adds the package as a whole, and
/// sealing is what tells for sure.
fn sealable(crypto: &impl OpenMlsCrypto, key_package: &KeyPackage) -> bool {
    let Ok(encryption) = encryption_key(key_package.leaf_node()) else {
        return false;
    };
    [key_package.hpke_init_key().as_slice(), &encryption]
        .into_iter()
        .all(|key| {
            crypto
                .hpke_seal(CIPHERSUITE.hpke_config(), key, &[], &[], &[])
                .is_ok()
        })
}

impl CallGroup {
    /// This device in the call `call_id`, generation `generation` of its group, as `identity` (`<user>:<session>`
    /// of the media room). `external_sender` is the calls service's Ed25519 public key from `call_join`. Makes the
    /// leaf's key and the call's one key package.
    pub fn new(
        call_id: &str,
        generation: u32,
        identity: &str,
        external_sender: &[u8],
    ) -> Result<Self> {
        check_identity(identity)?;
        if call_id.is_empty() {
            return Err(CallMlsError::Invalid("call id"));
        }
        let server = server_sender(external_sender)?;
        let provider =
            Provider::new().map_err(|_| CallMlsError::Mls("no randomness".to_owned()))?;
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519).map_err(mls)?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(identity.as_bytes().to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(capabilities())
            .build(CIPHERSUITE, &provider, &signer, credential.clone())
            .map_err(mls)?;
        let key_package = write(&MlsMessageOut::from(bundle.key_package().clone()))?;
        Ok(Self {
            call_id: call_id.to_owned(),
            group_id: group_id(call_id, generation),
            server,
            provider,
            signer,
            credential,
            key_package,
            group: None,
            pending: None,
        })
    }

    /// The call's key package (`call_mls_key_package`): one for the call, the same bytes every time.
    pub fn key_package(&self) -> Result<Vec<u8>> {
        Ok(self.key_package.clone())
    }

    /// Creates the group (`{create: true}`): epoch 0, this device its only leaf, the server its external sender.
    /// Returns the group info with its one-leaf tree, for `call_mls_group`.
    pub fn create(&mut self) -> Result<Vec<u8>> {
        if self.group.is_some() {
            return Err(CallMlsError::State("the device is in the group already"));
        }
        let extensions = Extensions::single(Extension::ExternalSenders(vec![self.server.clone()]))
            .map_err(mls)?;
        let group = MlsGroup::builder()
            .with_group_id(GroupId::from_slice(&self.group_id))
            .ciphersuite(CIPHERSUITE)
            .with_wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(false)
            .max_past_epochs(PAST_EPOCHS)
            .with_capabilities(capabilities())
            .with_group_context_extensions(extensions)
            .build(&self.provider, &self.signer, self.credential.clone())
            .map_err(mls)?;
        // The tree goes inside: the server builds its state from it.
        let info = group
            .export_group_info(self.provider.crypto(), &self.signer, true)
            .map_err(mls)?;
        let info = write(&info)?;
        self.group = Some(group);
        Ok(info)
    }

    /// Joins by a welcome (`mls_welcome`) and the ratchet tree the server keeps; returns the epoch. A welcome of
    /// another call or generation, with another external sender, or with two leaves of one identity is refused.
    pub fn join(&mut self, welcome: &[u8], ratchet_tree: &[u8]) -> Result<u64> {
        if self.group.is_some() {
            return Err(CallMlsError::State("the device is in the group already"));
        }
        let MlsMessageBodyIn::Welcome(welcome) = read_message(welcome, super::MESSAGE_MOST)? else {
            return Err(CallMlsError::Malformed("welcome"));
        };
        if ratchet_tree.len() > TREE_MOST {
            return Err(CallMlsError::Malformed("a ratchet tree over its limit"));
        }
        let tree = RatchetTreeIn::tls_deserialize_exact(ratchet_tree)
            .map_err(|_| CallMlsError::Malformed("ratchet tree"))?;
        // OpenMLS deletes the key package's private keys as soon as it reads a welcome: a welcome that is refused
        // after that (a damaged tree, another group) must not cost the device its one key package of the call.
        let kept = self.storage_snapshot()?;
        let joined = self.join_staged(welcome, tree);
        if joined.is_err() {
            self.storage_restore(kept)?;
        }
        let group = joined?;
        let epoch = group.epoch().as_u64();
        self.group = Some(group);
        Ok(epoch)
    }

    /// Checks that every member currently in the group is admitted by `admission` (including one-leaf-per-user in
    /// `People` mode). Callers check this after [`Self::join`].
    pub fn check_admission(&self, admission: &Admission) -> Result<()> {
        admission.check_members(&self.members())
    }

    fn join_staged(&self, welcome: Welcome, tree: RatchetTreeIn) -> Result<MlsGroup> {
        let staged =
            StagedWelcome::new_from_welcome(&self.provider, &join_config(), welcome, Some(tree))
                .map_err(|_| CallMlsError::Refused("a welcome that does not open or verify"))?;
        let context = staged.group_context();
        if context.group_id().as_slice() != self.group_id.as_slice() {
            return Err(CallMlsError::Refused(
                "a welcome of another call or generation",
            ));
        }
        if context.ciphersuite() != CIPHERSUITE {
            return Err(CallMlsError::Refused("a welcome of another suite"));
        }
        if !names_only(context.extensions(), &self.server) {
            return Err(CallMlsError::Refused(
                "a group with another external sender",
            ));
        }
        leaves(staged.members())?;
        staged.into_group(&self.provider).map_err(mls)
    }

    fn storage_snapshot(&self) -> Result<HashMap<Vec<u8>, Vec<u8>>> {
        Ok(self
            .provider
            .storage()
            .values
            .read()
            .map_err(|_| CallMlsError::State("the group's memory is poisoned"))?
            .clone())
    }

    fn storage_restore(&self, kept: HashMap<Vec<u8>, Vec<u8>>) -> Result<()> {
        *self
            .provider
            .storage()
            .values
            .write()
            .map_err(|_| CallMlsError::State("the group's memory is poisoned"))? = kept;
        Ok(())
    }

    fn group(&self) -> Result<&MlsGroup> {
        self.group
            .as_ref()
            .filter(|group| group.is_active())
            .ok_or(CallMlsError::State("the device is not in the group"))
    }

    fn check_epoch(&self, given: u64) -> Result<()> {
        let current = self.group()?.epoch().as_u64();
        if current == given {
            Ok(())
        } else {
            Err(CallMlsError::StaleEpoch { current, given })
        }
    }

    /// A commit of the server's proposals for `epoch` (`mls_proposals`), with the adds of people `admission` does not
    /// admit left out, and those of key packages the group would not take (a key it has already, a leaf that does not
    /// support it, a key nothing can be sealed to, a lifetime that ran out); `None` when nothing is left to commit.
    /// Every proposal must be signed by the group's external sender for this epoch, and be an `Add` or a `Remove`. A
    /// commit made before for this epoch is replaced: the server sends every proposal still waiting for the epoch
    /// each time.
    pub fn commit(
        &mut self,
        epoch: u64,
        proposals: &[Vec<u8>],
        admission: &Admission,
    ) -> Result<Option<Commit>> {
        self.make_commit(epoch, proposals, admission, false)
    }

    /// A newcomer's update of its own path, with whatever proposals of the server
    /// wait for `epoch` under the same rules as [`Self::commit`]. Until a leaf has committed, every commit seals to it
    /// apart (an unmerged leaf): in a call of 100 that grew one device at a time a removal is then ≈125 KB instead of
    /// ≈20 KB. Its key from the key package, which opened the welcome, is replaced at once too.
    pub fn update(
        &mut self,
        epoch: u64,
        proposals: &[Vec<u8>],
        admission: &Admission,
    ) -> Result<Commit> {
        self.make_commit(epoch, proposals, admission, true)?
            .ok_or(CallMlsError::Mls("an update without a commit".to_owned()))
    }

    fn make_commit(
        &mut self,
        epoch: u64,
        proposals: &[Vec<u8>],
        admission: &Admission,
        path: bool,
    ) -> Result<Option<Commit>> {
        self.check_epoch(epoch)?;
        let Some(group) = self.group.as_mut() else {
            return Err(CallMlsError::State("the device is not in the group"));
        };
        let own = group.own_leaf_index();
        let members = leaves(group.members())?;
        let mut adds: Vec<KeyPackage> = Vec::new();
        let mut added: Vec<String> = Vec::new();
        let mut removes: Vec<LeafNodeIndex> = Vec::new();
        // Collect removals first so `People` mode knows which users' old leaves are being replaced in this commit.
        let mut add_candidates: Vec<(String, KeyPackage)> = Vec::new();
        for bytes in proposals {
            let message = public_message(bytes)?;
            let processed = match group.process_message(&self.provider, message) {
                Ok(processed) => processed,
                // The key package ran out after the service signed its `Add`: left out like any other the group
                // would not take, so that the rest of the epoch's proposals are still committed.
                Err(ProcessMessageError::ValidationError(
                    ValidationError::KeyPackageVerifyError(KeyPackageVerifyError::LifetimeError(_)),
                )) => continue,
                Err(_) => return Err(CallMlsError::Refused("a proposal that does not verify")),
            };
            if !matches!(processed.sender(), Sender::External(_)) {
                return Err(CallMlsError::Refused("a proposal not from the server"));
            }
            let ProcessedMessageContent::ProposalMessage(queued) = processed.into_content() else {
                return Err(CallMlsError::Malformed("proposal"));
            };
            match queued.proposal() {
                Proposal::Add(add) => {
                    let key_package = add.key_package();
                    let identity = identity_of(key_package.leaf_node().credential())?;
                    add_candidates.push((identity, key_package.clone()));
                }
                Proposal::Remove(remove) => {
                    let leaf = remove.removed();
                    // A device does not commit its own removal; another member will.
                    let present = members.iter().any(|(index, _)| *index == leaf);
                    if leaf != own && present && !removes.contains(&leaf) {
                        removes.push(leaf);
                    }
                }
                _ => {
                    return Err(CallMlsError::Refused(
                        "the server proposes only adds and removals",
                    ));
                }
            }
        }
        let surviving: Vec<&str> = members
            .iter()
            .filter(|(index, _)| !removes.contains(index))
            .map(|(_, id)| id.as_str())
            .collect();
        let one_per_user = matches!(admission, Admission::People(_));
        let mut keys = LeafKeys::of(group.members(), &removes);
        for (identity, key_package) in add_candidates {
            // Section 5: never commit someone this device does not admit; in `direct`/`party`, at most one leaf per user.
            let known = surviving.contains(&identity.as_str()) || added.contains(&identity);
            let same_user = one_per_user
                && (surviving
                    .iter()
                    .any(|m| super::user_of(m) == super::user_of(&identity))
                    || added
                        .iter()
                        .any(|m| super::user_of(m) == super::user_of(&identity)));
            // Nor a key package the group would not take: OpenMLS refuses the whole commit for one of them, and
            // with it everyone else the service proposed and every removal.
            if admission.admits(&identity)
                && !known
                && !same_user
                && check_key_package(&key_package).is_ok()
                && sealable(self.provider.crypto(), &key_package)
                && keys.take(&key_package)
            {
                added.push(identity);
                adds.push(key_package);
            }
        }
        let resulting: Vec<String> = surviving
            .iter()
            .map(|id| (*id).to_owned())
            .chain(added.iter().cloned())
            .collect();
        admission.check_members(&resulting)?;
        if self.pending.take().is_some() {
            group
                .clear_pending_commit(self.provider.storage())
                .map_err(mls)?;
        }
        if adds.is_empty() && removes.is_empty() && !path {
            return Ok(None);
        }
        let bundle = group
            .commit_builder()
            .force_self_update(path)
            .consume_proposal_store(false)
            .propose_adds(adds)
            .propose_removals(removes)
            .load_psks(self.provider.storage())
            .map_err(mls)?
            .build(
                self.provider.rand(),
                self.provider.crypto(),
                &self.signer,
                |_| true,
            )
            .map_err(mls)?
            .stage_commit(&self.provider)
            .map_err(mls)?;
        let (commit, welcome, _) = bundle.into_messages();
        let commit = write(&commit)?;
        let welcome = welcome.as_ref().map(write).transpose()?;
        self.pending = Some(commit.clone());
        Ok(Some(Commit { commit, welcome }))
    }

    /// Drops this device's commit: the server took another one for the epoch (`stale_epoch`).
    pub fn discard(&mut self) {
        if self.pending.take().is_some()
            && let Some(group) = self.group.as_mut()
        {
            // Memory storage does not fail.
            let _ = group.clear_pending_commit(self.provider.storage());
        }
    }

    /// Applies the commit the server took for `epoch` (`mls_commit`): this device's own or another's. A commit that
    /// adds someone `admission` does not admit is refused with [`CallMlsError::NotAdmitted`] and the group stays in its
    /// epoch; so does any commit that changes more than who is in the call.
    pub fn apply(&mut self, epoch: u64, commit: &[u8], admission: &Admission) -> Result<Applied> {
        self.check_epoch(epoch)?;
        let message = public_message(commit)?;
        if message.epoch().as_u64() != epoch {
            return Err(CallMlsError::StaleEpoch {
                current: epoch,
                given: message.epoch().as_u64(),
            });
        }
        let Some(group) = self.group.as_mut() else {
            return Err(CallMlsError::State("the device is not in the group"));
        };
        let members = leaves(group.members())?;
        let own = self.pending.as_deref() == Some(commit);
        let applied;
        if own {
            let staged = group
                .pending_commit()
                .ok_or(CallMlsError::State("no commit of this device"))?;
            check_update_path(staged, group.own_leaf_index(), group.members())?;
            applied = changes(staged, &members, epoch)?;
            // The same rule as for another's commit, should `commit` have let someone through.
            not_admitted(&members, &applied, admission)?;
            group.merge_pending_commit(&self.provider).map_err(mls)?;
        } else {
            let processed = group
                .process_message(&self.provider, message)
                .map_err(|_| CallMlsError::Refused("a commit that does not verify"))?;
            let Sender::Member(author) = *processed.sender() else {
                return Err(CallMlsError::Refused("a commit not by a member"));
            };
            let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content()
            else {
                return Err(CallMlsError::Malformed("commit"));
            };
            check_update_path(&staged, author, group.members())?;
            applied = changes(&staged, &members, epoch)?;
            not_admitted(&members, &applied, admission)?;
            // Merging drops this device's own commit, if it had one.
            group
                .merge_staged_commit(&self.provider, *staged)
                .map_err(mls)?;
        }
        self.pending = None;
        Ok(applied)
    }

    /// The group's epoch; 0 before the device is in it.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.group
            .as_ref()
            .map_or(0, |group| group.epoch().as_u64())
    }

    /// Identities of every leaf, in the tree's order.
    #[must_use]
    pub fn members(&self) -> Vec<String> {
        self.group().map_or_else(
            |_| Vec::new(),
            |group| {
                group
                    .members()
                    .filter_map(|member| identity_of(&member.credential).ok())
                    .collect()
            },
        )
    }

    /// Every leaf's identity with the fingerprint of its device ([`fingerprint`]), in the tree's order: what an app
    /// keeps of the people it verified, to tell when the service put another device in the place of one of them.
    #[must_use]
    pub fn member_fingerprints(&self) -> Vec<(String, [u8; 32])> {
        self.group().map_or_else(
            |_| Vec::new(),
            |group| {
                group
                    .members()
                    .filter_map(|member| {
                        let identity = identity_of(&member.credential).ok()?;
                        Some((identity, fingerprint(&member.signature_key)))
                    })
                    .collect()
            },
        )
    }

    /// The frame key of a member's media in the current epoch: MLS-Exporter(`"zeyt-call-frame-key"`, identity, 32).
    pub fn frame_key(&self, identity: &str) -> Result<[u8; 32]> {
        let group = self.group()?;
        if !self.members().iter().any(|member| member == identity) {
            return Err(CallMlsError::Invalid("not a member of the call"));
        }
        let key = zeroize::Zeroizing::new(
            group
                .export_secret(
                    self.provider.crypto(),
                    FRAME_KEY_LABEL,
                    identity.as_bytes(),
                    32,
                )
                .map_err(mls)?,
        );
        key.as_slice()
            .try_into()
            .map_err(|_| CallMlsError::Mls("an exported key of another length".to_owned()))
    }

    /// The slot of the current epoch's keys in LiveKit's key ring: `8 + epoch % 8` (slots 0–7 are the pairwise
    /// exchange's).
    #[must_use]
    pub fn key_index(&self) -> u32 {
        let slots = crate::RING_SIZE - crate::PAIRWISE_SLOTS;
        crate::PAIRWISE_SLOTS + u32::try_from(self.epoch() % u64::from(slots)).unwrap_or(0)
    }

    /// The four emoji of the current epoch; none before the device is in the group.
    #[must_use]
    pub fn emoji(&self) -> Vec<String> {
        self.group().map_or_else(
            |_| Vec::new(),
            |group| super::emoji(&self.call_id, group.epoch_authenticator().as_slice()),
        )
    }

    /// Whom this device admits to a `party`, as an application message of the group:
    /// `{"v":version,"u":[…]}`, the same words as the pairwise roster. Only members read it.
    pub fn seal_roster(&mut self, version: u32, users: &[String]) -> Result<Vec<u8>> {
        if users.len() > ROSTER_MOST {
            return Err(CallMlsError::Invalid("a roster of more than 64 people"));
        }
        self.group()?;
        let Some(group) = self.group.as_mut() else {
            return Err(CallMlsError::State("the device is not in the group"));
        };
        let text = roster::write(version, users);
        let message = group
            .create_message(&self.provider, &self.signer, text.as_bytes())
            .map_err(mls)?;
        write(&message)
    }

    /// A member's roster: who sent it (identity), its number and its people.
    pub fn open_roster(&mut self, message: &[u8]) -> Result<(String, u32, Vec<String>)> {
        self.group()?;
        let Some(group) = self.group.as_mut() else {
            return Err(CallMlsError::State("the device is not in the group"));
        };
        let MlsMessageBodyIn::PrivateMessage(message) = read_message(message, super::MESSAGE_MOST)?
        else {
            return Err(CallMlsError::Malformed(
                "a roster (an encrypted application message)",
            ));
        };
        let processed = group
            .process_message(&self.provider, message)
            .map_err(|_| CallMlsError::Refused("a roster that does not open"))?;
        if !matches!(processed.sender(), Sender::Member(_)) {
            return Err(CallMlsError::Refused("a roster not by a member"));
        }
        let sender = identity_of(processed.credential())?;
        let ProcessedMessageContent::ApplicationMessage(application) = processed.into_content()
        else {
            return Err(CallMlsError::Malformed("roster"));
        };
        let text = std::str::from_utf8(application.into_bytes().as_slice())
            .map(str::to_owned)
            .map_err(|_| CallMlsError::Malformed("roster"))?;
        let (version, users) = roster::read(&text).ok_or(CallMlsError::Malformed("roster"))?;
        Ok((sender, version, users))
    }
}

/// The calls service's signatures on a device, for the apps' demonstration and their tests: signs `Add` and `Remove` for
/// the epoch a device's group is in, with a key the caller holds. It gives a device nothing it could not do with that key
/// anyway; the real service checks commits with [`super::server`].
pub struct StandIn(SignatureKeyPair);

impl std::fmt::Debug for StandIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StandIn").finish_non_exhaustive()
    }
}

impl StandIn {
    /// The stand-in of a 32-byte Ed25519 seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        use ring::signature::KeyPair as _;
        let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(seed)
            .map_err(|_| CallMlsError::Invalid("an Ed25519 seed is 32 bytes"))?;
        let public = pair.public_key().as_ref().to_vec();
        Ok(Self(SignatureKeyPair::from_raw(
            SignatureScheme::ED25519,
            seed.to_vec(),
            public,
        )))
    }

    /// The public key the devices take as the external sender.
    #[must_use]
    pub fn public(&self) -> Vec<u8> {
        self.0.to_public_vec()
    }

    /// The `Add` of the device whose key package this is, for the epoch `group` is in.
    pub fn propose_add(&self, group: &CallGroup, key_package: &[u8]) -> Result<Vec<u8>> {
        let MlsMessageBodyIn::KeyPackage(key_package) =
            read_message(key_package, super::KEY_PACKAGE_MOST)?
        else {
            return Err(CallMlsError::Malformed("key package"));
        };
        let key_package = key_package
            .validate(group.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|_| CallMlsError::Refused("a key package that does not verify"))?;
        let inside = group.group()?;
        let message = ExternalProposal::new_add::<Provider>(
            key_package,
            inside.group_id().clone(),
            inside.epoch(),
            &self.0,
            SenderExtensionIndex::new(0),
        )
        .map_err(mls)?;
        write(&message)
    }

    /// The ratchet tree of the epoch `group` is in, as the service hands it out with a welcome.
    pub fn ratchet_tree(&self, group: &CallGroup) -> Result<Vec<u8>> {
        group
            .group()?
            .export_ratchet_tree()
            .tls_serialize_detached()
            .map_err(mls)
    }

    /// The `Remove` of a member's device, for the epoch `group` is in.
    pub fn propose_remove(&self, group: &CallGroup, identity: &str) -> Result<Vec<u8>> {
        let inside = group.group()?;
        let leaf = leaves(inside.members())?
            .into_iter()
            .find(|(_, member)| member == identity)
            .map(|(index, _)| index)
            .ok_or(CallMlsError::Invalid("not a member of the call"))?;
        let message = ExternalProposal::new_remove::<Provider>(
            leaf,
            inside.group_id().clone(),
            inside.epoch(),
            &self.0,
            SenderExtensionIndex::new(0),
        )
        .map_err(mls)?;
        write(&message)
    }
}
