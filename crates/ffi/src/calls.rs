// SPDX-License-Identifier: Apache-2.0
//! A call's end-to-end keys for Swift and Kotlin: the same code as a Rust client's (`zeyt-calls`) — the pairwise
//! exchange of earlier builds (`CallKeys`) and the call's MLS group (`CallGroup`).

use std::sync::{Arc, Mutex, MutexGuard};

use zeyt_calls::mls as call_mls;
use zeyt_calls::{CallCryptoError, CallKeys as Keys};

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum CallKeysError {
    #[error("{reason}")]
    BadKey { reason: String },
    #[error("{reason}")]
    BadBox { reason: String },
    #[error("{reason}")]
    Failed { reason: String },
}

impl From<CallCryptoError> for CallKeysError {
    fn from(error: CallCryptoError) -> Self {
        let reason = error.to_string();
        match error {
            CallCryptoError::BadKey => Self::BadKey { reason },
            CallCryptoError::BadBox => Self::BadBox { reason },
            CallCryptoError::Random(_) => Self::Failed { reason },
        }
    }
}

/// The keys of one call on this device; they end with the object.
#[derive(Debug, uniffi::Object)]
pub struct CallKeys(Mutex<Keys>);

impl CallKeys {
    fn keys(&self) -> Result<MutexGuard<'_, Keys>, CallKeysError> {
        self.0.lock().map_err(|_| CallKeysError::Failed {
            reason: "the call's keys are poisoned".to_owned(),
        })
    }
}

#[uniffi::export]
impl CallKeys {
    #[uniffi::constructor]
    pub fn new(call_id: String, identity: String) -> Result<Arc<Self>, CallKeysError> {
        Ok(Arc::new(Self(Mutex::new(Keys::new(&call_id, &identity)?))))
    }

    pub fn public_key(&self) -> Result<Vec<u8>, CallKeysError> {
        Ok(self.keys()?.public_key().to_vec())
    }

    pub fn commitment(&self) -> Result<String, CallKeysError> {
        Ok(self.keys()?.commitment())
    }

    pub fn frame_key(&self) -> Result<Vec<u8>, CallKeysError> {
        Ok(self.keys()?.frame_key().to_vec())
    }

    pub fn key_index(&self) -> Result<u32, CallKeysError> {
        Ok(self.keys()?.key_index())
    }

    pub fn rotate(&self) -> Result<(), CallKeysError> {
        Ok(self.keys()?.rotate()?)
    }

    /// Not `seal` and `open`: Swift and Kotlin both treat `open` as a word of their own.
    pub fn seal_for(&self, recipient: String, peer: Vec<u8>) -> Result<Vec<u8>, CallKeysError> {
        Ok(self.keys()?.seal(&recipient, &peer)?)
    }

    /// The mode flag for one participant: the attribute `e2ee.v.<recipient>`.
    pub fn seal_mode_for(
        &self,
        recipient: String,
        peer: Vec<u8>,
    ) -> Result<Vec<u8>, CallKeysError> {
        Ok(self.keys()?.seal_mode(&recipient, &peer)?)
    }

    /// Whether `sealed` is the mode flag `sender` sealed for this device.
    pub fn open_mode_from(
        &self,
        sealed: Vec<u8>,
        sender: String,
        peer: Vec<u8>,
    ) -> Result<bool, CallKeysError> {
        Ok(self.keys()?.open_mode(&sealed, &sender, &peer))
    }

    pub fn open_from(
        &self,
        sealed: Vec<u8>,
        sender: String,
        peer: Vec<u8>,
        index: u32,
    ) -> Result<Vec<u8>, CallKeysError> {
        Ok(self.keys()?.open(&sealed, &sender, &peer, index)?.to_vec())
    }
}

#[uniffi::export]
pub fn call_commitment(key: Vec<u8>) -> String {
    zeyt_calls::commitment(&key)
}

#[uniffi::export]
pub fn call_emoji(call_id: String, keys: Vec<Vec<u8>>) -> Vec<String> {
    zeyt_calls::emoji(&call_id, &keys)
        .into_iter()
        .map(str::to_owned)
        .collect()
}

// A call's MLS group: one device in one call, in memory.

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum CallMlsError {
    /// Bytes that are not what they claim.
    #[error("{reason}")]
    Malformed { reason: String },
    /// Valid bytes the group's rules refuse; the group stays where it was.
    #[error("{reason}")]
    Refused { reason: String },
    /// A commit adds devices of people this device does not admit: «Не удалось защитить звонок».
    #[error("{reason}")]
    NotAdmitted {
        reason: String,
        identities: Vec<String>,
    },
    /// A message of another epoch than the group's (`stale_epoch`, a played-back commit).
    #[error("{reason}")]
    StaleEpoch {
        reason: String,
        current: u64,
        given: u64,
    },
    /// Not now: no group yet, or one already.
    #[error("{reason}")]
    NotNow { reason: String },
    /// A wrong argument.
    #[error("{reason}")]
    Invalid { reason: String },
    /// MLS itself refused or failed.
    #[error("{reason}")]
    Protocol { reason: String },
}

impl From<call_mls::CallMlsError> for CallMlsError {
    fn from(error: call_mls::CallMlsError) -> Self {
        use call_mls::CallMlsError as Failure;
        let reason = error.to_string();
        match error {
            Failure::Malformed(_) => Self::Malformed { reason },
            // The service's alone: no device gets it.
            Failure::Refused(_) | Failure::MissingRemovals(_) => Self::Refused { reason },
            Failure::NotAdmitted(identities) => Self::NotAdmitted { reason, identities },
            Failure::StaleEpoch { current, given } => Self::StaleEpoch {
                reason,
                current,
                given,
            },
            Failure::State(_) => Self::NotNow { reason },
            Failure::Invalid(_) => Self::Invalid { reason },
            Failure::Mls(_) => Self::Protocol { reason },
        }
    }
}

/// Whom a device admits to the call's keys: everyone the server let in, or devices of these people.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum CallAdmission {
    Room,
    People { users: Vec<String> },
}

impl From<CallAdmission> for call_mls::Admission {
    fn from(admission: CallAdmission) -> Self {
        match admission {
            CallAdmission::Room => Self::Room,
            CallAdmission::People { users } => Self::People(users),
        }
    }
}

/// A commit for the server, and the welcome for the devices it adds.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CallCommit {
    pub commit: Vec<u8>,
    pub welcome: Option<Vec<u8>>,
}

/// What an applied commit changed. `added_fingerprints` has the fingerprint of each device in `added`, in the same
/// order (see [`CallMember`]): an identity in both `removed` and `added` is another device in its place.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CallApplied {
    pub epoch: u64,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub added_fingerprints: Vec<Vec<u8>>,
}

/// A member's device: its identity and its fingerprint, SHA-256 of the signature key it made for this call. The
/// fingerprint of an identity stays for as long as the same device is behind it; the service can remove a device and
/// add another under the same identity, and then it is another. What the app keeps of the people it verified.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CallMember {
    pub identity: String,
    pub fingerprint: Vec<u8>,
}

/// A member's `party` roster: who sent it, its number, its people.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CallRoster {
    pub sender: String,
    pub version: u32,
    pub users: Vec<String>,
}

/// One device in one call's MLS group; it ends with the object. Calls are serialized by its lock.
#[derive(Debug, uniffi::Object)]
pub struct CallGroup(Mutex<call_mls::CallGroup>);

impl CallGroup {
    fn group(&self) -> Result<MutexGuard<'_, call_mls::CallGroup>, CallMlsError> {
        self.0.lock().map_err(|_| CallMlsError::NotNow {
            reason: "the call's group is poisoned".to_owned(),
        })
    }
}

#[uniffi::export]
impl CallGroup {
    #[uniffi::constructor]
    pub fn new(
        call_id: String,
        generation: u32,
        identity: String,
        external_sender: Vec<u8>,
    ) -> Result<Arc<Self>, CallMlsError> {
        let group = call_mls::CallGroup::new(&call_id, generation, &identity, &external_sender)?;
        Ok(Arc::new(Self(Mutex::new(group))))
    }

    pub fn key_package(&self) -> Result<Vec<u8>, CallMlsError> {
        Ok(self.group()?.key_package()?)
    }

    pub fn create(&self) -> Result<Vec<u8>, CallMlsError> {
        Ok(self.group()?.create()?)
    }

    pub fn join(&self, welcome: Vec<u8>, ratchet_tree: Vec<u8>) -> Result<u64, CallMlsError> {
        Ok(self.group()?.join(&welcome, &ratchet_tree)?)
    }

    pub fn commit(
        &self,
        epoch: u64,
        proposals: Vec<Vec<u8>>,
        admission: CallAdmission,
    ) -> Result<Option<CallCommit>, CallMlsError> {
        let made = self.group()?.commit(epoch, &proposals, &admission.into())?;
        Ok(made.map(|made| CallCommit {
            commit: made.commit,
            welcome: made.welcome,
        }))
    }

    /// A newcomer's update of its own path, with the epoch's waiting proposals.
    pub fn update(
        &self,
        epoch: u64,
        proposals: Vec<Vec<u8>>,
        admission: CallAdmission,
    ) -> Result<CallCommit, CallMlsError> {
        let made = self.group()?.update(epoch, &proposals, &admission.into())?;
        Ok(CallCommit {
            commit: made.commit,
            welcome: made.welcome,
        })
    }

    pub fn discard(&self) -> Result<(), CallMlsError> {
        self.group()?.discard();
        Ok(())
    }

    pub fn apply(
        &self,
        epoch: u64,
        commit: Vec<u8>,
        admission: CallAdmission,
    ) -> Result<CallApplied, CallMlsError> {
        let applied = self.group()?.apply(epoch, &commit, &admission.into())?;
        Ok(CallApplied {
            epoch: applied.epoch,
            added: applied.added,
            removed: applied.removed,
            added_fingerprints: applied
                .added_fingerprints
                .iter()
                .map(|fingerprint| fingerprint.to_vec())
                .collect(),
        })
    }

    pub fn epoch(&self) -> Result<u64, CallMlsError> {
        Ok(self.group()?.epoch())
    }

    pub fn members(&self) -> Result<Vec<String>, CallMlsError> {
        Ok(self.group()?.members())
    }

    /// Every member with its device's fingerprint, in the order of [`Self::members`].
    pub fn member_fingerprints(&self) -> Result<Vec<CallMember>, CallMlsError> {
        Ok(self
            .group()?
            .member_fingerprints()
            .into_iter()
            .map(|(identity, fingerprint)| CallMember {
                identity,
                fingerprint: fingerprint.to_vec(),
            })
            .collect())
    }

    pub fn frame_key(&self, identity: String) -> Result<Vec<u8>, CallMlsError> {
        Ok(self.group()?.frame_key(&identity)?.to_vec())
    }

    pub fn key_index(&self) -> Result<u32, CallMlsError> {
        Ok(self.group()?.key_index())
    }

    pub fn emoji(&self) -> Result<Vec<String>, CallMlsError> {
        Ok(self.group()?.emoji())
    }

    pub fn seal_roster(&self, version: u32, users: Vec<String>) -> Result<Vec<u8>, CallMlsError> {
        Ok(self.group()?.seal_roster(version, &users)?)
    }

    pub fn open_roster(&self, message: Vec<u8>) -> Result<CallRoster, CallMlsError> {
        let (sender, version, users) = self.group()?.open_roster(&message)?;
        Ok(CallRoster {
            sender,
            version,
            users,
        })
    }
}

/// The id of a call's group of a generation (the apps compare it with what the server names, and tests check it).
#[uniffi::export]
pub fn call_group_id(call_id: String, generation: u32) -> Vec<u8> {
    call_mls::group_id(&call_id, generation)
}

/// The calls service's signatures on the device, for the apps' demonstration and tests: `Add` and `Remove` for the epoch
/// a device's group is in, with a key the app holds.
#[derive(Debug, uniffi::Object)]
pub struct CallMlsStandIn(call_mls::StandIn);

#[uniffi::export]
impl CallMlsStandIn {
    #[uniffi::constructor]
    pub fn new(seed: Vec<u8>) -> Result<Arc<Self>, CallMlsError> {
        Ok(Arc::new(Self(call_mls::StandIn::from_seed(&seed)?)))
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.0.public()
    }

    pub fn propose_add(
        &self,
        group: Arc<CallGroup>,
        key_package: Vec<u8>,
    ) -> Result<Vec<u8>, CallMlsError> {
        Ok(self.0.propose_add(&*group.group()?, &key_package)?)
    }

    pub fn ratchet_tree(&self, group: Arc<CallGroup>) -> Result<Vec<u8>, CallMlsError> {
        Ok(self.0.ratchet_tree(&*group.group()?)?)
    }

    pub fn propose_remove(
        &self,
        group: Arc<CallGroup>,
        identity: String,
    ) -> Result<Vec<u8>, CallMlsError> {
        Ok(self.0.propose_remove(&*group.group()?, &identity)?)
    }
}
