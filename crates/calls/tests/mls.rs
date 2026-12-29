// SPDX-License-Identifier: Apache-2.0
//! A call's MLS group on virtual devices and a virtual calls service: joining,
//! commits racing, leaving, a new generation, and what a changed client or server could try.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use zeyt_calls::mls::server::{self, Group as CallState, ServerKey, Verified};
use zeyt_calls::mls::{Admission, Applied, CallGroup, CallMlsError, Commit, StandIn};

const CALL: &str = "call-7";

/// The calls service: its key, the group's public state, and what it proposed for the current epoch.
struct Service {
    key: ServerKey,
    generation: u32,
    state: Option<CallState>,
    proposals: Vec<Vec<u8>>,
    adds: Vec<String>,
    removes: Vec<String>,
}

impl Service {
    fn new() -> Self {
        Self {
            key: ServerKey::generate().unwrap(),
            generation: 0,
            state: None,
            proposals: Vec::new(),
            adds: Vec::new(),
            removes: Vec::new(),
        }
    }

    fn state(&self) -> &CallState {
        self.state.as_ref().unwrap()
    }

    fn epoch(&self) -> u64 {
        self.state().epoch()
    }

    /// `call_mls_key_package`: `true` when the device creates the group.
    fn key_package(&mut self, key_package: &[u8]) -> bool {
        let identity = server::key_package_identity(key_package).unwrap();
        let Some(state) = self.state.as_mut() else {
            return true;
        };
        let proposal = state
            .propose_add(key_package, &identity, &self.key)
            .unwrap();
        self.proposals.push(proposal);
        self.adds.push(identity);
        false
    }

    /// `call_mls_group`.
    fn group(&mut self, info: &[u8], sender: &str) {
        let (state, creator) =
            CallState::create(CALL, self.generation, info, &self.key.public()).unwrap();
        assert_eq!(creator, sender);
        assert_eq!(state.epoch(), 0);
        self.state = Some(state);
    }

    fn remove(&mut self, identity: &str) {
        let key = &self.key;
        let proposal = self
            .state
            .as_mut()
            .unwrap()
            .propose_remove(identity, key)
            .unwrap();
        self.proposals.push(proposal);
        self.removes.push(identity.to_owned());
    }

    /// `call_mls_commit`: the first that checks, covers every removal proposed and adds only whom the service
    /// proposed is taken. Returns what it changed and the ratchet tree for its welcome.
    fn commit(&mut self, epoch: u64, commit: &Commit) -> Result<(Applied, Vec<u8>), CallMlsError> {
        let state = self.state.as_mut().unwrap();
        if epoch != state.epoch() {
            return Err(CallMlsError::StaleEpoch {
                current: state.epoch(),
                given: epoch,
            });
        }
        let Verified {
            epoch,
            author: _,
            added,
            removed,
        } = state.verify_commit(&commit.commit)?;
        assert!(added.iter().all(|added| self.adds.contains(added)));
        assert!(self.removes.iter().all(|gone| removed.contains(gone)));
        // The service does not say whose devices came: a device reads the fingerprints off the commit itself.
        let applied = Applied {
            epoch,
            added,
            removed,
            added_fingerprints: Vec::new(),
        };
        self.proposals.clear();
        self.adds.clear();
        self.removes.clear();
        Ok((applied, state.ratchet_tree().unwrap()))
    }
}

struct Device {
    identity: String,
    group: CallGroup,
}

/// A call: the service, the devices in its group, and whom they admit.
struct Call {
    service: Service,
    devices: Vec<Device>,
    admission: Admission,
}

impl Call {
    fn new(admission: Admission) -> Self {
        Self {
            service: Service::new(),
            devices: Vec::new(),
            admission,
        }
    }

    fn device(&self, identity: &str) -> Device {
        Device {
            identity: identity.to_owned(),
            group: CallGroup::new(
                CALL,
                self.service.generation,
                identity,
                &self.service.key.public(),
            )
            .unwrap(),
        }
    }

    fn index(&self, identity: &str) -> usize {
        self.devices
            .iter()
            .position(|device| device.identity == identity)
            .unwrap()
    }

    /// Devices come in: each sends its key package, the first creates the group, a member commits the rest at once.
    /// Returns the sizes of the commit, the welcome and the tree.
    fn join(&mut self, identities: &[&str]) -> (usize, usize, usize) {
        let mut waiting = Vec::new();
        for identity in identities {
            let mut device = self.device(identity);
            let key_package = device.group.key_package().unwrap();
            assert_eq!(
                key_package,
                device.group.key_package().unwrap(),
                "one per call"
            );
            if self.service.key_package(&key_package) {
                let info = device.group.create().unwrap();
                self.service.group(&info, identity);
                self.devices.push(device);
            } else {
                waiting.push(device);
            }
        }
        if waiting.is_empty() {
            return (0, 0, 0);
        }
        let (commit, applied, tree) = self.settle(0);
        assert_eq!(applied.added.len(), waiting.len());
        let welcome = commit.welcome.clone().unwrap();
        for mut device in waiting {
            let epoch = device.group.join(&welcome, &tree).unwrap();
            assert_eq!(epoch, applied.epoch);
            self.devices.push(device);
        }
        self.check_agreement();
        (commit.commit.len(), welcome.len(), tree.len())
    }

    /// Removes devices that left the room: a member commits, everyone else applies.
    fn leave(&mut self, identities: &[&str]) -> usize {
        for identity in identities {
            self.service.remove(identity);
        }
        let committer = self
            .devices
            .iter()
            .position(|device| !identities.contains(&device.identity.as_str()))
            .unwrap();
        let (commit, applied, _) = self.settle(committer);
        assert_eq!(applied.removed.len(), identities.len());
        self.devices
            .retain(|device| !identities.contains(&device.identity.as_str()));
        self.check_agreement();
        commit.commit.len()
    }

    /// The device at `committer` commits what the service proposed; every device of the epoch applies it.
    fn settle(&mut self, committer: usize) -> (Commit, Applied, Vec<u8>) {
        let epoch = self.service.epoch();
        let proposals = self.service.proposals.clone();
        let commit = self.devices[committer]
            .group
            .commit(epoch, &proposals, &self.admission)
            .unwrap()
            .expect("something to commit");
        let (applied, tree) = self.service.commit(epoch, &commit).unwrap();
        for device in &mut self.devices {
            let mine = device
                .group
                .apply(epoch, &commit.commit, &self.admission)
                .unwrap();
            assert_eq!(mine.added_fingerprints.len(), mine.added.len());
            assert_eq!(without_fingerprints(mine), applied);
        }
        (commit, applied, tree)
    }

    /// Every device is in the service's epoch with the same members, frame keys and emoji.
    fn check_agreement(&self) {
        let first = &self.devices[0].group;
        let members = first.members();
        assert_eq!(members.len(), self.devices.len());
        assert_eq!(self.service.state().members(), members);
        let keys: Vec<[u8; 32]> = members
            .iter()
            .map(|member| first.frame_key(member).unwrap())
            .collect();
        let distinct: std::collections::HashSet<_> = keys.iter().collect();
        assert_eq!(distinct.len(), keys.len(), "a key per sender");
        for device in &self.devices {
            let group = &device.group;
            assert_eq!(group.epoch(), self.service.epoch());
            assert_eq!(group.members(), members);
            assert_eq!(group.emoji(), first.emoji());
            assert_eq!(group.emoji().len(), 4);
            assert_eq!(
                group.key_index(),
                8 + u32::try_from(group.epoch() % 8).unwrap()
            );
            for (member, key) in members.iter().zip(&keys) {
                assert_eq!(group.frame_key(member).unwrap(), *key);
            }
        }
    }

    fn keys(&self) -> Vec<[u8; 32]> {
        let group = &self.devices[0].group;
        group
            .members()
            .iter()
            .map(|member| group.frame_key(member).unwrap())
            .collect()
    }
}

/// What a device applied, as the service tells it: without the fingerprints of the devices that came.
fn without_fingerprints(applied: Applied) -> Applied {
    Applied {
        added_fingerprints: Vec::new(),
        ..applied
    }
}

fn people(users: &[&str]) -> Admission {
    Admission::People(users.iter().map(|user| (*user).to_owned()).collect())
}

fn identities(range: std::ops::Range<usize>) -> Vec<String> {
    range.map(|i| format!("{}:s{i}", 100 + i)).collect()
}

fn refs(names: &[String]) -> Vec<&str> {
    names.iter().map(String::as_str).collect()
}

#[test]
fn three_devices_share_keys_and_emoji() {
    let mut call = Call::new(people(&["101", "102", "103"]));
    call.join(&["101:a"]);
    assert_eq!(call.devices[0].group.epoch(), 0);
    assert_eq!(call.devices[0].group.members(), ["101:a"]);
    call.join(&["102:b", "103:c"]);
    assert_eq!(call.service.epoch(), 1);
    assert_eq!(call.devices.len(), 3);
    // A non-member has no key.
    assert!(matches!(
        call.devices[0].group.frame_key("104:x"),
        Err(CallMlsError::Invalid(_))
    ));
}

#[test]
fn a_phantom_second_leaf_for_same_user_is_never_committed_in_people_mode() {
    let mut call = Call::new(people(&["101", "102"]));
    call.join(&["101:a"]);
    call.join(&["102:b"]);
    // Hostile server proposes a second leaf `102:evil` for user 102 without removing `102:b`.
    let evil = call.device("102:evil");
    call.service
        .key_package(&evil.group.key_package().unwrap());
    let commit = call.devices[0]
        .group
        .commit(
            call.service.epoch(),
            &call.service.proposals,
            &call.admission,
        )
        .unwrap();
    assert!(commit.is_none(), "second leaf for user 102 must not be committed");
}

#[test]
fn a_substituted_key_package_is_refused_by_the_service() {
    let mut call = Call::new(Admission::Room);
    call.join(&["101:a", "102:b"]);
    // Snapshot server state before Charlie joins so we can sign a valid-looking Add for a substituted KeyPackage.
    let mut alt_server =
        zeyt_calls::mls::server::Group::load(&call.service.state().to_bytes().unwrap()).unwrap();
    let charlie = call.device("103:c");
    call.service
        .key_package(&charlie.group.key_package().unwrap());
    let fake_charlie = call.device("103:c");
    let fake_proposal = alt_server
        .propose_add(
            &fake_charlie.group.key_package().unwrap(),
            "103:c",
            &call.service.key,
        )
        .unwrap();
    let epoch = call.service.epoch();
    let bad_commit = call.devices[1]
        .group
        .commit(epoch, &[fake_proposal], &Admission::Room)
        .unwrap()
        .expect("commit built");
    let refused = call.service.commit(epoch, &bad_commit);
    assert_eq!(
        refused.unwrap_err(),
        CallMlsError::Refused("the commit adds a device or key package the service did not propose")
    );
    // Verify check_welcome rejects 1-byte garbage and wrong bytes.
    assert!(zeyt_calls::mls::server::check_welcome(&[0]).is_err());
    assert!(zeyt_calls::mls::server::check_welcome(b"not a welcome").is_err());
}

#[test]
fn up_to_twenty_devices_agree_one_by_one() {
    let mut call = Call::new(Admission::Room);
    let names = identities(0..20);
    call.join(&[names[0].as_str()]);
    call.join(&[names[1].as_str(), names[2].as_str()]);
    let mut emoji = vec![call.devices[0].group.emoji()];
    for name in &names[3..] {
        call.join(&[name.as_str()]);
        emoji.push(call.devices[0].group.emoji());
    }
    assert_eq!(call.devices.len(), 20);
    // The emoji follow the epoch: no two epochs of this call are likely to share all four.
    let distinct: std::collections::HashSet<_> = emoji.iter().collect();
    assert!(distinct.len() > emoji.len() / 2);
}

#[test]
fn a_commit_race_is_won_by_one_and_the_others_discard() {
    let mut call = Call::new(Admission::Room);
    let names = identities(0..5);
    call.join(&refs(&names[..4]));
    let joining = call.device(&names[4]);
    assert!(
        !call
            .service
            .key_package(&joining.group.key_package().unwrap())
    );
    let epoch = call.service.epoch();
    let proposals = call.service.proposals.clone();
    // Three members commit the same proposals at once.
    let commits: Vec<Commit> = (0..3)
        .map(|i| {
            call.devices[i]
                .group
                .commit(epoch, &proposals, &Admission::Room)
                .unwrap()
                .unwrap()
        })
        .collect();
    let (_, tree) = call.service.commit(epoch, &commits[1]).unwrap();
    for loser in [&commits[0], &commits[2]] {
        assert!(matches!(
            call.service.commit(epoch, loser),
            Err(CallMlsError::StaleEpoch { .. })
        ));
    }
    call.devices[0].group.discard();
    call.devices[2].group.discard();
    for device in &mut call.devices {
        device
            .group
            .apply(epoch, &commits[1].commit, &Admission::Room)
            .unwrap();
    }
    // Even without `discard`, applying the winner drops a device's own commit.
    let mut joining = joining;
    joining
        .group
        .join(commits[1].welcome.as_ref().unwrap(), &tree)
        .unwrap();
    call.devices.push(joining);
    call.check_agreement();
    // A loser's welcome opens nothing that the group uses: the joined device is on the winner's epoch.
    assert_eq!(call.devices[4].group.epoch(), epoch + 1);
}

#[test]
fn a_device_that_misses_its_turn_applies_the_winner_without_discarding() {
    let mut call = Call::new(Admission::Room);
    let names = identities(0..4);
    call.join(&refs(&names[..3]));
    call.service.remove(&names[2]);
    let epoch = call.service.epoch();
    let proposals = call.service.proposals.clone();
    let mine = call.devices[0]
        .group
        .commit(epoch, &proposals, &Admission::Room)
        .unwrap()
        .unwrap();
    let theirs = call.devices[1]
        .group
        .commit(epoch, &proposals, &Admission::Room)
        .unwrap()
        .unwrap();
    call.service.commit(epoch, &theirs).unwrap();
    let applied = call.devices[0]
        .group
        .apply(epoch, &theirs.commit, &Admission::Room)
        .unwrap();
    assert_eq!(applied.removed, [names[2].clone()]);
    // Its own commit is gone: played back, it is of a past epoch.
    assert!(matches!(
        call.devices[0]
            .group
            .apply(epoch, &mine.commit, &Admission::Room),
        Err(CallMlsError::StaleEpoch { .. })
    ));
}

#[test]
fn whoever_leaves_has_no_keys_of_the_next_epoch() {
    let mut call = Call::new(Admission::Room);
    let names = identities(0..6);
    call.join(&refs(&names));
    let before = call.keys();
    let leaver = call.index(&names[3]);
    let leaver_keys: Vec<[u8; 32]> = call.devices[leaver]
        .group
        .members()
        .iter()
        .map(|member| call.devices[leaver].group.frame_key(member).unwrap())
        .collect();
    assert_eq!(leaver_keys, before);

    call.service.remove(&names[3]);
    call.service.remove(&names[5]);
    let epoch = call.service.epoch();
    let proposals = call.service.proposals.clone();
    // A device does not commit its own removal: it has nothing else to commit here.
    let removed = call.index(&names[5]);
    let own = call.devices[removed]
        .group
        .commit(epoch, &proposals, &Admission::Room)
        .unwrap()
        .unwrap();
    call.devices[removed].group.discard();
    let (commit, applied, _) = call.settle(0);
    assert_ne!(own.commit, commit.commit);
    let mut gone = applied.removed.clone();
    gone.sort();
    assert_eq!(gone, [names[3].clone(), names[5].clone()]);
    let left: Vec<Device> = call
        .devices
        .extract_if(.., |device| {
            device.identity == names[3] || device.identity == names[5]
        })
        .collect();
    call.check_agreement();
    for device in &left {
        assert!(device.group.members().is_empty());
        assert!(matches!(
            device.group.frame_key(&names[0]),
            Err(CallMlsError::State(_))
        ));
        assert!(device.group.emoji().is_empty());
    }
    let after = call.keys();
    assert!(after.iter().all(|key| !before.contains(key)));
    // Then a whole round more: leaving and joining together.
    call.leave(&[names[1].as_str()]);
    call.join(&["300:z"]);
    assert_eq!(call.devices.len(), 4);
}

#[test]
fn a_new_generation_is_a_new_group() {
    let mut call = Call::new(Admission::Room);
    let names = identities(0..3);
    call.join(&refs(&names));
    let (old_welcome, old_tree) = {
        let joining = call.device("200:w");
        assert!(
            !call
                .service
                .key_package(&joining.group.key_package().unwrap())
        );
        let (commit, _, tree) = call.settle(0);
        (commit.welcome.unwrap(), tree)
    };
    let old_keys = call.keys();

    // `mls_reset`: everyone starts over with the next generation.
    call.service.generation = 1;
    call.service.state = None;
    call.service.proposals.clear();
    call.service.adds.clear();
    call.devices.clear();
    call.join(&refs(&names));
    assert_eq!(call.service.epoch(), 1);
    assert!(call.keys().iter().all(|key| !old_keys.contains(key)));
    // A welcome of the old generation does not let a device of the new one in.
    let mut stray = call.device("200:w");
    assert!(stray.group.join(&old_welcome, &old_tree).is_err());
    // The old group's info is refused for the new generation.
    let mut old = CallGroup::new(CALL, 0, "101:s1", &call.service.key.public()).unwrap();
    let info = old.create().unwrap();
    assert!(matches!(
        CallState::create(CALL, 1, &info, &call.service.key.public()),
        Err(CallMlsError::Refused(_))
    ));
}

#[test]
fn a_proposal_of_another_external_sender_is_refused() {
    let mut call = Call::new(Admission::Room);
    let names = identities(0..3);
    call.join(&refs(&names[..2]));
    let stranger = StandIn::from_seed(&[0x66; 32]).unwrap();
    let joining = call.device(&names[2]);
    let forged = stranger
        .propose_add(
            &call.devices[0].group,
            &joining.group.key_package().unwrap(),
        )
        .unwrap();
    let epoch = call.service.epoch();
    assert!(matches!(
        call.devices[0]
            .group
            .commit(epoch, std::slice::from_ref(&forged), &Admission::Room),
        Err(CallMlsError::Refused(_))
    ));
    // Nor does it pass among the real ones.
    assert!(
        !call
            .service
            .key_package(&joining.group.key_package().unwrap())
    );
    let mut proposals = call.service.proposals.clone();
    proposals.push(forged);
    assert!(
        call.devices[0]
            .group
            .commit(epoch, &proposals, &Admission::Room)
            .is_err()
    );
    // A group created with another external sender is refused by the service.
    let mut other = CallGroup::new(CALL, 0, "900:x", &stranger.public()).unwrap();
    let info = other.create().unwrap();
    assert!(matches!(
        CallState::create(CALL, 0, &info, &call.service.key.public()),
        Err(CallMlsError::Refused(_))
    ));
}

#[test]
fn an_add_of_someone_not_admitted_is_never_committed_nor_applied() {
    let admitted = people(&["101", "102"]);
    let mut call = Call::new(admitted.clone());
    call.join(&["101:a", "102:b"]);
    let stranger = call.device("103:e");
    assert!(
        !call
            .service
            .key_package(&stranger.group.key_package().unwrap())
    );
    let epoch = call.service.epoch();
    let proposals = call.service.proposals.clone();
    // An honest device leaves the add out: nothing is left to commit.
    assert_eq!(
        call.devices[0]
            .group
            .commit(epoch, &proposals, &admitted)
            .unwrap(),
        None
    );
    // A changed client commits it anyway; whoever does not admit the stranger refuses, and stays in its epoch.
    let forced = call.devices[1]
        .group
        .commit(epoch, &proposals, &Admission::Room)
        .unwrap()
        .unwrap();
    let refused = call.devices[0]
        .group
        .apply(epoch, &forced.commit, &admitted);
    assert_eq!(
        refused,
        Err(CallMlsError::NotAdmitted(vec!["103:e".to_owned()]))
    );
    assert_eq!(call.devices[0].group.epoch(), epoch);
    // Its own author refuses it too under the narrower rule, and stays in its epoch.
    assert_eq!(
        call.devices[1]
            .group
            .apply(epoch, &forced.commit, &admitted),
        Err(CallMlsError::NotAdmitted(vec!["103:e".to_owned()]))
    );
    assert_eq!(call.devices[1].group.epoch(), epoch);
    // Once the people admit them (a party's roster), the same commit applies.
    let wider = people(&["101", "102", "103"]);
    let applied = call.devices[0]
        .group
        .apply(epoch, &forced.commit, &wider)
        .unwrap();
    assert_eq!(applied.added, ["103:e"]);
}

#[test]
fn an_old_epoch_played_back_changes_nothing() {
    let mut call = Call::new(Admission::Room);
    let names = identities(0..4);
    call.join(&refs(&names[..2]));
    let joining = call.device(&names[2]);
    assert!(
        !call
            .service
            .key_package(&joining.group.key_package().unwrap())
    );
    let (old, _, _) = call.settle(0);
    let epoch = call.service.epoch();
    for device in &mut call.devices {
        assert!(matches!(
            device.group.apply(epoch - 1, &old.commit, &Admission::Room),
            Err(CallMlsError::StaleEpoch { .. })
        ));
        // Named with the current epoch, it is still of the old one.
        assert!(matches!(
            device.group.apply(epoch, &old.commit, &Admission::Room),
            Err(CallMlsError::StaleEpoch { .. })
        ));
        assert_eq!(device.group.epoch(), epoch);
    }
    assert!(matches!(
        call.service
            .state
            .as_mut()
            .unwrap()
            .verify_commit(&old.commit),
        Err(CallMlsError::StaleEpoch { .. })
    ));
    // A proposal of an old epoch does not verify.
    let late = call.device(&names[3]);
    let proposal = StandIn::from_seed(&[0x66; 32])
        .unwrap()
        .propose_add(&call.devices[0].group, &late.group.key_package().unwrap())
        .unwrap();
    let joining = call.device("500:q");
    call.service
        .key_package(&joining.group.key_package().unwrap());
    call.settle(0);
    let epoch = call.service.epoch();
    assert!(
        call.devices[0]
            .group
            .commit(epoch, &[proposal], &Admission::Room)
            .is_err()
    );
}

#[test]
fn a_welcome_of_another_device_or_call_is_refused() {
    let mut call = Call::new(Admission::Room);
    call.join(&["101:a"]);
    let joining = call.device("102:b");
    assert!(
        !call
            .service
            .key_package(&joining.group.key_package().unwrap())
    );
    let (commit, _, tree) = call.settle(0);
    let welcome = commit.welcome.unwrap();
    // A device whose key package it is not for.
    let mut other = call.device("102:b");
    assert!(matches!(
        other.group.join(&welcome, &tree),
        Err(CallMlsError::Refused(_))
    ));
    // The right device in another call.
    let mut elsewhere = CallGroup::new("call-8", 0, "102:b", &call.service.key.public()).unwrap();
    assert!(elsewhere.join(&welcome, &tree).is_err());
    // A tree that is not the group's.
    let mut joining = joining;
    let mut bad_tree = tree.clone();
    let last = bad_tree.len() - 1;
    bad_tree[last] ^= 1;
    assert!(joining.group.join(&welcome, &bad_tree).is_err());
    assert_eq!(joining.group.epoch(), 0);
    assert!(joining.group.members().is_empty());
    joining.group.join(&welcome, &tree).unwrap();
    assert!(matches!(
        joining.group.join(&welcome, &tree),
        Err(CallMlsError::State(_))
    ));
}

#[test]
fn a_party_roster_travels_inside_the_group() {
    let mut call = Call::new(Admission::Room);
    let names = identities(0..3);
    call.join(&refs(&names));
    let users = vec!["102".to_owned(), "101".to_owned()];
    let sealed = call.devices[0].group.seal_roster(4, &users).unwrap();
    for device in &mut call.devices[1..] {
        let (sender, version, people) = device.group.open_roster(&sealed).unwrap();
        assert_eq!(sender, names[0]);
        assert_eq!(version, 4);
        assert_eq!(people, ["101", "102"]);
    }
    // Not for the sender itself, nor for a device outside the group.
    assert!(call.devices[0].group.open_roster(&sealed).is_err());
    let mut outsider = call.device("900:x");
    assert!(outsider.group.open_roster(&sealed).is_err());
    let many: Vec<String> = (0..65).map(|i| i.to_string()).collect();
    assert!(matches!(
        call.devices[0].group.seal_roster(5, &many),
        Err(CallMlsError::Invalid(_))
    ));
    // A roster sealed just before a commit still opens after it.
    let late = call.devices[1].group.seal_roster(6, &users).unwrap();
    call.leave(&[names[0].as_str()]);
    let (sender, version, _) = call.devices[1].group.open_roster(&late).unwrap();
    assert_eq!((sender.as_str(), version), (names[1].as_str(), 6));
}

#[test]
fn the_services_state_survives_its_storage() {
    let mut call = Call::new(Admission::Room);
    let names = identities(0..4);
    call.join(&refs(&names[..3]));
    let bytes = call.service.state().to_bytes().unwrap();
    let kept = CallState::load(&bytes).unwrap();
    assert_eq!(kept.epoch(), call.service.epoch());
    assert_eq!(kept.members(), call.service.state().members());
    assert_eq!(kept.to_bytes().unwrap(), bytes);
    call.service.state = Some(kept);
    call.join(&[names[3].as_str()]);
    assert!(CallState::load(&bytes[..bytes.len() - 1]).is_err());
    let mut damaged = bytes.clone();
    damaged[40] ^= 1;
    assert!(CallState::load(&damaged).is_err());
    // What the service proposed is kept with the state.
    let next = call.device("300:z");
    let key_package = next.group.key_package().unwrap();
    let identity = server::key_package_identity(&key_package).unwrap();
    let key = ServerKey::from_seed(&[1; 32]).unwrap();
    let mut state = CallState::load(&call.service.state().to_bytes().unwrap()).unwrap();
    state.propose_add(&key_package, &identity, &key).unwrap();
    let mut again = CallState::load(&state.to_bytes().unwrap()).unwrap();
    assert!(matches!(
        again.propose_add(&key_package, &identity, &key),
        Err(CallMlsError::Refused(_))
    ));
}

#[test]
fn the_service_refuses_what_it_should_not_sign() {
    let mut call = Call::new(Admission::Room);
    call.join(&["101:a", "102:b"]);
    let again = call.device("102:b");
    let key = ServerKey::generate().unwrap();
    let state = call.service.state.as_mut().unwrap();
    assert!(matches!(
        state.propose_add(&again.group.key_package().unwrap(), "102:b", &key),
        Err(CallMlsError::Refused(_))
    ));
    // A key package of another device than the service was told.
    let other = CallGroup::new(CALL, 0, "103:c", &key.public()).unwrap();
    assert!(matches!(
        state.propose_add(&other.key_package().unwrap(), "104:d", &key),
        Err(CallMlsError::Refused(_))
    ));
    assert!(state.propose_remove("999:x", &key).is_err());
    assert!(server::key_package_identity(&[0; 10]).is_err());
    assert!(server::key_package_identity(&vec![0; 5000]).is_err());
    let seeded = ServerKey::from_seed(&[7; 32]).unwrap();
    assert_eq!(seeded.public().len(), 32);
    assert_eq!(
        seeded.public(),
        ServerKey::from_seed(&[7; 32]).unwrap().public()
    );
    assert!(CallGroup::new(CALL, 0, "101:a", &[0; 31]).is_err());
    assert!(CallGroup::new(CALL, 0, "", &seeded.public()).is_err());
}

/// The sizes section 1 of the design notes quotes: `cargo test --release -p zeyt-calls --test mls -- --ignored --nocapture`.
#[test]
#[ignore = "slow in debug builds: run in release to measure"]
fn sizes_with_a_hundred_devices() {
    let mut call = Call::new(Admission::Room);
    let names = identities(0..101);
    call.join(&[names[0].as_str()]);
    let (commit, welcome, tree) = call.join(&refs(&names[1..100]));
    println!("99 at once into 1: commit {commit} B, welcome {welcome} B, tree {tree} B");
    let (commit, welcome, tree) = call.join(&[names[100].as_str()]);
    println!("1 into 100: commit {commit} B, welcome {welcome} B, tree {tree} B");
    let commit = call.leave(&[names[50].as_str()]);
    println!("1 leaves 101: commit {commit} B");
}

/// What the apps' tests do through the boundary: three devices and a stand-in for the service, no `server` module.
#[test]
fn a_stand_in_signs_what_the_service_would() {
    let stand_in = StandIn::from_seed(&[0x42; 32]).unwrap();
    assert_eq!(
        stand_in.public(),
        ServerKey::from_seed(&[0x42; 32]).unwrap().public()
    );
    let make = |identity: &str| CallGroup::new("c1", 0, identity, &stand_in.public()).unwrap();
    let (mut a, mut b, mut c) = (make("101:a"), make("102:b"), make("103:c"));
    let info = a.create().unwrap();
    let (mut service, _) = CallState::create("c1", 0, &info, &key_of(&stand_in)).unwrap();
    // The service's own record of what it proposed; the stand-in's signatures are what the devices see.
    let key = ServerKey::from_seed(&[0x42; 32]).unwrap();
    for device in [&b, &c] {
        let key_package = device.key_package().unwrap();
        let identity = server::key_package_identity(&key_package).unwrap();
        service.propose_add(&key_package, &identity, &key).unwrap();
    }
    let proposals = vec![
        stand_in.propose_add(&a, &b.key_package().unwrap()).unwrap(),
        stand_in.propose_add(&a, &c.key_package().unwrap()).unwrap(),
    ];
    let room = Admission::Room;
    let commit = a.commit(0, &proposals, &room).unwrap().unwrap();
    // The service takes what the stand-in signed.
    assert_eq!(
        service.verify_commit(&commit.commit).unwrap().added,
        ["102:b", "103:c"]
    );
    a.apply(0, &commit.commit, &room).unwrap();
    let tree = service.ratchet_tree().unwrap();
    assert_eq!(stand_in.ratchet_tree(&a).unwrap(), tree);
    let welcome = commit.welcome.unwrap();
    assert_eq!(b.join(&welcome, &tree).unwrap(), 1);
    assert_eq!(c.join(&welcome, &tree).unwrap(), 1);
    for member in a.members() {
        assert_eq!(a.frame_key(&member).unwrap(), b.frame_key(&member).unwrap());
        assert_eq!(a.frame_key(&member).unwrap(), c.frame_key(&member).unwrap());
    }
    assert_eq!(a.emoji(), b.emoji());
    assert_eq!(a.emoji(), c.emoji());
    let removal = stand_in.propose_remove(&b, "103:c").unwrap();
    // A removal the service did not propose is not taken, whoever signed it.
    let joining = make("104:d");
    let key_package = joining.key_package().unwrap();
    service.propose_add(&key_package, "104:d", &key).unwrap();
    let forced = b
        .commit(1, std::slice::from_ref(&removal), &room)
        .unwrap()
        .unwrap();
    assert!(matches!(
        service.verify_commit(&forced.commit),
        Err(CallMlsError::Refused(_))
    ));
    // Once it is proposed, a commit without it is refused by name; one with it is taken, the add left out (the
    // service signs that again for the next epoch).
    service.propose_remove("103:c", &key).unwrap();
    let only_add = stand_in.propose_add(&b, &key_package).unwrap();
    let partial = b.commit(1, &[only_add], &room).unwrap().unwrap();
    assert_eq!(
        service.verify_commit(&partial.commit).unwrap_err(),
        CallMlsError::MissingRemovals(vec!["103:c".to_owned()])
    );
    let commit = b.commit(1, &[removal], &room).unwrap().unwrap();
    let verified = service.verify_commit(&commit.commit).unwrap();
    assert_eq!(verified.author, "102:b");
    assert_eq!(verified.removed, ["103:c"]);
    for group in [&mut a, &mut b, &mut c] {
        group.apply(1, &commit.commit, &room).unwrap();
    }
    assert_eq!(a.members(), ["101:a", "102:b"]);
    assert_eq!(a.key_index(), 10);
    assert!(c.members().is_empty());
}

fn key_of(stand_in: &StandIn) -> [u8; 32] {
    stand_in.public().try_into().unwrap()
}

/// Devices come one by one, each commit by another member, then some leave: the sizes of a call as it really goes.
#[test]
#[ignore = "slow in debug builds: run in release to measure"]
fn sizes_of_a_call_that_grows_one_by_one() {
    let mut call = Call::new(Admission::Room);
    let names = identities(0..100);
    call.join(&[names[0].as_str()]);
    let mut biggest = (0, 0);
    for (i, name) in names.iter().enumerate().skip(1) {
        let device = call.device(name);
        assert!(
            !call
                .service
                .key_package(&device.group.key_package().unwrap())
        );
        let committer = i % call.devices.len();
        let (commit, _, tree) = call.settle(committer);
        let welcome = commit.welcome.clone().unwrap();
        biggest = (
            biggest.0.max(commit.commit.len()),
            biggest.1.max(welcome.len()),
        );
        let mut device = device;
        device.group.join(&welcome, &tree).unwrap();
        call.devices.push(device);
    }
    call.check_agreement();
    println!(
        "one by one to 100: largest commit {} B, largest welcome {} B",
        biggest.0, biggest.1
    );
    let mut leaves = Vec::new();
    for name in [&names[10], &names[55], &names[99]] {
        leaves.push(call.leave(&[name.as_str()]));
    }
    println!("then 3 leave: commits {leaves:?} B");
}

/// Step 4a: in a group of more than 8, the newcomer updates its path right after its welcome, with the epoch's
/// waiting proposals if there are any.
#[test]
#[ignore = "slow in debug builds: run in release to measure"]
fn sizes_when_newcomers_update() {
    let mut call = Call::new(Admission::Room);
    let names = identities(0..100);
    call.join(&[names[0].as_str()]);
    let mut updates = Vec::new();
    for (i, name) in names.iter().enumerate().skip(1) {
        let device = call.device(name);
        assert!(
            !call
                .service
                .key_package(&device.group.key_package().unwrap())
        );
        let committer = i % call.devices.len();
        let (commit, _, tree) = call.settle(committer);
        let mut device = device;
        device.group.join(&commit.welcome.unwrap(), &tree).unwrap();
        call.devices.push(device);
        if call.devices.len() > 8 {
            updates.push(call.update_newest().0);
        }
    }
    call.check_agreement();
    println!(
        "newcomer updates: last {} B, largest {} B",
        updates.last().unwrap(),
        updates.iter().max().unwrap()
    );
    let mut leaves = Vec::new();
    for name in [&names[10], &names[55], &names[99]] {
        leaves.push(call.leave(&[name.as_str()]));
    }
    println!("then 3 leave: commits {leaves:?} B");
    let (commit, welcome, _) = call.join(&["999:z"]);
    println!("then 1 joins: commit {commit} B, welcome {welcome} B");
}

impl Call {
    /// The newest device updates its path with whatever the service proposed; every device applies it. Returns the
    /// commit's size and what the service verified.
    fn update_newest(&mut self) -> (usize, Applied) {
        let last = self.devices.len() - 1;
        let epoch = self.service.epoch();
        let proposals = self.service.proposals.clone();
        let update = self.devices[last]
            .group
            .update(epoch, &proposals, &self.admission)
            .unwrap();
        let (applied, _) = self.service.commit(epoch, &update).unwrap();
        for device in &mut self.devices {
            let mine = device
                .group
                .apply(epoch, &update.commit, &self.admission)
                .unwrap();
            assert_eq!(without_fingerprints(mine), applied);
        }
        (update.commit.len(), applied)
    }
}

#[test]
fn a_newcomer_updates_its_path_with_the_waiting_proposals() {
    let mut call = Call::new(Admission::Room);
    let names = identities(0..12);
    call.join(&refs(&names[..10]));
    let before = call.keys();
    // Nothing waits: the update changes no one, and every key changes.
    let (_, applied) = call.update_newest();
    assert!(applied.added.is_empty() && applied.removed.is_empty());
    call.check_agreement();
    assert!(call.keys().iter().all(|key| !before.contains(key)));
    // A removal and an add wait: the update takes them in, the add with its welcome.
    call.service.remove(&names[3]);
    let joining = call.device(&names[10]);
    assert!(
        !call
            .service
            .key_package(&joining.group.key_package().unwrap())
    );
    let epoch = call.service.epoch();
    let proposals = call.service.proposals.clone();
    let last = call.devices.len() - 1;
    let update = call.devices[last]
        .group
        .update(epoch, &proposals, &Admission::Room)
        .unwrap();
    let (applied, tree) = call.service.commit(epoch, &update).unwrap();
    assert_eq!(applied.added, [names[10].clone()]);
    assert_eq!(applied.removed, [names[3].clone()]);
    for device in &mut call.devices {
        device
            .group
            .apply(epoch, &update.commit, &Admission::Room)
            .unwrap();
    }
    call.devices.retain(|device| device.identity != names[3]);
    let mut joining = joining;
    joining
        .group
        .join(update.welcome.as_ref().unwrap(), &tree)
        .unwrap();
    call.devices.push(joining);
    call.check_agreement();
    // Not of another epoch.
    assert!(matches!(
        call.devices[0].group.update(epoch, &[], &Admission::Room),
        Err(CallMlsError::StaleEpoch { .. })
    ));
}

/// A key package as a changed client writes one (RFC 9420, sections 7.2 and 10): whatever keys, lifetime and words about
/// itself it likes, under signatures that verify.
struct Forged {
    identity: &'static str,
    /// The seed of its Ed25519 signature key.
    signer: [u8; 32],
    init_key: Vec<u8>,
    encryption_key: Vec<u8>,
    /// The suites its leaf says it supports.
    suites: Vec<u16>,
    /// The types of the extensions its leaf carries, each empty; it says it supports none of them.
    carries: Vec<u16>,
    not_after: u64,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The HPKE keys of a key package: its init key and its leaf's encryption key.
fn hpke_keys(key_package: &[u8]) -> (Vec<u8>, Vec<u8>) {
    use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
    use openmls::prelude::{MlsMessageBodyIn, MlsMessageIn, ProtocolVersion};
    let MlsMessageBodyIn::KeyPackage(package) = MlsMessageIn::tls_deserialize_exact(key_package)
        .unwrap()
        .extract()
    else {
        panic!("a key package");
    };
    let package = package
        .validate(
            &openmls_rust_crypto::RustCrypto::default(),
            ProtocolVersion::Mls10,
        )
        .unwrap();
    // OpenMLS gives a leaf's key only as it writes it: two bytes of length, then the 1216 of the key.
    let encryption_key = package
        .leaf_node()
        .encryption_key()
        .tls_serialize_detached()
        .unwrap();
    assert_eq!(encryption_key.len(), 2 + 1216);
    (
        package.hpke_init_key().as_slice().to_vec(),
        encryption_key[2..].to_vec(),
    )
}

impl Forged {
    /// A package with nothing wrong: keys of its own (a device's that never joins), an hour to live.
    fn new(identity: &'static str, seed: u8) -> Self {
        let device = CallGroup::new("elsewhere", 0, "900:x", &[seed; 32]).unwrap();
        let (init_key, encryption_key) = hpke_keys(&device.key_package().unwrap());
        Self {
            identity,
            signer: [seed; 32],
            init_key,
            encryption_key,
            suites: vec![0x004f],
            carries: Vec::new(),
            not_after: now() + 3600,
        }
    }

    /// The package as `call_mls_key_package` carries it: an `MLSMessage`.
    fn bytes(&self) -> Vec<u8> {
        use ring::signature::KeyPair as _;
        /// `opaque<V>`: the length as a variable-size integer, then the bytes.
        fn vector(out: &mut Vec<u8>, bytes: &[u8]) {
            match bytes.len() {
                length @ 0..64 => out.push(u8::try_from(length).unwrap()),
                length => out.extend((0x4000 | u16::try_from(length).unwrap()).to_be_bytes()),
            }
            out.extend(bytes);
        }
        fn numbers(values: &[u16]) -> Vec<u8> {
            values.iter().flat_map(|value| value.to_be_bytes()).collect()
        }
        let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&self.signer).unwrap();
        let sign = |label: &str, content: &[u8]| {
            let mut signed = Vec::new();
            vector(&mut signed, format!("MLS 1.0 {label}").as_bytes());
            vector(&mut signed, content);
            pair.sign(&signed).as_ref().to_vec()
        };
        let mut leaf = Vec::new();
        vector(&mut leaf, &self.encryption_key);
        vector(&mut leaf, pair.public_key().as_ref());
        // A basic credential.
        leaf.extend(1u16.to_be_bytes());
        vector(&mut leaf, self.identity.as_bytes());
        // What it supports: MLS 1.0, its suites, the external sender, no proposals of its own, basic credentials.
        vector(&mut leaf, &numbers(&[1]));
        vector(&mut leaf, &numbers(&self.suites));
        vector(&mut leaf, &numbers(&[5]));
        vector(&mut leaf, &[]);
        vector(&mut leaf, &numbers(&[1]));
        // From a key package, with its lifetime.
        leaf.push(1);
        leaf.extend(0u64.to_be_bytes());
        leaf.extend(self.not_after.to_be_bytes());
        let mut extensions = Vec::new();
        for kind in &self.carries {
            extensions.extend(kind.to_be_bytes());
            vector(&mut extensions, &[]);
        }
        vector(&mut leaf, &extensions);
        let signature = sign("LeafNodeTBS", &leaf);
        vector(&mut leaf, &signature);
        // MLS 1.0, the suite 0x004F, the init key, the leaf, no extensions.
        let mut package = Vec::new();
        package.extend(1u16.to_be_bytes());
        package.extend(0x004fu16.to_be_bytes());
        vector(&mut package, &self.init_key);
        package.extend(&leaf);
        vector(&mut package, &[]);
        let signature = sign("KeyPackageTBS", &package);
        vector(&mut package, &signature);
        // MLS 1.0, `mls_key_package`.
        let mut message = vec![0, 1, 0, 5];
        message.extend(package);
        message
    }
}

/// One device's key package cannot stop an epoch: the service does not sign the `Add` of a package no device could
/// commit, and a device leaves such an `Add` out and commits the rest. OpenMLS refuses a whole commit for one of
/// them, and libcrux ends the thread that seals to a key cut short.
#[test]
fn a_key_package_no_group_takes_is_refused_and_left_out() {
    let stand_in = StandIn::from_seed(&[0x42; 32]).unwrap();
    let key = ServerKey::from_seed(&[0x42; 32]).unwrap();
    let make = |identity: &str| CallGroup::new("c1", 0, identity, &stand_in.public()).unwrap();
    let room = Admission::Room;
    let (mut a, mut b) = (make("101:a"), make("102:b"));
    let info = a.create().unwrap();
    let (mut service, _) = CallState::create("c1", 0, &info, &key_of(&stand_in)).unwrap();
    // A package written by hand is taken like a device's own when nothing is wrong with it.
    let mut proposals = Vec::new();
    for package in [b.key_package().unwrap(), Forged::new("103:c", 3).bytes()] {
        let identity = server::key_package_identity(&package).unwrap();
        proposals.push(service.propose_add(&package, &identity, &key).unwrap());
    }
    let commit = a.commit(0, &proposals, &room).unwrap().unwrap();
    assert_eq!(
        service.verify_commit(&commit.commit).unwrap().added,
        ["102:b", "103:c"]
    );
    a.apply(0, &commit.commit, &room).unwrap();
    let tree = service.ratchet_tree().unwrap();
    b.join(&commit.welcome.unwrap(), &tree).unwrap();

    // What a participant can send for a key package, and what the service says of it.
    const NO_KEY: &str = "a key package with a key nothing can be sealed to";
    const TAKEN: &str = "a key package with a key the group has already";
    let (members_init, members_encryption) = hpke_keys(&b.key_package().unwrap());
    let change = |with: fn(&mut Forged)| {
        let mut forged = Forged::new("105:e", 5);
        with(&mut forged);
        forged
    };
    let mut out_of_range = change(|_| ());
    out_of_range.init_key[..2].copy_from_slice(&[0xff, 0xff]);
    let mut small_order = change(|_| ());
    small_order.encryption_key[1184..].copy_from_slice(&[0; 32]);
    let hostile = [
        (
            "a leaf that does not list the suite",
            change(|forged| forged.suites = vec![1]),
            "a leaf that does not support the call's group",
        ),
        ("the signature key of a member", change(|forged| forged.signer = [3; 32]), TAKEN),
        (
            "the encryption key of a member",
            Forged {
                encryption_key: members_encryption.clone(),
                ..change(|_| ())
            },
            TAKEN,
        ),
        (
            "a member's encryption key as its init key",
            Forged {
                init_key: members_encryption,
                ..change(|_| ())
            },
            TAKEN,
        ),
        ("an init key cut short", change(|forged| forged.init_key.truncate(10)), NO_KEY),
        ("an encryption key cut short", change(|forged| forged.encryption_key.truncate(1183)), NO_KEY),
        ("an encryption key too long", change(|forged| forged.encryption_key.push(0)), NO_KEY),
        (
            "an extension it does not say it supports",
            change(|forged| forged.carries = vec![0xff00]),
            "a leaf with an extension it does not support",
        ),
        ("an init key libcrux does not seal to", out_of_range, NO_KEY),
        ("an encryption key libcrux does not seal to", small_order, NO_KEY),
    ];
    // A member's init key is no key of the group's: a package with it is taken.
    let fine = Forged {
        init_key: members_init,
        ..change(|_| ())
    };
    let mut copy = CallState::load(&service.to_bytes().unwrap()).unwrap();
    copy.propose_add(&fine.bytes(), "105:e", &key).unwrap();
    for (what, forged, refusal) in hostile {
        let package = forged.bytes();
        assert_eq!(
            service.propose_add(&package, forged.identity, &key),
            Err(CallMlsError::Refused(refusal)),
            "{what}"
        );
        // Signed all the same, by a service that does not look: the device commits the newcomer beside it alone.
        let newcomer = make("104:d").key_package().unwrap();
        let proposals = [
            stand_in.propose_add(&a, &package).unwrap(),
            stand_in.propose_add(&a, &newcomer).unwrap(),
        ];
        let commit = a.commit(1, &proposals, &room).expect(what).expect(what);
        let mut copy = CallState::load(&service.to_bytes().unwrap()).unwrap();
        copy.propose_add(&newcomer, "104:d", &key).unwrap();
        assert_eq!(
            copy.verify_commit(&commit.commit).unwrap().added,
            ["104:d"],
            "{what}"
        );
        // With nothing else proposed there is nothing to commit, and nothing fails.
        assert_eq!(a.commit(1, &proposals[..1], &room), Ok(None), "{what}");
    }

    // Two packages with one signature key in one epoch: the first is committed, the second left out.
    let twins = [Forged::new("106:f", 6).bytes(), Forged::new("107:g", 6).bytes()];
    let proposals = twins
        .each_ref()
        .map(|package| stand_in.propose_add(&a, package).unwrap());
    let commit = a.commit(1, &proposals, &room).unwrap().unwrap();
    let mut copy = CallState::load(&service.to_bytes().unwrap()).unwrap();
    copy.propose_add(&twins[0], "106:f", &key).unwrap();
    assert_eq!(copy.verify_commit(&commit.commit).unwrap().added, ["106:f"]);
}

/// A key package's lifetime can end between the service's signature and a device's commit: OpenMLS then refuses the
/// proposal itself, and the device leaves it out like any other the group would not take.
#[test]
fn a_key_package_that_runs_out_before_the_commit_is_left_out() {
    let stand_in = StandIn::from_seed(&[0x42; 32]).unwrap();
    let key = ServerKey::from_seed(&[0x42; 32]).unwrap();
    let make = |identity: &str| CallGroup::new("c1", 0, identity, &stand_in.public()).unwrap();
    let mut a = make("101:a");
    let info = a.create().unwrap();
    let (mut service, _) = CallState::create("c1", 0, &info, &key_of(&stand_in)).unwrap();
    let newcomer = make("102:b").key_package().unwrap();
    let mut brief = Forged::new("103:c", 3);
    brief.not_after = now() + 3;
    let brief = brief.bytes();
    let proposals = [
        stand_in.propose_add(&a, &brief).unwrap(),
        stand_in.propose_add(&a, &newcomer).unwrap(),
    ];
    std::thread::sleep(std::time::Duration::from_secs(4));
    let commit = a
        .commit(0, &proposals, &Admission::Room)
        .unwrap()
        .unwrap();
    // Nor does the service sign it any more.
    assert!(matches!(
        service.propose_add(&brief, "103:c", &key),
        Err(CallMlsError::Refused(_))
    ));
    service.propose_add(&newcomer, "102:b", &key).unwrap();
    assert_eq!(
        service.verify_commit(&commit.commit).unwrap().added,
        ["102:b"]
    );
}

/// In a personal call the service can remove a verified device and add one of its own under the same identity, in
/// one commit that every rule lets through: a reconnecting device looks the same. The fingerprint is what differs.
#[test]
fn a_fingerprint_stays_with_a_device_and_tells_another_in_its_place() {
    let stand_in = StandIn::from_seed(&[0x42; 32]).unwrap();
    let make = |identity: &str| CallGroup::new("c1", 0, identity, &stand_in.public()).unwrap();
    let two = people(&["101", "102"]);
    let (mut a, mut b) = (make("101:a"), make("102:b"));
    a.create().unwrap();
    let alone = a.member_fingerprints();
    let add = stand_in
        .propose_add(&a, &b.key_package().unwrap())
        .unwrap();
    let commit = a.commit(0, &[add], &two).unwrap().unwrap();
    let applied = a.apply(0, &commit.commit, &two).unwrap();
    b.join(
        &commit.welcome.unwrap(),
        &stand_in.ratchet_tree(&a).unwrap(),
    )
    .unwrap();
    let before = a.member_fingerprints();
    assert_eq!(before, b.member_fingerprints());
    assert_eq!(
        before.iter().map(|(identity, _)| identity).collect::<Vec<_>>(),
        a.members().iter().collect::<Vec<_>>()
    );
    assert_eq!(before[0], alone[0]);
    assert_ne!(before[0].1, before[1].1);
    assert_eq!(applied.added_fingerprints, [before[1].1]);

    // A commit that changes no one, with new keys for its author's path and for every sender: the fingerprints stay.
    let update = b.update(1, &[], &two).unwrap();
    for group in [&mut a, &mut b] {
        let applied = group.apply(1, &update.commit, &two).unwrap();
        assert!(applied.added_fingerprints.is_empty());
        assert_eq!(group.member_fingerprints(), before);
    }

    // The service's own device in place of 102:b.
    let other = make("102:b");
    let proposals = [
        stand_in.propose_remove(&a, "102:b").unwrap(),
        stand_in
            .propose_add(&a, &other.key_package().unwrap())
            .unwrap(),
    ];
    let commit = a.commit(2, &proposals, &two).unwrap().unwrap();
    let applied = a.apply(2, &commit.commit, &two).unwrap();
    assert_eq!(applied.removed, ["102:b"]);
    assert_eq!(applied.added, ["102:b"]);
    assert_eq!(a.members(), ["101:a", "102:b"]);
    let after = a.member_fingerprints();
    assert_eq!(after[0], before[0]);
    assert_eq!(after[1].0, "102:b");
    assert_ne!(after[1].1, before[1].1);
    assert_eq!(applied.added_fingerprints, [after[1].1]);
}
