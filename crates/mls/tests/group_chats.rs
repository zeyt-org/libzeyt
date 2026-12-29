// SPDX-License-Identifier: Apache-2.0
//! Group chats on virtual devices: whoever joins reads only what comes after, whoever
//! leaves stays a former whose messages still verify, a group nobody manages gets an admin by the signed rule, and
//! changed clients cannot bend any of it.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::types::SignatureScheme;
use zeyt_keys::{AccountSecret, DeviceCert, DeviceCertFields, DeviceKind};
use zeyt_mls::{
    Device, DeviceSigner, Group, Incoming, MlsError, Outgoing, Purpose, RecordKind, Role, Roster,
    RosterChange, RosterEntry,
};

const GROUP: &[u8] = b"group-chat-friends";
const CHAT: i64 = 7;

struct Server(SignatureKeyPair);

impl Server {
    fn new() -> Self {
        Self(SignatureKeyPair::new(SignatureScheme::ED25519).unwrap())
    }

    fn key(&self) -> Vec<u8> {
        self.0.to_public_vec()
    }

    fn propose_remove(&self, group: &Group, index: u32) -> Vec<u8> {
        let message: MlsMessageOut = ExternalProposal::new_remove::<OpenMlsRustCrypto>(
            LeafNodeIndex::new(index),
            GroupId::from_slice(group.group_id()),
            GroupEpoch::from(group.epoch()),
            &self.0,
            SenderExtensionIndex::new(0),
        )
        .unwrap();
        message.tls_serialize_detached().unwrap()
    }
}

struct Person {
    id: String,
    account: AccountSecret,
    version: u32,
}

impl Person {
    fn new(id: &str) -> Self {
        Self {
            id: id.to_owned(),
            account: AccountSecret::generate().unwrap(),
            version: 1,
        }
    }

    /// The same person after losing every device and every way back: a new account key.
    fn with_new_key(&self) -> Self {
        Self {
            version: self.version + 1,
            ..Self::new(&self.id)
        }
    }

    fn entry(&self) -> RosterEntry {
        RosterEntry::new(
            self.id.clone(),
            self.version,
            self.account.public(),
            Role::Member,
        )
    }

    fn device(&self, server: &Server, number: u8) -> Device {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!("zeyt-group-chats-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!(
            "device-{}.db",
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let signer = DeviceSigner::generate().unwrap();
        let cert = DeviceCert::issue(
            &self.account,
            DeviceCertFields {
                account_id: self.id.clone(),
                account_key_version: self.version,
                device_id: [number; 16],
                signature_key: signer.public_key(),
                kind: DeviceKind::Full,
                created_at: 0,
            },
        )
        .unwrap();
        Device::create(&path, &[0x5a; 32], signer, cert.to_bytes(), &server.key()).unwrap()
    }
}

/// The devices in the chat, each with its group, and the server relaying between them.
struct Chat {
    server: Server,
    members: Vec<(Device, Group)>,
    /// Devices a commit removed: nothing reaches them any more.
    gone: Vec<usize>,
}

impl Chat {
    /// Alice creates the chat; Bob joins by her commit.
    fn new(alice: &Person, bob: &Person) -> Self {
        let server = Server::new();
        let alice_phone = alice.device(&server, 1);
        let (group, _) = Group::create_group(&alice_phone, GROUP, alice.entry()).unwrap();
        let mut chat = Self {
            server,
            members: vec![(alice_phone, group)],
            gone: Vec::new(),
        };
        let bob_phone = bob.device(&chat.server, 2);
        chat.add(0, bob, bob_phone);
        chat
    }

    /// The device at `by` adds `person` with `device`; everyone takes the commit and the ring, the device joins.
    fn add(&mut self, by: usize, person: &Person, device: Device) -> Outgoing {
        let package = device.key_package(false).unwrap();
        let (author, group) = &mut self.members[by];
        let out = group
            .add_people(author, vec![person.entry()], &[package])
            .unwrap();
        self.deliver(by, &out);
        // A group chat's welcome comes without its tree: the server hands that apart.
        assert!(
            Group::join_welcome(&device, out.welcome.as_ref().unwrap(), out.ring.as_deref())
                .is_err()
        );
        let tree = self.members[by].1.ratchet_tree().unwrap();
        let joined = Group::join_welcome_with_tree(
            &device,
            out.welcome.as_ref().unwrap(),
            out.ring.as_deref(),
            Some(&tree),
        )
        .unwrap();
        self.members.push((device, joined));
        out
    }

    /// The server took the commit of the device at `by`: it merges it, the others process it and install its ring.
    /// Devices in `gone` are out of the group already.
    fn deliver_except(&mut self, by: usize, out: &Outgoing, gone: &[usize]) {
        let removed = |group: &Group| {
            // A device this commit removes learns it from the commit and gets no ring.
            group.epoch()
        };
        let mut now_gone = Vec::new();
        for (i, (device, group)) in self.members.iter_mut().enumerate() {
            if gone.contains(&i) || self.gone.contains(&i) {
                continue;
            }
            if i == by {
                group.confirm(device).unwrap();
                continue;
            }
            let before = removed(group);
            let incoming = group
                .process(device, &out.commit)
                .unwrap_or_else(|error| panic!("device {i}: {error:?}"));
            assert!(matches!(incoming, Incoming::Commit { .. }), "device {i}");
            assert_eq!(group.epoch(), before + 1);
            if let Some(ring) = &out.ring
                && let Err(error) = group.install_ring(device, ring)
            {
                // Only a device the commit removed may fail to open the new epoch's ring.
                let still_in = group.devices().is_ok_and(|devices| {
                    devices
                        .iter()
                        .any(|(_, id)| *id == device.cert().fields().device_id)
                });
                assert!(!still_in, "device {i}: {error:?}");
                now_gone.push(i);
            }
        }
        self.gone.extend(now_gone);
        self.gone.extend_from_slice(gone);
    }

    fn deliver(&mut self, by: usize, out: &Outgoing) {
        self.deliver_except(by, out, &[]);
    }

    fn seal(&self, at: usize, entry: &[u8], text: &[u8]) -> (u32, Vec<u8>) {
        let (device, group) = &self.members[at];
        group
            .seal_record(device, RecordKind::Message, CHAT, entry, text)
            .unwrap()
    }

    fn open(
        &self,
        at: usize,
        entry: &[u8],
        author: &str,
        block: &[u8],
    ) -> Result<Vec<u8>, MlsError> {
        let (device, group) = &self.members[at];
        group
            .open_record(device, RecordKind::Message, CHAT, entry, author, 0, block)
            .map(|opened| opened.content)
    }
}

#[test]
fn whoever_joins_reads_only_what_comes_after() {
    let (alice, bob, carol) = (
        Person::new("alice"),
        Person::new("bob"),
        Person::new("carol"),
    );
    let mut chat = Chat::new(&alice, &bob);
    let (before, old) = chat.seal(0, b"m1", b"before carol");
    assert_eq!(chat.open(1, b"m1", "alice", &old).unwrap(), b"before carol");

    let carol_phone = carol.device(&chat.server, 3);
    chat.add(0, &carol, carol_phone);
    let (after, new) = chat.seal(1, b"m2", b"after carol");
    assert!(after > before, "a join makes a new version");
    // Carol reads what came after her, and nothing before: the welcome's ring held only the new version.
    assert_eq!(chat.open(2, b"m2", "bob", &new).unwrap(), b"after carol");
    assert_eq!(
        chat.open(2, b"m1", "alice", &old),
        Err(MlsError::Mismatch("ring version"))
    );
    // Whatever ring a member seals for this epoch, it starts at her join: she still gets nothing older.
    let (bob_device, bob_group) = &chat.members[1];
    let sealed = bob_group.seal_ring(bob_device).unwrap();
    let (carol_device, carol_group) = &mut chat.members[2];
    carol_group.install_ring(carol_device, &sealed).unwrap();
    assert_eq!(
        chat.open(2, b"m1", "alice", &old),
        Err(MlsError::Mismatch("ring version"))
    );
    // The others keep both.
    assert_eq!(chat.open(1, b"m1", "alice", &old).unwrap(), b"before carol");

    let roster = chat.members[0].1.roster().unwrap();
    assert_eq!(roster.purpose(), Purpose::Group);
    let joined: Vec<(String, u32)> = roster
        .accounts()
        .iter()
        .map(|entry| (entry.account_id.clone(), entry.joined))
        .collect();
    assert_eq!(
        joined,
        [("alice".into(), 1), ("bob".into(), 2), ("carol".into(), 3)]
    );
    assert_eq!(roster.joins(), 3);
    assert_eq!(roster.join_epoch(), chat.members[0].1.epoch());
    assert_eq!(Roster::parse(&roster.to_bytes()).unwrap(), roster);
}

#[test]
fn a_device_that_missed_an_epoch_takes_the_versions_since_the_last_join() {
    let (alice, bob) = (Person::new("alice"), Person::new("bob"));
    let mut chat = Chat::new(&alice, &bob);
    // Two new versions without a join; Bob installs only the second epoch's ring.
    let (device, group) = &mut chat.members[0];
    let first = group.rotate(device).unwrap();
    group.confirm(device).unwrap();
    let (device, group) = &mut chat.members[1];
    group.process(device, &first.commit).unwrap();
    let (device, group) = &mut chat.members[0];
    let (version, sealed) = group
        .seal_record(
            device,
            RecordKind::Message,
            CHAT,
            b"m",
            b"in the epoch bob skipped",
        )
        .unwrap();
    let second = group.rotate(device).unwrap();
    group.confirm(device).unwrap();
    let (device, group) = &mut chat.members[1];
    group.process(device, &second.commit).unwrap();
    group
        .install_ring(device, second.ring.as_deref().unwrap())
        .unwrap();
    assert_eq!(group.ring_version(), version + 1);
    assert_eq!(
        chat.open(1, b"m", "alice", &sealed).unwrap(),
        b"in the epoch bob skipped"
    );
}

#[test]
fn whoever_leaves_stays_a_former_and_their_messages_still_verify() {
    let (alice, bob, carol) = (
        Person::new("alice"),
        Person::new("bob"),
        Person::new("carol"),
    );
    let mut chat = Chat::new(&alice, &bob);
    let carol_phone = carol.device(&chat.server, 3);
    chat.add(0, &carol, carol_phone);
    let (_, from_bob) = chat.seal(1, b"b1", b"bye all");

    let (device, group) = &mut chat.members[1];
    let proposals = group.leave(device).unwrap();
    assert_eq!(proposals.len(), 1);
    for i in [0, 2] {
        let (device, group) = &mut chat.members[i];
        assert_eq!(
            group.process(device, &proposals[0]).unwrap(),
            Incoming::Proposal
        );
    }
    let (device, group) = &mut chat.members[2];
    let out = group.commit_pending(device).unwrap();
    chat.deliver(2, &out);

    let roster = chat.members[0].1.roster().unwrap();
    assert!(roster.get("bob").is_none());
    assert_eq!(roster.formers().len(), 1);
    assert_eq!(roster.formers()[0].account_id, "bob");
    assert_eq!(roster.formers()[0].role, Role::Member);
    // What Bob wrote still opens and verifies as his.
    assert_eq!(chat.open(0, b"b1", "bob", &from_bob).unwrap(), b"bye all");
    // He reads nothing new.
    let (_, after) = chat.seal(0, b"a2", b"after bob");
    assert!(chat.open(1, b"a2", "alice", &after).is_err());

    // Coming back, he is a new member with a new number and his old key in his history; he still reads only what
    // comes after.
    let bob_again = bob.device(&chat.server, 4);
    chat.add(0, &bob, bob_again);
    let roster = chat.members[0].1.roster().unwrap();
    assert!(roster.formers().is_empty());
    assert_eq!(roster.get("bob").unwrap().joined, 4);
    assert_eq!(
        chat.open(3, b"a2", "alice", &after),
        Err(MlsError::Mismatch("ring version"))
    );
}

#[test]
fn the_last_admin_names_another_before_leaving() {
    let (alice, bob) = (Person::new("alice"), Person::new("bob"));
    let mut chat = Chat::new(&alice, &bob);
    let (device, group) = &mut chat.members[0];
    assert!(matches!(group.leave(device), Err(MlsError::Refused(_))));
    let out = group.set_role(device, "bob", Role::Admin).unwrap();
    chat.deliver(0, &out);
    let (device, group) = &mut chat.members[0];
    assert_eq!(group.leave(device).unwrap().len(), 1);
}

#[test]
fn ownership_passes_only_from_the_owner() {
    let (alice, bob, carol) = (
        Person::new("alice"),
        Person::new("bob"),
        Person::new("carol"),
    );
    let mut chat = Chat::new(&alice, &bob);
    let carol_phone = carol.device(&chat.server, 3);
    chat.add(0, &carol, carol_phone);
    let (device, group) = &mut chat.members[0];
    let out = group.set_role(device, "bob", Role::Admin).unwrap();
    chat.deliver(0, &out);
    // An admin makes no owner.
    let (device, group) = &mut chat.members[1];
    assert!(matches!(
        group.set_role(device, "carol", Role::Owner),
        Err(MlsError::Refused(_))
    ));
    let (device, group) = &mut chat.members[0];
    let out = group.set_role(device, "carol", Role::Owner).unwrap();
    chat.deliver(0, &out);
    let roster = chat.members[1].1.roster().unwrap();
    assert_eq!(roster.get("carol").unwrap().role, Role::Owner);
    assert_eq!(roster.get("alice").unwrap().role, Role::Admin);
}

/// Bob, Carol and Alice, who owns the chat, all members of it; Bob joined before Carol.
fn chat_of_three() -> (Chat, [Person; 3]) {
    let people = [
        Person::new("alice"),
        Person::new("bob"),
        Person::new("carol"),
    ];
    let mut chat = Chat::new(&people[0], &people[1]);
    let carol_phone = people[2].device(&chat.server, 3);
    chat.add(0, &people[2], carol_phone);
    (chat, people)
}

/// Alice deleted her account: her device left every group chat for good first, and Carol's commit took it.
fn chat_without_its_owner() -> (Chat, [Person; 3]) {
    let (mut chat, people) = chat_of_three();
    let (device, group) = &mut chat.members[0];
    let proposals = group.leave_for_good(device).unwrap();
    for i in [1, 2] {
        let (device, group) = &mut chat.members[i];
        for proposal in &proposals {
            assert_eq!(group.process(device, proposal).unwrap(), Incoming::Proposal);
        }
    }
    let (device, group) = &mut chat.members[2];
    let out = group.commit_pending(device).unwrap();
    chat.deliver_except(2, &out, &[0]);
    assert!(chat.members[1].1.roster().unwrap().get("alice").is_none());
    (chat, people)
}

/// The server takes Alice's only device out, as it does with a device left behind; Carol's commit takes it, and
/// drops whoever the chat's member list says is gone.
fn chat_whose_owner_the_server_took_out() -> Chat {
    chat_whose_owner_lost_every_device().0
}

fn chat_whose_owner_lost_every_device() -> (Chat, [Person; 3]) {
    let (mut chat, people) = chat_of_three();
    let leaf = chat.members[1].1.leaf_index(&[1; 16]).unwrap().unwrap();
    let proposal = chat.server.propose_remove(&chat.members[1].1, leaf);
    for (device, group) in &mut chat.members {
        group.process(device, &proposal).unwrap();
    }
    let (device, group) = &mut chat.members[2];
    let out = group.commit_pending_dropping(device, &["alice"]).unwrap();
    chat.deliver_except(2, &out, &[0]);
    (chat, people)
}

#[test]
fn the_server_cannot_bring_about_a_new_admin() {
    let mut chat = chat_whose_owner_the_server_took_out();
    // Alice has no device in the chat now, but she still owns it: nobody may make themselves an admin.
    let roster = chat.members[1].1.roster().unwrap();
    assert_eq!(roster.get("alice").unwrap().role, Role::Owner);
    let (device, group) = &mut chat.members[1];
    assert!(!group.may_claim_admin(device).unwrap());
    assert!(matches!(
        group.claim_admin(device),
        Err(MlsError::Refused(_))
    ));
    // Bob's changed app tries anyway.
    let roster = roster.with_role("bob", Role::Admin).unwrap();
    let (device, group) = &mut chat.members[1];
    let out = group.forge(device, Some(roster), &[], &[]).unwrap();
    let (device, group) = &mut chat.members[2];
    assert_eq!(
        group.process(device, &out.commit),
        Err(MlsError::Refused("a member made themselves an admin"))
    );
}

#[test]
fn a_member_drops_an_owner_only_when_they_left() {
    let (mut chat, _people) = chat_of_three();
    // The server proposes taking Alice's device out; Carol's changed app drops Alice from the roster with it.
    let leaf = chat.members[1].1.leaf_index(&[1; 16]).unwrap().unwrap();
    let proposal = chat.server.propose_remove(&chat.members[1].1, leaf);
    for (device, group) in &mut chat.members {
        group.process(device, &proposal).unwrap();
    }
    let dropped = chat.members[2]
        .1
        .roster()
        .unwrap()
        .changed(Vec::new(), &["alice"])
        .unwrap();
    let (device, group) = &mut chat.members[2];
    let out = group.forge(device, Some(dropped), &[], &[]).unwrap();
    let (device, group) = &mut chat.members[1];
    assert_eq!(
        group.process(device, &out.commit),
        Err(MlsError::Refused(
            "a member dropped an owner or admin who did not leave"
        ))
    );
}

#[test]
fn an_admin_does_not_take_the_owner_out() {
    let (mut chat, _people) = chat_of_three();
    let (device, group) = &mut chat.members[0];
    let out = group.set_role(device, "bob", Role::Admin).unwrap();
    chat.deliver(0, &out);
    let (device, group) = &mut chat.members[1];
    assert!(matches!(
        group.remove_people(device, &["alice"]),
        Err(MlsError::Refused(_))
    ));
    assert!(matches!(
        group.remove_devices(device, &[[1; 16]]),
        Err(MlsError::Refused(_))
    ));
    // Bob's changed app: a commit that takes Alice's device out.
    let (device, group) = &mut chat.members[1];
    let out = group.forge(device, None, &[], &[[1; 16]]).unwrap();
    let (device, group) = &mut chat.members[2];
    assert_eq!(
        group.process(device, &out.commit),
        Err(MlsError::Refused("an admin removed the owner's device"))
    );
}

#[test]
fn a_group_s_profile_is_its_owners_and_admins() {
    let (mut chat, _people) = chat_of_three();
    let (device, group) = &chat.members[1];
    assert!(matches!(
        group.seal_record(device, RecordKind::Profile, CHAT, &[7; 16], b"Mine now"),
        Err(MlsError::Refused(_))
    ));
    // Bob seals it while an admin; once he is a member again, it is no longer the group's.
    let (device, group) = &mut chat.members[0];
    let out = group.set_role(device, "bob", Role::Admin).unwrap();
    chat.deliver(0, &out);
    let (device, group) = &chat.members[1];
    let (_, block) = group
        .seal_record(device, RecordKind::Profile, CHAT, &[7; 16], b"Druzya")
        .unwrap();
    let open = |chat: &Chat| {
        let (device, group) = &chat.members[2];
        group.open_record(
            device,
            RecordKind::Profile,
            CHAT,
            &[7; 16],
            "bob",
            0,
            &block,
        )
    };
    assert_eq!(open(&chat).unwrap().content, b"Druzya");
    let (device, group) = &mut chat.members[0];
    let out = group.set_role(device, "bob", Role::Member).unwrap();
    chat.deliver(0, &out);
    assert!(matches!(open(&chat), Err(MlsError::Unverified(_))));
}

#[test]
fn a_chat_nobody_manages_gets_the_first_member_as_admin() {
    let (mut chat, _people) = chat_without_its_owner();
    // Carol joined after Bob: not hers to claim.
    let (device, group) = &mut chat.members[2];
    assert!(!group.may_claim_admin(device).unwrap());
    assert!(matches!(
        group.claim_admin(device),
        Err(MlsError::Refused(_))
    ));
    let (device, group) = &mut chat.members[1];
    assert!(group.may_claim_admin(device).unwrap());
    let out = group.claim_admin(device).unwrap();
    let (device, group) = &mut chat.members[2];
    group.process(device, &out.commit).unwrap();
    assert_eq!(
        group.roster().unwrap().get("bob").unwrap().role,
        Role::Admin
    );
    // Alice left for good and stays a former; nobody took ownership.
    let roster = group.roster().unwrap();
    assert!(
        roster
            .formers()
            .iter()
            .any(|entry| entry.account_id == "alice")
    );
    assert!(
        roster
            .accounts()
            .iter()
            .all(|entry| entry.role != Role::Owner)
    );
}

#[test]
fn a_member_who_did_not_join_first_cannot_make_themselves_an_admin() {
    let (mut chat, _people) = chat_without_its_owner();
    let roster = chat.members[2]
        .1
        .roster()
        .unwrap()
        .with_role("carol", Role::Admin)
        .unwrap();
    let (device, group) = &mut chat.members[2];
    let out = group.forge(device, Some(roster), &[], &[]).unwrap();
    let (device, group) = &mut chat.members[1];
    assert_eq!(
        group.process(device, &out.commit),
        Err(MlsError::Refused("a member made themselves an admin"))
    );
}

#[test]
fn a_member_cannot_make_themselves_an_admin_while_an_admin_is_here() {
    let (alice, bob) = (Person::new("alice"), Person::new("bob"));
    let mut chat = Chat::new(&alice, &bob);
    let roster = chat.members[1]
        .1
        .roster()
        .unwrap()
        .with_role("bob", Role::Admin)
        .unwrap();
    let (device, group) = &mut chat.members[1];
    assert!(!group.may_claim_admin(device).unwrap());
    let out = group.forge(device, Some(roster), &[], &[]).unwrap();
    let (device, group) = &mut chat.members[0];
    assert_eq!(
        group.process(device, &out.commit),
        Err(MlsError::Refused("a member made themselves an admin"))
    );
}

#[test]
fn changed_clients_cannot_bend_the_roster() {
    let (alice, bob, carol) = (
        Person::new("alice"),
        Person::new("bob"),
        Person::new("carol"),
    );
    let mut chat = Chat::new(&alice, &bob);
    let carol_phone = carol.device(&chat.server, 3);
    chat.add(0, &carol, carol_phone);
    let roster = chat.members[0].1.roster().unwrap();

    // An admin removing Carol without keeping her as a former: her messages would stop verifying.
    let mut accounts: Vec<RosterEntry> = roster
        .accounts()
        .iter()
        .filter(|entry| entry.account_id != "bob")
        .cloned()
        .collect();
    let forgotten = Roster::new(Purpose::Group, std::mem::take(&mut accounts), Vec::new()).unwrap();
    let (device, group) = &mut chat.members[0];
    let out = group
        .forge(device, Some(forgotten), &[], &[[2; 16]])
        .unwrap();
    let (device, group) = &mut chat.members[2];
    assert_eq!(
        group.process(device, &out.commit),
        Err(MlsError::Refused(
            "an account left without staying a former"
        ))
    );
    let (device, group) = &mut chat.members[0];
    group.discard(device).unwrap();

    // A join number moved: Carol would become the one who joined first.
    let mut moved: Vec<RosterEntry> = roster.accounts().to_vec();
    for entry in &mut moved {
        if entry.account_id == "carol" {
            entry.joined = 1;
        } else if entry.account_id == "alice" {
            entry.joined = 3;
        }
    }
    let moved = Roster::new(Purpose::Group, moved, Vec::new()).unwrap();
    let (device, group) = &mut chat.members[0];
    let out = group.forge(device, Some(moved), &[], &[]).unwrap();
    let (device, group) = &mut chat.members[1];
    assert!(matches!(
        group.process(device, &out.commit),
        Err(MlsError::Refused(_))
    ));
    let (device, group) = &mut chat.members[0];
    group.discard(device).unwrap();

    // A member adding someone.
    let dave = Person::new("dave");
    let dave_phone = dave.device(&chat.server, 5);
    let package = dave_phone.key_package(false).unwrap();
    let wider = roster.changed([dave.entry()], &[]).unwrap();
    let (device, group) = &mut chat.members[1];
    let out = group.forge(device, Some(wider), &[package], &[]).unwrap();
    let (device, group) = &mut chat.members[0];
    assert_eq!(
        group.process(device, &out.commit),
        Err(MlsError::Refused("a member added or changed an account"))
    );
}

#[test]
fn a_group_chat_never_becomes_another_kind_of_group() {
    let (alice, bob) = (Person::new("alice"), Person::new("bob"));
    let mut chat = Chat::new(&alice, &bob);
    let roster = chat.members[0].1.roster().unwrap();
    let folder = Roster::new(
        Purpose::Folder,
        roster
            .accounts()
            .iter()
            .map(|entry| {
                RosterEntry::new(entry.account_id.clone(), 1, entry.account_key, entry.role)
            })
            .collect(),
        Vec::new(),
    )
    .unwrap();
    let (device, group) = &mut chat.members[0];
    let out = group.forge(device, Some(folder), &[], &[]).unwrap();
    let (device, group) = &mut chat.members[1];
    assert_eq!(
        group.process(device, &out.commit),
        Err(MlsError::Refused("a group's purpose changed"))
    );
}

#[test]
fn whoever_the_server_took_out_becomes_a_former_with_the_next_commit() {
    let (alice, bob, carol) = (
        Person::new("alice"),
        Person::new("bob"),
        Person::new("carol"),
    );
    let mut chat = Chat::new(&alice, &bob);
    let carol_phone = carol.device(&chat.server, 3);
    chat.add(0, &carol, carol_phone);
    let (_, from_carol) = chat.seal(2, b"c1", b"carol was here");
    // The owner took Carol out of the chat; the server proposes removing her phone.
    let leaf = chat.members[0].1.leaf_index(&[3; 16]).unwrap().unwrap();
    let proposal = chat.server.propose_remove(&chat.members[0].1, leaf);
    for (device, group) in &mut chat.members {
        group.process(device, &proposal).unwrap();
    }
    // Bob, a member, commits it and drops her, as the chat's member list tells his app; a name the server gave of
    // someone whose devices stay is left alone.
    let (device, group) = &mut chat.members[1];
    let out = group
        .commit_pending_dropping(device, &["carol", "alice"])
        .unwrap();
    chat.deliver(1, &out);
    let roster = chat.members[0].1.roster().unwrap();
    assert!(roster.get("carol").is_none());
    assert!(roster.get("alice").is_some());
    assert_eq!(roster.formers()[0].account_id, "carol");
    assert_eq!(
        chat.open(0, b"c1", "carol", &from_carol).unwrap(),
        b"carol was here"
    );
}

#[test]
fn a_group_chat_s_profile_is_a_record_of_its_own_resealed_for_whoever_joins() {
    let (alice, bob, carol) = (
        Person::new("alice"),
        Person::new("bob"),
        Person::new("carol"),
    );
    let mut chat = Chat::new(&alice, &bob);
    let seal = |chat: &Chat, at: usize| {
        let (device, group) = &chat.members[at];
        group
            .seal_record(device, RecordKind::Profile, CHAT, &[7; 16], b"Druzya")
            .unwrap()
            .1
    };
    let open = |chat: &Chat, at: usize, block: &[u8]| {
        let (device, group) = &chat.members[at];
        group
            .open_record(
                device,
                RecordKind::Profile,
                CHAT,
                &[7; 16],
                "alice",
                0,
                block,
            )
            .map(|opened| opened.content)
    };
    let before = seal(&chat, 0);
    assert_eq!(open(&chat, 1, &before).unwrap(), b"Druzya");
    // Bound to its kind: the same bytes are no message.
    let (device, group) = &chat.members[1];
    assert!(
        group
            .open_record(
                device,
                RecordKind::Message,
                CHAT,
                &[7; 16],
                "alice",
                0,
                &before
            )
            .is_err()
    );
    // Carol cannot read the profile sealed before her; the one sealed again after her join she reads.
    let carol_phone = carol.device(&chat.server, 3);
    chat.add(0, &carol, carol_phone);
    assert_eq!(
        open(&chat, 2, &before),
        Err(MlsError::Mismatch("ring version"))
    );
    let again = seal(&chat, 0);
    assert_eq!(open(&chat, 2, &again).unwrap(), b"Druzya");
}

#[test]
fn only_a_group_chat_has_a_profile() {
    let server = Server::new();
    let alice = Person::new("alice");
    let phone = alice.device(&server, 1);
    let mut me = alice.entry();
    me.role = Role::Owner;
    let (own, _) = Group::create_own(&phone, b"own", me).unwrap();
    assert_eq!(
        own.seal_record(&phone, RecordKind::Profile, CHAT, &[7; 16], b"x"),
        Err(MlsError::Invalid("a record this group does not hold"))
    );
}

#[test]
fn a_newcomer_takes_no_tree_but_the_one_its_welcome_names() {
    let (alice, bob, carol) = (
        Person::new("alice"),
        Person::new("bob"),
        Person::new("carol"),
    );
    let mut chat = Chat::new(&alice, &bob);
    // The server hands Carol the tree of an epoch before her welcome's: the tree hash does not match.
    let stale = chat.members[0].1.ratchet_tree().unwrap();
    let carol_phone = carol.device(&chat.server, 3);
    let package = carol_phone.key_package(false).unwrap();
    let (author, group) = &mut chat.members[0];
    let out = group
        .add_people(author, vec![carol.entry()], &[package])
        .unwrap();
    chat.deliver(0, &out);
    let welcome = out.welcome.as_ref().unwrap();
    assert!(
        Group::join_welcome_with_tree(&carol_phone, welcome, out.ring.as_deref(), Some(&stale))
            .is_err()
    );
    let tree = chat.members[0].1.ratchet_tree().unwrap();
    Group::join_welcome_with_tree(&carol_phone, welcome, out.ring.as_deref(), Some(&tree)).unwrap();
}

#[test]
fn every_member_learns_what_a_commit_changed_and_whose_it_was() {
    let (alice, bob, carol) = (
        Person::new("alice"),
        Person::new("bob"),
        Person::new("carol"),
    );
    let mut chat = Chat::new(&alice, &bob);
    let change = |chat: &Chat, i: usize| chat.members[i].1.last_change();
    // Alice brings Carol in: her own device and the others say the same.
    let carol_phone = carol.device(&chat.server, 3);
    chat.add(0, &carol, carol_phone);
    let joined = RosterChange {
        author: Some("alice".into()),
        joined: vec!["carol".into()],
        ..RosterChange::default()
    };
    assert_eq!(change(&chat, 0), Some(joined.clone()));
    assert_eq!(change(&chat, 1), Some(joined));
    // Bob becomes an admin by Alice's commit.
    let (device, group) = &mut chat.members[0];
    let out = group.set_role(device, "bob", Role::Admin).unwrap();
    chat.deliver(0, &out);
    let promoted = RosterChange {
        author: Some("alice".into()),
        roles: vec![("bob".into(), Role::Admin)],
        ..RosterChange::default()
    };
    assert_eq!(change(&chat, 2), Some(promoted));
    // Carol leaves; Bob's commit takes her proposal: she left, and it was his commit.
    let (device, group) = &mut chat.members[2];
    let proposals = group.leave(device).unwrap();
    for i in [0, 1] {
        let (device, group) = &mut chat.members[i];
        group.process(device, &proposals[0]).unwrap();
    }
    let (device, group) = &mut chat.members[1];
    let out = group.commit_pending(device).unwrap();
    chat.deliver(1, &out);
    let left = RosterChange {
        author: Some("bob".into()),
        left: vec!["carol".into()],
        ..RosterChange::default()
    };
    assert_eq!(change(&chat, 0), Some(left));
    // A new version of the keys changes nobody.
    let (device, group) = &mut chat.members[0];
    let out = group.rotate(device).unwrap();
    chat.deliver(0, &out);
    assert_eq!(change(&chat, 1), None);
}

#[test]
fn an_owner_leaving_for_good_is_dropped_though_the_server_proposed_the_same() {
    let (mut chat, _people) = chat_of_three();
    let (device, group) = &mut chat.members[0];
    let proposals = group.leave_for_good(device).unwrap();
    // The server takes her out of the chat as well and proposes removing the same device.
    let leaf = chat.members[1].1.leaf_index(&[1; 16]).unwrap().unwrap();
    let from_server = chat.server.propose_remove(&chat.members[1].1, leaf);
    for i in [1, 2] {
        let (device, group) = &mut chat.members[i];
        for proposal in &proposals {
            group.process(device, proposal).unwrap();
        }
        group.process(device, &from_server).unwrap();
    }
    let (device, group) = &mut chat.members[2];
    let out = group.commit_pending_dropping(device, &["alice"]).unwrap();
    chat.deliver_except(2, &out, &[0]);
    let roster = chat.members[1].1.roster().unwrap();
    assert!(roster.get("alice").is_none());
    let (device, group) = &mut chat.members[1];
    assert!(group.may_claim_admin(device).unwrap());
}

#[test]
fn whoever_was_taken_out_comes_back_on_the_same_device() {
    let (mut chat, people) = chat_of_three();
    // Carol is taken out: the server proposes removing her phone and Bob's commit takes it.
    let leaf = chat.members[1].1.leaf_index(&[3; 16]).unwrap().unwrap();
    let proposal = chat.server.propose_remove(&chat.members[1].1, leaf);
    for (device, group) in &mut chat.members {
        group.process(device, &proposal).unwrap();
    }
    let (device, group) = &mut chat.members[1];
    let out = group.commit_pending_dropping(device, &["carol"]).unwrap();
    chat.deliver(1, &out);
    // Her phone learns it is out, as the apps' engines do, and forgets the group.
    let (carol_phone, mut carol_group) = chat.members.remove(2);
    assert!(!carol_group.is_active());
    assert!(chat.members[0].1.is_active());
    assert!(
        carol_group
            .devices()
            .unwrap()
            .iter()
            .all(|(_, id)| *id != [3; 16])
    );
    carol_group.delete(&carol_phone).unwrap();
    chat.gone.clear();
    // Alice brings her back with the same phone: a welcome to the same group id.
    chat.add(0, &people[2], carol_phone);
    let (_, sealed) = chat.seal(0, b"a9", b"welcome back");
    assert_eq!(
        chat.open(2, b"a9", "alice", &sealed).unwrap(),
        b"welcome back"
    );
}

#[test]
fn stashed_proposals_survive_restart_and_discard() {
    let (mut chat, _people) = chat_of_three();
    let (device, group) = &mut chat.members[0];
    let proposals = group.leave_for_good(device).unwrap();
    let leaf = chat.members[1].1.leaf_index(&[1; 16]).unwrap().unwrap();
    let from_server = chat.server.propose_remove(&chat.members[1].1, leaf);
    // Bob gets both Alice's leave and the server's duplicate remove; Carol gets only the server's remove.
    {
        let (bob_dev, bob_grp) = &mut chat.members[1];
        for proposal in &proposals {
            bob_grp.process(bob_dev, proposal).unwrap();
        }
        bob_grp.process(bob_dev, &from_server).unwrap();
        // Bob builds a commit that stashes the duplicate server proposal.
        let _bob_out = bob_grp.commit_pending_dropping(bob_dev, &["alice"]).unwrap();
        // Simulate a restart: reload Bob's group from SQLite, then discard his losing commit.
        let mut reloaded = Group::load(bob_dev, GROUP).unwrap();
        reloaded.discard(bob_dev).unwrap();
        *bob_grp = reloaded;
    }
    // Carol wins the commit race referencing the server's proposal alone; Bob must still have it.
    let carol_out = {
        let (carol_dev, carol_grp) = &mut chat.members[2];
        carol_grp.process(carol_dev, &from_server).unwrap();
        let out = carol_grp.commit_pending(carol_dev).unwrap();
        carol_grp.confirm(carol_dev).unwrap();
        out
    };
    let (bob_dev, bob_grp) = &mut chat.members[1];
    assert!(bob_grp.process(bob_dev, &carol_out.commit).is_ok());
}

#[test]
fn restored_pre_join_peer_keys_survive_install_ring() {
    let (mut chat, people) = chat_of_three();
    let bob = &people[1];
    let bob_addr = zeyt_keys::copy::CopyAddress::issue(&bob.account, "bob", 1).unwrap();
    let bob_secret = zeyt_keys::copy::CopySecret::of(&bob.account, "bob", 1).unwrap();

    // Version 2 (from Bob's join) sealed by Alice (so `own == false` for Bob).
    let (_, old_msg) = chat.seal(0, b"before-dave", b"earlier history");
    let mut copies: Vec<Vec<u8>> = chat.members[0]
        .1
        .key_copies(&chat.members[0].0, std::slice::from_ref(&bob_addr), 0)
        .unwrap()
        .into_iter()
        .map(|c| c.sealed)
        .collect();

    // Dave joins later: advances `join_epoch` and makes a newer version.
    let dave = Person::new("dave");
    let dave_phone = dave.device(&chat.server, 4);
    chat.add(0, &dave, dave_phone);
    copies.extend(
        chat.members[0]
            .1
            .key_copies(&chat.members[0].0, std::slice::from_ref(&bob_addr), 0)
            .unwrap()
            .into_iter()
            .map(|c| c.sealed),
    );
    let newest = chat.members[0].1.ring_version();

    // Bob's second device joins externally after Dave, restores from Alice's copies, then receives install_ring.
    let bob_mac = bob.device(&chat.server, 22);
    let info = chat.members[0].1.group_info(&chat.members[0].0).unwrap();
    let tree = chat.members[0].1.ratchet_tree().unwrap();
    let (mut mac_group, join_out) =
        Group::join_external_with_tree(&bob_mac, &info, Some(&tree)).unwrap();
    for (dev, grp) in &mut chat.members {
        grp.process(dev, &join_out.commit).unwrap();
    }
    mac_group.sent(&bob_mac).unwrap();
    let restored = mac_group
        .restore_ring(&bob_mac, &bob_secret, &copies, newest)
        .unwrap();
    assert!(restored.whole);
    // Alice sends the current epoch's ring part (only versions since Dave's join_epoch).
    let sealed_part = chat.members[0].1.seal_ring(&chat.members[0].0).unwrap();
    mac_group.install_ring(&bob_mac, &sealed_part).unwrap();
    // Historical pre-join messages vouched by Alice must still open.
    let opened = mac_group
        .open_record(&bob_mac, RecordKind::Message, CHAT, b"before-dave", "alice", 10, &old_msg)
        .unwrap();
    assert_eq!(opened.content, b"earlier history");
}

#[test]
fn an_agent_cannot_seal_group_profile_or_manage_membership() {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(100);
    let (mut chat, people) = chat_of_three();
    let alice = &people[0];
    let dir = std::env::temp_dir().join(format!("zeyt-group-chats-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("agent-{}.db", NEXT.fetch_add(1, Ordering::Relaxed)));
    let signer = DeviceSigner::generate().unwrap();
    let cert = DeviceCert::issue(
        &alice.account,
        DeviceCertFields {
            account_id: "alice".to_owned(),
            account_key_version: 1,
            device_id: [9; 16],
            signature_key: signer.public_key(),
            kind: DeviceKind::Agent(zeyt_keys::AgentMode::Local),
            created_at: 0,
        },
    )
    .unwrap();
    let agent = Device::create(&path, &[0x5a; 32], signer, cert.to_bytes(), &chat.server.key()).unwrap();
    let out = {
        let (dev, grp) = &mut chat.members[0];
        grp.admit_agents(dev, &[[9; 16]]).unwrap()
    };
    chat.deliver(0, &out);
    let kp = agent.key_package(false).unwrap();
    let out = {
        let (dev, grp) = &mut chat.members[0];
        grp.add_devices(dev, &[kp]).unwrap()
    };
    chat.deliver(0, &out);
    let tree = chat.members[0].1.ratchet_tree().unwrap();
    let mut agent_group = Group::join_welcome_with_tree(
        &agent,
        out.welcome.as_ref().unwrap(),
        out.ring.as_deref(),
        Some(&tree),
    )
    .unwrap();

    // Agent cannot seal a group profile or perform membership changes.
    assert!(matches!(
        agent_group.seal_record(&agent, RecordKind::Profile, CHAT, b"p1", b"spoofed"),
        Err(MlsError::Refused(_))
    ));
    assert!(matches!(
        agent_group.remove_people(&agent, &["bob"]),
        Err(MlsError::Refused(_))
    ));
    assert!(matches!(
        agent_group.set_role(&agent, "bob", Role::Admin),
        Err(MlsError::Refused(_))
    ));
    assert!(matches!(
        agent_group.leave(&agent),
        Err(MlsError::Refused(_))
    ));
}

/// A key package as `accounts` reads it: what its leaf lists, checked as any service checks it.
fn listed(package: &[u8]) -> Vec<u16> {
    use openmls::prelude::{tls_codec::Deserialize as _, *};
    let MlsMessageBodyIn::KeyPackage(package) = MlsMessageIn::tls_deserialize_exact(package)
        .unwrap()
        .extract()
    else {
        panic!("a key package");
    };
    let package = package
        .validate(
            openmls_rust_crypto::OpenMlsRustCrypto::default().crypto(),
            ProtocolVersion::Mls10,
        )
        .unwrap();
    zeyt_mls_rules::policy::listed_extensions(package.leaf_node())
}

/// What `accounts` tells of a key package (`mls_rules::required_extensions` among what its leaf lists) is what MLS does
/// with it: one of a build before group chats enters a personal chat and no group chat. The refusal leaves the group
/// as it was, so the app goes on without that person.
#[test]
fn a_package_of_a_build_before_group_chats_fits_none_and_leaves_the_group_whole() {
    let fits = |package: &[u8], purpose| {
        let listed = listed(package);
        zeyt_mls_rules::required_extensions(purpose)
            .iter()
            .all(|one| listed.contains(one))
    };
    let (alice, bob, carol) = (
        Person::new("alice"),
        Person::new("bob"),
        Person::new("carol"),
    );
    let mut chat = Chat::new(&alice, &bob);
    let phone = carol.device(&chat.server, 3);
    let earlier = phone.key_package_before_groups().unwrap();
    assert!(fits(&earlier, Purpose::Conversation) && !fits(&earlier, Purpose::Group));
    for last_resort in [false, true] {
        let now = phone.key_package(last_resort).unwrap();
        assert!(fits(&now, Purpose::Conversation) && fits(&now, Purpose::Group));
    }

    let epoch = chat.members[0].1.epoch();
    let (author, group) = &mut chat.members[0];
    let refused = group.add_people(author, vec![carol.entry()], &[earlier]);
    assert!(refused.is_err(), "MLS takes no such leaf into a group chat");
    assert_eq!(group.epoch(), epoch);
    assert_eq!(group.roster().unwrap().accounts().len(), 2);

    // The same phone, updated, comes in at once.
    chat.add(0, &carol, phone);
    assert_eq!(chat.members[0].1.roster().unwrap().accounts().len(), 3);
}

#[test]
fn whoever_lost_their_key_comes_back_with_a_new_one_as_someone_new() {
    let (mut chat, [_, bob, _]) = chat_of_three();
    let (device, group) = &mut chat.members[0];
    let out = group.set_role(device, "bob", Role::Admin).unwrap();
    chat.deliver(0, &out);
    let (_, his) = chat.seal(1, b"m1", b"from the old phone");
    let (_, before) = chat.seal(0, b"m2", b"before he came back");
    let joined = |group: &Group| group.roster().unwrap().get("bob").unwrap().joined;
    let was = joined(&chat.members[0].1);

    // One commit: the old phone goes, the new one comes.
    let bob = bob.with_new_key();
    let phone = bob.device(&chat.server, 9);
    chat.add(0, &bob, phone);
    assert_eq!(chat.gone, [1], "the device of the earlier key is out");
    for at in [0, 2, 3] {
        let group = &chat.members[at].1;
        let roster = group.roster().unwrap();
        let entry = roster.get("bob").unwrap();
        assert_eq!((entry.role, entry.account_key_version), (Role::Member, 2));
        assert_eq!(entry.account_key, bob.account.public());
        assert!(entry.joined > was);
        assert_eq!(group.devices().unwrap().len(), 3);
    }

    // The new phone reads what comes after it, and nothing from before.
    let (_, after) = chat.seal(2, b"m3", b"welcome back");
    assert_eq!(
        chat.open(3, b"m3", "carol", &after).unwrap(),
        b"welcome back"
    );
    assert_eq!(
        chat.open(3, b"m2", "alice", &before),
        Err(MlsError::Mismatch("ring version"))
    );
    // The others read him, and still verify what his old phone wrote.
    let (_, new) = chat.seal(3, b"m4", b"it is me");
    assert_eq!(chat.open(2, b"m4", "bob", &new).unwrap(), b"it is me");
    assert_eq!(
        chat.open(2, b"m1", "bob", &his).unwrap(),
        b"from the old phone"
    );
}

#[test]
fn a_new_key_comes_back_only_by_an_admin_and_never_as_the_owner() {
    let (mut chat, [alice, bob, _]) = chat_of_three();
    let back = bob.with_new_key();
    let package = back
        .device(&chat.server, 9)
        .key_package(false)
        .unwrap();
    let (carol, group) = &mut chat.members[2];
    assert!(matches!(
        group.add_people(carol, vec![back.entry()], std::slice::from_ref(&package)),
        Err(MlsError::Refused(_))
    ));
    // Nor by itself, with the group info the server hands out.
    let phone = back.device(&chat.server, 9);
    let info = chat.members[0].1.group_info(&chat.members[0].0).unwrap();
    let tree = chat.members[0].1.ratchet_tree().unwrap();
    assert!(Group::join_external_with_tree(&phone, &info, Some(&tree)).is_err());

    let (device, group) = &mut chat.members[0];
    let out = group.set_role(device, "bob", Role::Admin).unwrap();
    chat.deliver(0, &out);
    let owner = alice.with_new_key();
    let package = owner.device(&chat.server, 9).key_package(false).unwrap();
    let (device, group) = &mut chat.members[1];
    assert!(matches!(
        group.add_people(device, vec![owner.entry()], &[package]),
        Err(MlsError::Refused("the owner's key is not replaced"))
    ));
}

/// The clock of whoever reads the commit decides whether the package was good: a date near would leave out for good a
/// phone that was off for long.
#[test]
fn a_key_package_stays_good_for_whoever_reads_its_commit_years_later() {
    const YEAR: u64 = 365 * 24 * 60 * 60;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let server = Server::new();
    let phone = Person::new("alice").device(&server, 1);
    for last_resort in [false, true] {
        let bytes = phone.key_package(last_resort).unwrap();
        let MlsMessageBodyIn::KeyPackage(package) =
            MlsMessageIn::tls_deserialize_exact(bytes.as_slice()).unwrap().extract()
        else {
            panic!("not a key package");
        };
        let package = package
            .validate(
                OpenMlsRustCrypto::default().crypto(),
                ProtocolVersion::Mls10,
            )
            .unwrap();
        let lifetime = package.life_time();
        assert!(lifetime.not_after() > now + 9 * YEAR);
        assert!(lifetime.not_before() < now - 24 * 60 * 60);
    }
}

/// Every device in the chat refuses this commit, for this reason; whoever made it takes it back.
fn refused_by_all(chat: &mut Chat, by: usize, out: &Outgoing, why: &'static str) {
    for i in 0..chat.members.len() {
        if i == by || chat.gone.contains(&i) {
            continue;
        }
        let (device, group) = &mut chat.members[i];
        assert_eq!(
            group.process(device, &out.commit),
            Err(MlsError::Refused(why)),
            "device {i}"
        );
    }
    let (device, group) = &mut chat.members[by];
    group.discard(device).unwrap();
}

const AGAINST_THE_RULES: &str = "an owner's replacement begun against the rules";

#[test]
fn an_owner_with_no_device_left_is_replaced_in_two_commits_everyone_sees() {
    let mut chat = chat_whose_owner_the_server_took_out();
    // No admin in the roster: Bob joined first of those with a device, Carol did not.
    let (device, group) = &chat.members[2];
    assert!(!group.may_begin_succession(device).unwrap());
    let (device, group) = &mut chat.members[1];
    assert!(group.finish_succession(device).is_err());
    assert!(group.may_begin_succession(device).unwrap());
    let out = group.begin_succession(device).unwrap();
    chat.deliver(1, &out);

    // Carol sees who takes over; nobody's role changed, and Bob adds nobody yet.
    let (device, group) = &chat.members[2];
    let roster = group.roster().unwrap();
    let under_way = roster.succession().unwrap();
    assert_eq!(under_way.successor, "bob");
    assert_eq!(under_way.epoch, group.epoch());
    let change = group.last_change().unwrap();
    assert_eq!(change.author.as_deref(), Some("bob"));
    assert_eq!(change.succession_begun.as_deref(), Some("bob"));
    assert_eq!(change.succession_off, None);
    assert_eq!(roster.get("alice").unwrap().role, Role::Owner);
    assert_eq!(roster.get("bob").unwrap().role, Role::Member);
    assert_eq!(Roster::parse(&roster.to_bytes()).unwrap(), roster);
    assert!(!group.may_begin_succession(device).unwrap());
    // It is not Carol's to call off, and it survives the commits that have nothing to do with it.
    let (device, group) = &mut chat.members[2];
    assert!(group.cancel_succession(device).is_err());
    let out = group.rotate(device).unwrap();
    chat.deliver(2, &out);
    let (_, sealed) = chat.seal(2, b"m1", b"meanwhile");
    assert_eq!(chat.open(1, b"m1", "carol", &sealed).unwrap(), b"meanwhile");

    let (device, group) = &mut chat.members[1];
    let out = group.finish_succession(device).unwrap();
    chat.deliver(1, &out);
    let change = chat.members[2].1.last_change().unwrap();
    assert_eq!((change.succession_begun, change.succession_off), (None, None));
    let roster = chat.members[2].1.roster().unwrap();
    assert_eq!(roster.get("bob").unwrap().role, Role::Owner);
    assert_eq!(roster.get("alice").unwrap().role, Role::Member);
    assert!(roster.succession().is_none());
}

#[test]
fn an_owner_who_comes_back_keeps_the_group() {
    let (mut chat, people) = chat_whose_owner_lost_every_device();
    let (device, group) = &mut chat.members[1];
    let out = group.begin_succession(device).unwrap();
    chat.deliver(1, &out);
    // Alice has her key again, by her recovery code: a new phone of hers enters by itself.
    let phone = people[0].device(&chat.server, 9);
    let tree = chat.members[1].1.ratchet_tree().unwrap();
    let (group, join) =
        Group::join_external_with_tree(&phone, &out.group_info, Some(&tree)).unwrap();
    for i in [1, 2] {
        let (device, group) = &mut chat.members[i];
        group.process(device, &join.commit).unwrap();
    }
    chat.members.push((phone, group));

    // Bob's device does not end it, and neither does his changed app.
    let (device, group) = &mut chat.members[1];
    assert!(group.finish_succession(device).is_err());
    let taken = group.roster().unwrap().succeeded().unwrap();
    let out = group.forge(device, Some(taken), &[], &[]).unwrap();
    refused_by_all(
        &mut chat,
        1,
        &out,
        "an owner with a device was replaced",
    );
    // Alice's phone calls it off, once it has the group's keys.
    let (device, group) = &chat.members[1];
    let ring = group.seal_ring(device).unwrap();
    let (device, group) = &mut chat.members[3];
    group.install_ring(device, &ring).unwrap();
    let out = group.cancel_succession(device).unwrap();
    chat.deliver(3, &out);
    let roster = chat.members[2].1.roster().unwrap();
    assert!(roster.succession().is_none());
    assert_eq!(roster.get("alice").unwrap().role, Role::Owner);
}

#[test]
fn an_owner_with_a_device_is_not_replaced() {
    let (mut chat, _people) = chat_of_three();
    let (device, group) = &mut chat.members[0];
    let out = group.set_role(device, "bob", Role::Admin).unwrap();
    chat.deliver(0, &out);
    let (device, group) = &mut chat.members[1];
    assert!(!group.may_begin_succession(device).unwrap());
    assert!(group.begin_succession(device).is_err());
    // Bob's changed app begins it anyway.
    let roster = group.roster().unwrap();
    let begun = |successor: &str, epoch| {
        roster
            .with_succession(Some(zeyt_mls::Succession {
                successor: successor.to_owned(),
                epoch,
            }))
            .unwrap()
    };
    let next = group.epoch() + 1;
    let out = group.forge(device, Some(begun("bob", next)), &[], &[]).unwrap();
    refused_by_all(&mut chat, 1, &out, AGAINST_THE_RULES);
}

#[test]
fn changed_clients_cannot_hurry_or_hide_an_owners_replacement() {
    let mut chat = chat_whose_owner_the_server_took_out();
    let roster = chat.members[1].1.roster().unwrap();
    let begun = |successor: &str, epoch| {
        roster
            .with_succession(Some(zeyt_mls::Succession {
                successor: successor.to_owned(),
                epoch,
            }))
            .unwrap()
    };
    let epoch = chat.members[1].1.epoch();
    // Without the first commit; in one commit with it; for another; dated back; by who did not join first.
    let taken = begun("bob", epoch + 1).succeeded().unwrap();
    let with_more = begun("bob", epoch + 1)
        .with_role("bob", Role::Admin)
        .unwrap();
    let cases: [(usize, Roster, &str); 5] = [
        (1, taken, "a member made themselves an owner"),
        (1, with_more, "a member made themselves an admin"),
        (1, begun("carol", epoch + 1), AGAINST_THE_RULES),
        (1, begun("bob", epoch), AGAINST_THE_RULES),
        (2, begun("carol", epoch + 1), AGAINST_THE_RULES),
    ];
    for (by, forged, why) in cases {
        let (device, group) = &mut chat.members[by];
        let out = group.forge(device, Some(forged), &[], &[]).unwrap();
        refused_by_all(&mut chat, by, &out, why);
    }
    // Under way, Carol neither ends it for Bob nor calls it off nor takes it over.
    let (device, group) = &mut chat.members[1];
    let out = group.begin_succession(device).unwrap();
    chat.deliver(1, &out);
    let roster = chat.members[2].1.roster().unwrap();
    let off = roster.with_succession(None).unwrap();
    let hers = roster
        .with_succession(Some(zeyt_mls::Succession {
            successor: "carol".into(),
            epoch: epoch + 2,
        }))
        .unwrap();
    for (forged, why) in [
        (off, "a member called off the owner's replacement"),
        (hers, AGAINST_THE_RULES),
    ] {
        let (device, group) = &mut chat.members[2];
        let out = group.forge(device, Some(forged), &[], &[]).unwrap();
        refused_by_all(&mut chat, 2, &out, why);
    }
    // Bob thinks better of it.
    let (device, group) = &mut chat.members[1];
    let out = group.cancel_succession(device).unwrap();
    chat.deliver(1, &out);
    let change = chat.members[2].1.last_change().unwrap();
    assert_eq!(change.succession_off.as_deref(), Some("bob"));
    assert!(chat.members[2].1.roster().unwrap().succession().is_none());
}

/// The accounts of the roster and of its formers, as the device at `at` has them.
fn people(chat: &Chat, at: usize) -> (Vec<String>, Vec<String>) {
    let roster = chat.members[at].1.roster().unwrap();
    let ids = |entries: &[RosterEntry]| entries.iter().map(|e| e.account_id.clone()).collect();
    (ids(roster.accounts()), ids(roster.formers()))
}

/// The server proposes removing a device, and everyone keeps the proposal.
fn proposed(chat: &mut Chat, device: u8) {
    let leaf = chat.members[0].1.leaf_index(&[device; 16]).unwrap().unwrap();
    let remove = chat.server.propose_remove(&chat.members[0].1, leaf);
    for (at, (device, group)) in chat.members.iter_mut().enumerate() {
        if !chat.gone.contains(&at) {
            group.process(device, &remove).unwrap();
        }
    }
}

/// Bob is removed from the chat, and the server's proposal goes with a commit that adds Dave: of an app that was not told, or
/// of an earlier build. The next commit, of any member, takes him out of the roster; then he can come back as someone new.
#[test]
fn a_removal_carried_by_another_commit_takes_the_person_out() {
    let (mut chat, [_, bob, _]) = chat_of_three();
    let was = chat.members[0].1.roster().unwrap().get("bob").unwrap().joined;
    let (_, his) = chat.seal(1, b"b1", b"bob was here");
    proposed(&mut chat, 2);
    let dave = Person::new("dave");
    let phone = dave.device(&chat.server, 4);
    chat.add(0, &dave, phone);
    assert_eq!(chat.gone, [1]);
    assert_eq!(people(&chat, 0).0, ["alice", "bob", "carol", "dave"]);
    let (_, without) = chat.seal(0, b"a1", b"while he was out");

    // Added as he stands there he would read that: refused before anything is sent.
    let phone = bob.device(&chat.server, 9);
    let package = phone.key_package(false).unwrap();
    let (device, group) = &mut chat.members[0];
    assert!(matches!(
        group.add_people(device, vec![bob.entry()], &[package]),
        Err(MlsError::Refused("someone already in the group is added"))
    ));

    // Carol, a member, commits it: nothing else is pending. Whoever has a device stays, whatever the server says.
    let (device, group) = &mut chat.members[2];
    assert!(!group.owes_commit(device).unwrap());
    assert_eq!(group.left_behind(&["bob", "dave", "nobody"]).unwrap(), ["bob"]);
    let out = group.commit_pending_dropping(device, &["bob", "dave"]).unwrap();
    chat.deliver(2, &out);
    for at in [0, 2, 3] {
        assert_eq!(
            people(&chat, at),
            (
                vec!["alice".into(), "carol".into(), "dave".into()],
                vec!["bob".into()]
            )
        );
        assert!(chat.members[at].1.left_behind(&["bob"]).unwrap().is_empty());
    }
    assert_eq!(chat.open(0, b"b1", "bob", &his).unwrap(), b"bob was here");

    chat.add(0, &bob, phone);
    let entry = chat.members[2].1.roster().unwrap().get("bob").unwrap().clone();
    assert!(entry.joined > was);
    let (_, after) = chat.seal(2, b"c1", b"welcome back");
    assert_eq!(chat.open(4, b"c1", "carol", &after).unwrap(), b"welcome back");
    assert!(chat.open(4, b"a1", "alice", &without).is_err());
}

/// Bob had signed out everywhere before he was removed: there is no device to propose removing.
#[test]
fn someone_with_no_device_left_is_taken_out_and_brought_back() {
    let (mut chat, [_, bob, _]) = chat_of_three();
    proposed(&mut chat, 2);
    let (device, group) = &mut chat.members[2];
    let out = group.commit_pending(device).unwrap();
    chat.deliver(2, &out);
    // Signed out is not removed: nobody told that he left the chat, and he stays.
    assert_eq!(people(&chat, 0).0, ["alice", "bob", "carol"]);

    let (device, group) = &mut chat.members[2];
    let out = group.commit_pending_dropping(device, &["bob"]).unwrap();
    chat.deliver(2, &out);
    assert_eq!(people(&chat, 0).0, ["alice", "carol"]);
    // With a new key by now, too.
    let bob = bob.with_new_key();
    let phone = bob.device(&chat.server, 9);
    chat.add(0, &bob, phone);
    assert_eq!(people(&chat, 2), (vec!["alice".into(), "bob".into(), "carol".into()], vec![]));
}

/// An admin taken out of the chat stands in the roster until an owner or admin takes them out of it by their own word: no
/// member does on the server's.
#[test]
fn an_admin_who_was_taken_out_is_dropped_only_by_the_owner_or_an_admin() {
    let (mut chat, [_, bob, _]) = chat_of_three();
    let (device, group) = &mut chat.members[0];
    let out = group.set_role(device, "bob", Role::Admin).unwrap();
    chat.deliver(0, &out);
    proposed(&mut chat, 2);
    let (device, group) = &mut chat.members[2];
    assert!(group.left_behind(&["bob", "alice"]).unwrap().is_empty());
    let out = group.commit_pending_dropping(device, &["bob"]).unwrap();
    chat.deliver(2, &out);
    assert_eq!(people(&chat, 0).0, ["alice", "bob", "carol"]);
    let (device, group) = &mut chat.members[2];
    assert!(matches!(
        group.remove_people(device, &["bob"]),
        Err(MlsError::Refused(_))
    ));

    let (device, group) = &mut chat.members[0];
    let out = group.remove_people(device, &["bob"]).unwrap();
    chat.deliver(0, &out);
    let phone = bob.device(&chat.server, 9);
    chat.add(0, &bob, phone);
    let roster = chat.members[2].1.roster().unwrap();
    assert_eq!(roster.get("bob").unwrap().role, Role::Member);
}
