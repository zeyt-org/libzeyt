// SPDX-License-Identifier: Apache-2.0
//! The copy of the content keys that the recovery code opens on virtual devices: what comes back
//! after every device is lost, and what the server, a revoked device or the other person cannot make of it.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::types::SignatureScheme;
use zeyt_keys::copy::{CopyAddress, CopySecret};
use zeyt_keys::recovery::{BackupContents, RecoveryCode, open_backup, seal_backup};
use zeyt_keys::{AccountSecret, AgentMode, DeviceCert, DeviceCertFields, DeviceKind, Revocation};
use zeyt_mls::{
    Device, DeviceSigner, Group, KeyCopy, MlsError, Outgoing, RecordKind, Restored, Role,
    RosterEntry, UnsentKind,
};

const CONVERSATION: i64 = 7_001;
const STORAGE_KEY: [u8; 32] = [0x5a; 32];
const RESTORED: MlsError = MlsError::State("a restored ring waits for a new version");

struct Person {
    id: &'static str,
    account: AccountSecret,
}

impl Person {
    fn new(id: &'static str) -> Self {
        Self {
            id,
            account: AccountSecret::generate().unwrap(),
        }
    }

    fn entry(&self, role: Role) -> RosterEntry {
        RosterEntry::new(self.id, 1, self.account.public(), role)
    }

    /// As the directory hands it out: bytes, checked when read.
    fn address(&self) -> CopyAddress {
        let address = CopyAddress::issue(&self.account, self.id, 1).unwrap();
        CopyAddress::parse(address.to_bytes()).unwrap()
    }

    fn secret(&self) -> CopySecret {
        CopySecret::of(&self.account, self.id, 1).unwrap()
    }

    /// Every device is lost; the recovery code gives back what its backup keeps, and nothing else.
    fn after_losing_everything(&self) -> Self {
        let code = RecoveryCode::generate().unwrap();
        let backup = seal_backup(
            &code,
            &BackupContents {
                account_id: self.id.to_owned(),
                account_key_version: 1,
                account: AccountSecret::from_seed(self.account.seed()).unwrap(),
                verified: Vec::new(),
            },
        )
        .unwrap();
        Self {
            id: self.id,
            account: open_backup(&code, &backup, self.id).unwrap().account,
        }
    }
}

/// A device and its view of one group.
struct Seat {
    path: PathBuf,
    device: Device,
    group: Group,
}

impl Seat {
    /// The app starts anew: only what is on disk is left.
    fn restarted(self) -> Self {
        let id = self.group.group_id().to_vec();
        drop((self.group, self.device));
        let device = Device::open(&self.path, &STORAGE_KEY).unwrap();
        let group = Group::load(&device, &id).unwrap();
        Self {
            path: self.path,
            device,
            group,
        }
    }

    fn say(&self, id: &str, text: &str) -> Result<Vec<u8>, MlsError> {
        self.group
            .seal_record(
                &self.device,
                RecordKind::Message,
                CONVERSATION,
                id.as_bytes(),
                text.as_bytes(),
            )
            .map(|(_, block)| block)
    }

    fn read(&self, id: &str, author: &str, block: &[u8]) -> Result<String, MlsError> {
        self.group
            .open_record(
                &self.device,
                RecordKind::Message,
                CONVERSATION,
                id.as_bytes(),
                author,
                1_000,
                block,
            )
            .map(|opened| String::from_utf8(opened.content).unwrap())
    }

    fn restore(&mut self, person: &Person, server: &Server) -> Restored {
        let copies = server.copies_of(person.id);
        self.group
            .restore_ring(&self.device, &person.secret(), &copies, server.newest)
            .unwrap()
    }
}

/// What the server keeps of one group: the newest group info, the number of the last version, every copy.
struct Server {
    key: SignatureKeyPair,
    group_info: Vec<u8>,
    newest: u32,
    copies: Vec<KeyCopy>,
}

impl Server {
    fn new() -> Self {
        Self {
            key: SignatureKeyPair::new(SignatureScheme::ED25519).unwrap(),
            group_info: Vec::new(),
            newest: 0,
            copies: Vec::new(),
        }
    }

    fn copies_of(&self, account: &str) -> Vec<Vec<u8>> {
        self.copies
            .iter()
            .filter(|copy| copy.account_id == account)
            .map(|copy| copy.sealed.clone())
            .collect()
    }

    fn device(&self, person: &Person, number: u8, kind: DeviceKind) -> (PathBuf, Device) {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!("zeyt-copy-tests-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{}.db", NEXT.fetch_add(1, Ordering::Relaxed)));
        let signer = DeviceSigner::generate().unwrap();
        let cert = DeviceCert::issue(
            &person.account,
            DeviceCertFields {
                account_id: person.id.to_owned(),
                account_key_version: 1,
                device_id: [number; 16],
                signature_key: signer.public_key(),
                kind,
                created_at: 0,
            },
        )
        .unwrap();
        let key = self.key.to_public_vec();
        let device = Device::create(&path, &STORAGE_KEY, signer, cert.to_bytes(), &key).unwrap();
        (path, device)
    }

    /// A new group with its first version, stored together with the copies of it.
    fn own_group(&mut self, person: &Person, number: u8) -> Seat {
        let (path, device) = self.device(person, number, DeviceKind::Full);
        let (group, out) = Group::create_own(&device, b"own", person.entry(Role::Owner)).unwrap();
        self.copies
            .extend(group.key_copies(&device, &[person.address()], 0).unwrap());
        self.keep(&out);
        Seat {
            path,
            device,
            group,
        }
    }

    /// Alice's phone (1) starts a chat with Bob's phone (2).
    fn chat(&mut self, alice: &Person, bob: &Person) -> (Seat, Seat) {
        let (path, device) = self.device(alice, 1, DeviceKind::Full);
        let (bob_path, bob_device) = self.device(bob, 2, DeviceKind::Full);
        let (mut group, _) = Group::create_conversation(
            &device,
            b"chat",
            alice.entry(Role::Member),
            bob.entry(Role::Member),
        )
        .unwrap();
        let everyone = [alice.address(), bob.address()];
        self.copies
            .extend(group.key_copies(&device, &everyone, 0).unwrap());
        let out = group
            .add_devices(&device, &[bob_device.key_package(false).unwrap()])
            .unwrap();
        group.confirm(&device).unwrap();
        self.keep(&out);
        let bob_group = Group::join_welcome(
            &bob_device,
            out.welcome.as_ref().unwrap(),
            out.ring.as_deref(),
        )
        .unwrap();
        let alice = Seat {
            path,
            device,
            group,
        };
        let bob = Seat {
            path: bob_path,
            device: bob_device,
            group: bob_group,
        };
        (alice, bob)
    }

    fn keep(&mut self, out: &Outgoing) {
        self.group_info.clone_from(&out.group_info);
        if let Some(ring) = &out.ring {
            // As the server reads it: from the ring's header, in the clear.
            self.newest = self
                .newest
                .max(u32::from_be_bytes(ring[9..13].try_into().unwrap()));
        }
    }

    /// A new version made by `author`, stored with its copies for `people` in one step, before it is used.
    fn rotate(&mut self, author: &mut Seat, people: &[&Person]) -> Outgoing {
        let before = author.group.ring_version();
        let out = author.group.rotate(&author.device).unwrap();
        self.accept(author, people, before, &out);
        out
    }

    fn accept(&mut self, author: &mut Seat, people: &[&Person], before: u32, out: &Outgoing) {
        let addresses: Vec<_> = people.iter().map(|person| person.address()).collect();
        let copies = author
            .group
            .key_copies(&author.device, &addresses, before)
            .unwrap();
        assert_eq!(copies.len(), people.len());
        self.copies.extend(copies);
        self.keep(out);
        author.group.confirm(&author.device).unwrap();
    }

    /// A new device of `person` that joins by itself. It has no ring.
    fn join(&mut self, person: &Person, number: u8) -> (Seat, Vec<u8>) {
        let (path, device) = self.device(person, number, DeviceKind::Full);
        let (group, out) = Group::join_external(&device, &self.group_info).unwrap();
        self.keep(&out);
        let seat = Seat {
            path,
            device,
            group,
        };
        (seat, out.commit)
    }
}

fn follow(seat: &mut Seat, out: &Outgoing) {
    seat.group.process(&seat.device, &out.commit).unwrap();
    seat.group
        .install_ring(&seat.device, out.ring.as_deref().unwrap())
        .unwrap();
}

/// The gap this closes: the only device is lost, and the code brings the notes back, twice.
#[test]
fn the_recovery_code_brings_the_notes_back() {
    let mut server = Server::new();
    let me = Person::new("me");
    let mut phone = server.own_group(&me, 1);
    let first = phone.say("n1", "первая").unwrap();
    server.rotate(&mut phone, &[&me]);
    let second = phone.say("n2", "вторая").unwrap();
    drop(phone);

    let me = me.after_losing_everything();
    let (mut phone, _) = server.join(&me, 2);
    assert_eq!(
        phone.read("n1", "me", &first),
        Err(MlsError::State("no ring yet"))
    );
    assert_eq!(
        phone.restore(&me, &server),
        Restored {
            whole: true,
            versions: vec![1, 2],
            missing: Vec::new(),
            conflicting: Vec::new(),
            refused: 0,
            later: 0,
        }
    );
    assert_eq!(phone.read("n1", "me", &first).unwrap(), "первая");
    assert_eq!(phone.read("n2", "me", &second).unwrap(), "вторая");

    // Restored keys only open, after a restart too: nothing written, handed on, vouched for or kept for notifications.
    let mut phone = phone.restarted();
    assert_eq!(phone.read("n2", "me", &second).unwrap(), "вторая");
    assert_eq!(phone.say("n3", "x"), Err(RESTORED));
    assert_eq!(phone.group.seal_ring(&phone.device), Err(RESTORED));
    assert_eq!(
        phone.group.key_copies(&phone.device, &[me.address()], 0),
        Err(RESTORED)
    );
    assert!(phone.group.notice_keys().unwrap().is_empty());

    // A new version, kept like any other, and the notes go on.
    server.rotate(&mut phone, &[&me]);
    let phone = phone.restarted();
    let third = phone.say("n3", "третья").unwrap();
    // Of the versions it only restored it cannot tell which a lost device knows: the one it made is kept alone.
    let kept = phone.group.notice_keys().unwrap();
    assert_eq!(
        kept.iter().map(|(version, _)| *version).collect::<Vec<_>>(),
        [3]
    );
    drop(phone);

    let me = me.after_losing_everything();
    let (mut phone, _) = server.join(&me, 3);
    assert_eq!(phone.restore(&me, &server).versions, [1, 2, 3]);
    for (id, text, block) in [
        ("n1", "первая", &first),
        ("n2", "вторая", &second),
        ("n3", "третья", &third),
    ] {
        assert_eq!(phone.read(id, "me", block).unwrap(), text);
    }
}

#[test]
fn both_people_lose_every_device_and_the_chat_comes_back() {
    let mut server = Server::new();
    let (alice, bob) = (Person::new("alice"), Person::new("bob"));
    let (mut alice_phone, bob_phone) = server.chat(&alice, &bob);
    let hello = alice_phone.say("m1", "привет").unwrap();
    let reply = bob_phone.say("m2", "и тебе").unwrap();

    // Bob is away: he never takes the version Alice makes, and loses his phone. Alice kept it for him.
    server.rotate(&mut alice_phone, &[&alice, &bob]);
    let unseen = alice_phone.say("m3", "пока тебя не было").unwrap();
    drop((alice_phone, bob_phone));

    let bob = bob.after_losing_everything();
    let (mut bob_phone, _) = server.join(&bob, 4);
    assert!(bob_phone.restore(&bob, &server).whole);
    assert_eq!(bob_phone.read("m1", "alice", &hello).unwrap(), "привет");
    assert_eq!(bob_phone.read("m2", "bob", &reply).unwrap(), "и тебе");
    assert_eq!(
        bob_phone.read("m3", "alice", &unseen).unwrap(),
        "пока тебя не было"
    );
    let out = server.rotate(&mut bob_phone, &[&alice, &bob]);
    assert!(out.ring.is_some());
    let back = bob_phone.say("m4", "я вернулся").unwrap();
    drop(bob_phone);

    // Alice comes back with no device of anyone there to hand her the ring.
    let alice = alice.after_losing_everything();
    let (mut alice_phone, _) = server.join(&alice, 5);
    assert_eq!(alice_phone.restore(&alice, &server).versions, [1, 2, 3]);
    assert_eq!(
        alice_phone.read("m3", "alice", &unseen).unwrap(),
        "пока тебя не было"
    );
    assert_eq!(alice_phone.read("m4", "bob", &back).unwrap(), "я вернулся");
}

#[test]
fn a_restored_device_and_the_other_person_go_on_together() {
    let mut server = Server::new();
    let (alice, bob) = (Person::new("alice"), Person::new("bob"));
    let (mut alice_phone, _) = server.chat(&alice, &bob);

    let bob = bob.after_losing_everything();
    let (mut bob_phone, join) = server.join(&bob, 4);
    alice_phone
        .group
        .process(&alice_phone.device, &join)
        .unwrap();
    assert!(bob_phone.restore(&bob, &server).whole);

    // Bob's new version reaches Alice as any other.
    let out = server.rotate(&mut bob_phone, &[&alice, &bob]);
    follow(&mut alice_phone, &out);
    let from_bob = bob_phone.say("m1", "от Боба").unwrap();
    assert_eq!(alice_phone.read("m1", "bob", &from_bob).unwrap(), "от Боба");
    let from_alice = alice_phone.say("m2", "от Алисы").unwrap();
    assert_eq!(
        bob_phone.read("m2", "alice", &from_alice).unwrap(),
        "от Алисы"
    );
}

/// A ring from a member ends the wait without a new version: it is sealed under the epoch's own key.
#[test]
fn a_members_ring_takes_over_a_restored_one() {
    let mut server = Server::new();
    let (alice, bob) = (Person::new("alice"), Person::new("bob"));
    let (mut alice_phone, _) = server.chat(&alice, &bob);
    let (mut bob_phone, join) = server.join(&bob, 4);
    alice_phone
        .group
        .process(&alice_phone.device, &join)
        .unwrap();
    assert!(bob_phone.restore(&bob, &server).whole);
    assert_eq!(bob_phone.say("m1", "x"), Err(RESTORED));
    let ring = alice_phone.group.seal_ring(&alice_phone.device).unwrap();
    bob_phone
        .group
        .install_ring(&bob_phone.device, &ring)
        .unwrap();
    let mut bob_phone = bob_phone.restarted();
    let block = bob_phone.say("m1", "пишу").unwrap();
    assert_eq!(alice_phone.read("m1", "bob", &block).unwrap(), "пишу");
    // And there is nothing to restore any more.
    assert_eq!(
        bob_phone
            .group
            .restore_ring(&bob_phone.device, &bob.secret(), &[], 0),
        Err(MlsError::State("this device already has the ring"))
    );
}

/// Whatever a restored device commits first brings a new version, so its ring is never handed on as it was restored.
#[test]
fn any_commit_of_a_restored_device_brings_a_new_version() {
    let mut server = Server::new();
    let me = Person::new("me");
    drop(server.own_group(&me, 1));
    let (mut phone, _) = server.join(&me, 2);
    assert!(phone.restore(&me, &server).whole);

    let (_, mac) = server.device(&me, 3, DeviceKind::Full);
    let before = phone.group.ring_version();
    let out = phone
        .group
        .add_devices(&phone.device, &[mac.key_package(false).unwrap()])
        .unwrap();
    // Refused by the server, the change leaves the device as it was: still only reading.
    phone.group.discard(&phone.device).unwrap();
    assert_eq!(phone.group.ring_version(), 1);
    assert_eq!(phone.say("n1", "x"), Err(RESTORED));
    drop(out);

    let out = phone
        .group
        .add_devices(&phone.device, &[mac.key_package(false).unwrap()])
        .unwrap();
    server.accept(&mut phone, &[&me], before, &out);
    assert_eq!(phone.group.ring_version(), 2);
    let note = phone.say("n1", "с двух устройств").unwrap();
    let mac_group = Group::join_welcome(&mac, &out.welcome.unwrap(), out.ring.as_deref()).unwrap();
    assert_eq!(mac_group.ring_version(), 2);
    assert!(
        mac_group
            .open_record(
                &mac,
                RecordKind::Message,
                CONVERSATION,
                b"n1",
                "me",
                1_000,
                &note
            )
            .is_ok()
    );
}

/// A copy is worth what the one who signed it is: an account of this group, for this group and this account.
#[test]
fn only_devices_of_the_group_vouch_for_its_keys() {
    let mut server = Server::new();
    let (alice, bob, mallory) = (
        Person::new("alice"),
        Person::new("bob"),
        Person::new("mallory"),
    );
    let (alice_phone, _) = server.chat(&alice, &bob);

    // Keys of other groups, made by an outsider or by Bob himself, and by someone who calls themselves Bob.
    let impostor = Person::new("bob");
    let mut foreign = Vec::new();
    for (person, number) in [(&mallory, 7), (&impostor, 8)] {
        let (_, device) = server.device(person, number, DeviceKind::Full);
        // The same group id as the chat's: only who signed tells them apart.
        let (group, _) = Group::create_conversation(
            &device,
            b"chat",
            person.entry(Role::Member),
            RosterEntry::new(
                if person.id == "bob" { "alice" } else { "bob" },
                1,
                if person.id == "bob" {
                    alice.account.public()
                } else {
                    bob.account.public()
                },
                Role::Member,
            ),
        )
        .unwrap();
        let address = if person.id == "bob" { &alice } else { &bob }.address();
        foreign.extend(group.key_copies(&device, &[address], 0).unwrap());
    }
    // An agent does not vouch for keys, though Bob's own account key certifies it and everything else is right.
    let (_, full) = server.device(&bob, 10, DeviceKind::Full);
    let (_, agent) = server.device(&bob, 9, DeviceKind::Agent(AgentMode::Cloud));
    let (group, _) = Group::create_conversation(
        &full,
        b"chat",
        bob.entry(Role::Member),
        alice.entry(Role::Member),
    )
    .unwrap();
    foreign.extend(group.key_copies(&agent, &[bob.address()], 0).unwrap());
    let for_bob: Vec<Vec<u8>> = foreign
        .iter()
        .filter(|copy| copy.account_id == "bob")
        .map(|copy| copy.sealed.clone())
        .collect();
    assert_eq!(for_bob.len(), 2);

    let (mut bob_phone, _) = server.join(&bob, 4);
    let restored = bob_phone
        .group
        .restore_ring(&bob_phone.device, &bob.secret(), &for_bob, 0)
        .unwrap();
    assert!(!restored.whole);
    assert_eq!(restored.versions, [0u32; 0]);
    assert_eq!(restored.missing, [1]);
    assert_eq!(restored.refused as usize, for_bob.len());

    // Copies for Alice are of no use to Bob, and the honest ones still work next to the foreign ones.
    let mut mixed = for_bob;
    mixed.extend(server.copies_of("alice"));
    mixed.extend(server.copies_of("bob"));
    mixed.push(b"garbage".to_vec());
    let restored = bob_phone
        .group
        .restore_ring(&bob_phone.device, &bob.secret(), &mixed, 0)
        .unwrap();
    assert!(restored.whole);
    assert_eq!(restored.versions, [1]);

    // Nor does anyone restore with another account's copy key.
    let (mut other, _) = server.join(&bob, 5);
    assert_eq!(
        other
            .group
            .restore_ring(&other.device, &alice.secret(), &[], 0),
        Err(MlsError::Mismatch("the copy key of another account"))
    );

    // The server cannot slip in an address of its own: the roster pins whose it must be.
    for address in [
        mallory.address(),
        impostor.address(),
        CopyAddress::issue(&bob.account, "bob", 2).unwrap(),
    ] {
        let copies = alice_phone
            .group
            .key_copies(&alice_phone.device, &[address, bob.address()], 0)
            .unwrap();
        assert_eq!(copies.len(), 1, "only the pinned address gets a copy");
        assert!(bob.secret().open(b"chat", &copies[0].sealed).is_ok());
    }
}

/// The server works with a device that was stolen and revoked. It is still in the group, since nobody was left to remove
/// it, and keeps up with every commit; and it still signs, so it can vouch for a newest version it knows. What is
/// written after the restore stays away from it all the same.
#[test]
fn a_stolen_device_gets_nothing_written_after_the_restore() {
    let mut server = Server::new();
    let (alice, bob) = (Person::new("alice"), Person::new("bob"));
    let (mut alice_phone, stolen) = server.chat(&alice, &bob);
    let before = alice_phone.say("m0", "до кражи").unwrap();

    // The thief copies the phone's database: one copy makes up a version the group never had and vouches for it, the
    // other follows the group as if nothing happened.
    let Seat {
        path,
        device,
        group,
    } = stolen;
    drop((group, device));
    let fork = path.with_extension("fork.db");
    std::fs::copy(&path, &fork).unwrap();
    let device = Device::open(&fork, &STORAGE_KEY).unwrap();
    let mut group = Group::load(&device, b"chat").unwrap();
    group.rotate(&device).unwrap();
    let planted = group.key_copies(&device, &[bob.address()], 1).unwrap();
    server.copies.extend(planted);
    group.confirm(&device).unwrap();
    let forked = Seat {
        path: fork,
        device,
        group,
    };
    let device = Device::open(&path, &STORAGE_KEY).unwrap();
    let group = Group::load(&device, b"chat").unwrap();
    let mut stolen = Seat {
        path,
        device,
        group,
    };

    // Bob revokes the phone and comes back with his code. He learns of the revocation before he joins.
    let bob = bob.after_losing_everything();
    let revocation = Revocation::issue(&bob.account, "bob", 1, [2; 16], 500).unwrap();
    let (path, mut device) = server.device(&bob, 4, DeviceKind::Full);
    device.note_revoked(revocation.to_bytes()).unwrap();
    let (group, join) = Group::join_external(&device, &server.group_info).unwrap();
    server.keep(&join);
    let mut bob_phone = Seat {
        path,
        device,
        group,
    };
    for seat in [&mut alice_phone, &mut stolen] {
        seat.group.process(&seat.device, &join.commit).unwrap();
    }
    // The planted version cannot be told apart, so it is only read with.
    assert_eq!(bob_phone.restore(&bob, &server).versions, [1, 2]);
    assert_eq!(bob_phone.read("m0", "alice", &before).unwrap(), "до кражи");
    assert_eq!(bob_phone.say("m1", "x"), Err(RESTORED));

    // His new version comes with the removal of the stolen phone, though he only asked for the version.
    let out = server.rotate(&mut bob_phone, &[&alice, &bob]);
    assert_eq!(bob_phone.group.leaf_index(&[2; 16]).unwrap(), None);
    // He has read the log to its end since he heard of the revocation.
    let known = bob_phone.group.catching_up(&bob_phone.device);
    assert!(bob_phone.group.caught_up(&bob_phone.device, known).unwrap());
    let secret = bob_phone.say("m1", "не для вора").unwrap();
    follow(&mut alice_phone, &out);
    assert_eq!(
        alice_phone.read("m1", "bob", &secret).unwrap(),
        "не для вора"
    );
    // The thief has every byte the server has, and the phone kept up until it was out.
    let _ = stolen.group.process(&stolen.device, &out.commit);
    for mut thief in [stolen, forked] {
        assert!(
            thief
                .group
                .install_ring(&thief.device, out.ring.as_deref().unwrap())
                .is_err()
        );
        assert!(thief.read("m1", "bob", &secret).is_err());
        assert_eq!(thief.read("m0", "alice", &before).unwrap(), "до кражи");
    }
}

/// The server makes up a revocation of an honest device of the account: it is signed by some other key, and changes
/// nothing. The same one signed by the account key has the next commit remove the device.
#[test]
fn a_made_up_revocation_removes_nobody() {
    let mut server = Server::new();
    let me = Person::new("me");
    let mut phone = server.own_group(&me, 1);
    let (_mac, join) = server.join(&me, 2);
    phone.group.process(&phone.device, &join).unwrap();
    let forger = AccountSecret::generate().unwrap();
    let forged = Revocation::issue(&forger, "me", 1, [2; 16], 500).unwrap();
    assert_eq!(
        phone.device.note_revoked(forged.to_bytes()),
        Err(MlsError::Mismatch("a revocation by another account key"))
    );
    let mut phone = phone.restarted();
    assert!(!phone.group.owes_commit(&phone.device).unwrap());
    server.rotate(&mut phone, &[&me]);
    assert!(phone.group.leaf_index(&[2; 16]).unwrap().is_some());

    let real = Revocation::issue(&me.account, "me", 1, [2; 16], 500).unwrap();
    phone.device.note_revoked(real.to_bytes()).unwrap();
    assert!(phone.group.owes_commit(&phone.device).unwrap());
    server.rotate(&mut phone, &[&me]);
    assert_eq!(phone.group.leaf_index(&[2; 16]).unwrap(), None);
}

/// A device that learned it was revoked itself makes no more changes.
#[test]
fn a_revoked_device_commits_nothing() {
    let mut server = Server::new();
    let me = Person::new("me");
    let mut phone = server.own_group(&me, 1);
    let revocation = Revocation::issue(&me.account, "me", 1, [1; 16], 500).unwrap();
    phone.device.note_revoked(revocation.to_bytes()).unwrap();
    assert_eq!(
        phone.group.rotate(&phone.device).map(|_| ()),
        Err(MlsError::State("this device was revoked"))
    );
}

/// What copies there are opens what it can; nothing is written over what is missing.
#[test]
fn a_missing_version_is_shown_and_nothing_is_written() {
    let mut server = Server::new();
    let (alice, bob) = (Person::new("alice"), Person::new("bob"));
    let (mut alice_phone, _) = server.chat(&alice, &bob);
    let mut blocks = vec![alice_phone.say("m1", "1").unwrap()];
    for n in 2..=3 {
        server.rotate(&mut alice_phone, &[&alice, &bob]);
        blocks.push(alice_phone.say(&format!("m{n}"), &n.to_string()).unwrap());
    }
    let all = server.copies.clone();

    for lost in 1..=3u32 {
        server.copies = all
            .iter()
            .filter(|copy| copy.ring_version != lost)
            .cloned()
            .collect();
        let (mut bob_phone, join) = server.join(&bob, 10 + lost as u8);
        alice_phone
            .group
            .process(&alice_phone.device, &join)
            .unwrap();
        let restored = bob_phone.restore(&bob, &server);
        // The last one too: the server says how many there are.
        assert!(!restored.whole, "without {lost}");
        assert_eq!(restored.missing, [lost]);

        let mut bob_phone = bob_phone.restarted();
        for (index, block) in blocks.iter().enumerate() {
            let version = index as u32 + 1;
            let read = bob_phone.read(&format!("m{version}"), "alice", block);
            if version == lost {
                assert_eq!(read, Err(MlsError::Mismatch("ring version")));
            } else {
                assert_eq!(read.unwrap(), version.to_string());
            }
        }
        let no_ring = MlsError::State("no ring yet");
        assert_eq!(bob_phone.say("m9", "x"), Err(no_ring.clone()));
        assert_eq!(
            bob_phone.group.rotate(&bob_phone.device).map(|_| ()),
            Err(no_ring.clone())
        );
        assert_eq!(bob_phone.group.seal_ring(&bob_phone.device), Err(no_ring));

        if lost == 2 {
            // The server answers with less the next time: what was restored stays. Then it finds the rest.
            let none = bob_phone
                .group
                .restore_ring(&bob_phone.device, &bob.secret(), &[], server.newest)
                .unwrap();
            assert_eq!(none.versions, [1, 3]);
            server.copies.clone_from(&all);
            assert!(bob_phone.restore(&bob, &server).whole);
        } else {
            // Or a member hands out the ring.
            let ring = alice_phone.group.seal_ring(&alice_phone.device).unwrap();
            bob_phone
                .group
                .install_ring(&bob_phone.device, &ring)
                .unwrap();
            assert!(bob_phone.say("m9", "снова пишу").is_ok());
        }
        assert_eq!(
            bob_phone
                .read(&format!("m{lost}"), "alice", &blocks[lost as usize - 1])
                .unwrap(),
            lost.to_string()
        );
    }
}

/// Copies in a format of a later build are not damaged ones: what they give is missing here, and the app is told why.
#[test]
fn copies_of_a_later_format_are_told_apart_from_damaged_ones() {
    let mut server = Server::new();
    let (alice, bob) = (Person::new("alice"), Person::new("bob"));
    let (mut alice_phone, _) = server.chat(&alice, &bob);
    server.rotate(&mut alice_phone, &[&alice, &bob]);
    let mut copies = server.copies_of("bob");
    assert_eq!(copies.len(), 2);
    copies[0][0] += 1;
    let last = copies[1].len() - 1;
    copies[1][last] ^= 1;

    let (mut again, _) = server.join(&bob, 3);
    let mut restore = |copies: &[Vec<u8>]| {
        again
            .group
            .restore_ring(&again.device, &bob.secret(), copies, server.newest)
            .unwrap()
    };
    let restored = restore(&copies);
    assert!(!restored.whole);
    assert_eq!(restored.missing, [1, 2]);
    assert_eq!((restored.later, restored.refused), (1, 1));
    // An earlier format, nothing at all and a first byte that is no format's are not of a later build.
    copies[0][0] = b'g';
    assert_eq!(restore(&copies).later, 0);
    copies[0][0] = 1;
    copies[1].clear();
    let restored = restore(&copies);
    assert_eq!((restored.later, restored.refused), (0, 2));
}

/// The other person puts a wrong key into the copy. Bob's own devices go before anyone; without them, two different
/// answers are none.
#[test]
fn copies_that_disagree_are_not_chosen_from() {
    let mut server = Server::new();
    let (alice, bob) = (Person::new("alice"), Person::new("bob"));
    let (mut alice_phone, mut bob_phone) = server.chat(&alice, &bob);

    // Two different versions 2: the one the chat has, and one Alice's changed app made up.
    let (_, rogue) = server.device(&alice, 6, DeviceKind::Full);
    let (mut made_up, _) = Group::create_conversation(
        &rogue,
        b"chat",
        alice.entry(Role::Member),
        bob.entry(Role::Member),
    )
    .unwrap();
    made_up.rotate(&rogue).unwrap();
    let wrong = made_up.key_copies(&rogue, &[bob.address()], 1).unwrap();
    let out = server.rotate(&mut alice_phone, &[&alice, &bob]);
    let block = alice_phone.say("m1", "верно").unwrap();
    server.copies.extend(wrong);

    let (mut restored, join) = server.join(&bob, 4);
    let result = restored.restore(&bob, &server);
    assert!(!result.whole);
    assert_eq!((result.versions, result.conflicting), (vec![1], vec![2]));
    assert!(result.missing.is_empty());
    assert_eq!(
        restored.read("m1", "alice", &block),
        Err(MlsError::Mismatch("ring version"))
    );
    assert!(restored.say("m2", "x").is_err());

    // Bob's phone took version 2 from the chat itself and keeps its own copy of it: that settles it.
    follow(&mut bob_phone, &out);
    let own = bob_phone
        .group
        .key_copies(&bob_phone.device, &[bob.address()], 0)
        .unwrap();
    assert_eq!(own.len(), 2);
    server.copies.extend(own);
    let result = restored.restore(&bob, &server);
    assert!(result.whole && result.conflicting.is_empty());
    assert_eq!(restored.read("m1", "alice", &block).unwrap(), "верно");
    drop(join);
}

/// Which versions another device of the account vouches for: that is what tells a new device that the group it is shown
/// is one the account was in.
#[test]
fn another_device_of_the_account_vouches_for_its_versions() {
    let mut server = Server::new();
    let (alice, bob) = (Person::new("alice"), Person::new("bob"));
    let (mut alice_phone, mut bob_phone) = server.chat(&alice, &bob);
    // Version 2 is Bob's: he makes its copies for both, and Alice's phone has put none of its own yet.
    let out = server.rotate(&mut bob_phone, &[&alice, &bob]);
    follow(&mut alice_phone, &out);

    let (mut new, join) = server.join(&alice, 4);
    alice_phone
        .group
        .process(&alice_phone.device, &join)
        .unwrap();
    let copies = server.copies_of("alice");
    let vouched = |seat: &Seat, copies: &[Vec<u8>]| {
        seat.group
            .vouched_versions(&seat.device, &alice.secret(), copies)
            .unwrap()
    };
    assert_eq!(vouched(&new, &copies), [0u32; 0], "it has no key yet");
    assert!(new.restore(&alice, &server).whole);
    assert_eq!(vouched(&new, &copies), [1], "Bob's word is not hers");
    assert_eq!(vouched(&new, &[]), [0u32; 0]);
    let before = new.group.ring_version();

    // Her phone keeps what it got by the group, too.
    let own = alice_phone
        .group
        .key_copies(&alice_phone.device, &[alice.address()], 1)
        .unwrap();
    server.copies.extend(own);
    assert_eq!(vouched(&new, &server.copies_of("alice")), [1, 2]);
    assert_eq!(new.group.ring_version(), before);
    assert!(new.say("m1", "x").is_err(), "a restored ring still waits");

    // What the new one says of itself is not heard, in its eyes; in another's it is.
    let out = server.rotate(&mut new, &[&alice, &bob]);
    assert_eq!(vouched(&new, &server.copies_of("alice")), [1, 2]);
    follow(&mut alice_phone, &out);
    assert_eq!(vouched(&alice_phone, &server.copies_of("alice")), [3]);

    // Another account's copy key opens nothing here.
    assert_eq!(
        new.group
            .vouched_versions(&new.device, &bob.secret(), &server.copies_of("bob")),
        Err(MlsError::Mismatch("the copy key of another account"))
    );
}

/// The server makes up a group of the same id, with the same people but a key of its own for Bob, and hands out its ring.
/// Alice's copies are of the true group's keys: they vouch for nothing in that one.
#[test]
fn a_made_up_group_is_vouched_for_by_nobody() {
    let mut server = Server::new();
    let (alice, bob, impostor) = (Person::new("alice"), Person::new("bob"), Person::new("bob"));
    let (_, _) = server.chat(&alice, &bob);
    let honest = server.copies_of("alice");

    let mut evil = Server::new();
    evil.key = server.key;
    let (mut fake, _) = evil.chat(&impostor, &alice);
    let (mut new, join) = evil.join(&alice, 4);
    fake.group.process(&fake.device, &join).unwrap();
    let ring = fake.group.seal_ring(&fake.device).unwrap();
    new.group.install_ring(&new.device, &ring).unwrap();
    let block = fake.say("m1", "от «Боба»").unwrap();
    assert_eq!(new.read("m1", "bob", &block).unwrap(), "от «Боба»");
    // The second are signed by the impostor's own device.
    for copies in [honest, evil.copies_of("alice")] {
        let vouched = new
            .group
            .vouched_versions(&new.device, &alice.secret(), &copies)
            .unwrap();
        assert_eq!(vouched, [0u32; 0]);
    }
}

/// Two devices of the account that name different keys vouch for neither: there is no telling which one is right.
#[test]
fn devices_that_disagree_vouch_for_nothing() {
    let mut server = Server::new();
    let (alice, bob) = (Person::new("alice"), Person::new("bob"));
    let (_, _) = server.chat(&alice, &bob);
    let (mut new, _) = server.join(&alice, 4);
    assert!(new.restore(&alice, &server).whole);
    let (_, rogue) = server.device(&alice, 6, DeviceKind::Full);
    let (made_up, _) = Group::create_conversation(
        &rogue,
        b"chat",
        alice.entry(Role::Member),
        bob.entry(Role::Member),
    )
    .unwrap();
    let wrong = made_up.key_copies(&rogue, &[alice.address()], 0).unwrap();
    for wrong_one_there in [false, true] {
        if wrong_one_there {
            server.copies.extend(wrong.clone());
        }
        let vouched = new
            .group
            .vouched_versions(&new.device, &alice.secret(), &server.copies_of("alice"))
            .unwrap();
        assert_eq!(vouched, if wrong_one_there { vec![] } else { vec![1] });
    }
}

/// A ring that contradicts a key Bob's own devices kept is refused; a lone wrong key from Alice does not stand against
/// the ring the chat has.
#[test]
fn a_members_ring_is_checked_against_bobs_own_copies_only() {
    let mut server = Server::new();
    let (alice, bob) = (Person::new("alice"), Person::new("bob"));
    let (mut alice_phone, bob_phone) = server.chat(&alice, &bob);

    // Wrong versions 2 for a group of the same id: one vouched for by Alice, one by Bob's own device.
    let wrong = |server: &Server, person: &Person, number| {
        let (_, device) = server.device(person, number, DeviceKind::Full);
        let other = if person.id == "bob" { &alice } else { &bob };
        let (mut group, _) = Group::create_conversation(
            &device,
            b"chat",
            person.entry(Role::Member),
            other.entry(Role::Member),
        )
        .unwrap();
        group.rotate(&device).unwrap();
        group.key_copies(&device, &[bob.address()], 1).unwrap()
    };
    let from_alice = wrong(&server, &alice, 6);
    let from_bob = wrong(&server, &bob, 7);
    server.copies.clear();
    server.rotate(&mut alice_phone, &[&alice]);

    for (copies, number, refused) in [(from_alice, 8, false), (from_bob, 9, true)] {
        let copies: Vec<_> = copies.into_iter().map(|copy| copy.sealed).collect();
        let (mut phone, join) = server.join(&bob, number);
        alice_phone
            .group
            .process(&alice_phone.device, &join)
            .unwrap();
        let restored = phone
            .group
            .restore_ring(&phone.device, &bob.secret(), &copies, 0)
            .unwrap();
        // Version 1 is missing, so the wrong one is kept to read with.
        assert_eq!((restored.versions, restored.missing), (vec![2], vec![1]));
        let ring = alice_phone.group.seal_ring(&alice_phone.device).unwrap();
        let installed = phone.group.install_ring(&phone.device, &ring);
        if refused {
            assert_eq!(
                installed,
                Err(MlsError::Refused("a ring without a restored key"))
            );
            assert!(phone.restarted().say("m1", "x").is_err());
        } else {
            installed.unwrap();
            let block = phone.say("m1", "пишу").unwrap();
            assert_eq!(alice_phone.read("m1", "bob", &block).unwrap(), "пишу");
        }
    }
    drop(bob_phone);
}

/// The server's count of versions is only a hint, and bounded.
#[test]
fn an_absurd_count_of_versions_is_refused() {
    let mut server = Server::new();
    let me = Person::new("me");
    drop(server.own_group(&me, 1));
    let (mut phone, _) = server.join(&me, 2);
    assert_eq!(
        phone.group.restore_ring(
            &phone.device,
            &me.secret(),
            &server.copies_of("me"),
            u32::MAX
        ),
        Err(MlsError::Invalid("newest version"))
    );
    assert!(phone.restore(&me, &server).whole);
}

/// A device that has seen a removal and not yet the ring made with it commits nothing: its commit would seal a ring
/// without the new version for everyone who comes after, or give that version's number to another key.
#[test]
fn no_commit_before_the_ring_of_a_removal() {
    let mut server = Server::new();
    let (alice, bob) = (Person::new("alice"), Person::new("bob"));
    let (mut alice_phone, mut bob_phone) = server.chat(&alice, &bob);
    let (bob_mac, join) = server.join(&bob, 3);
    for seat in [&mut alice_phone, &mut bob_phone] {
        seat.group.process(&seat.device, &join).unwrap();
    }
    let leaf = alice_phone.group.leaf_index(&[3; 16]).unwrap().unwrap();
    let proposal: MlsMessageOut = ExternalProposal::new_remove::<OpenMlsRustCrypto>(
        LeafNodeIndex::new(leaf),
        GroupId::from_slice(alice_phone.group.group_id()),
        GroupEpoch::from(alice_phone.group.epoch()),
        &server.key,
        SenderExtensionIndex::new(0),
    )
    .unwrap();
    let proposal = proposal.tls_serialize_detached().unwrap();
    for seat in [&mut alice_phone, &mut bob_phone] {
        seat.group.process(&seat.device, &proposal).unwrap();
    }
    let before = alice_phone.group.ring_version();
    let out = alice_phone
        .group
        .commit_pending(&alice_phone.device)
        .unwrap();
    server.accept(&mut alice_phone, &[&alice, &bob], before, &out);

    // Bob's phone takes the commit, and the network breaks before the ring.
    bob_phone
        .group
        .process(&bob_phone.device, &out.commit)
        .unwrap();
    let waiting = MlsError::State("waiting for the ring after a removal");
    let mut bob_phone = bob_phone.restarted();
    assert_eq!(
        bob_phone.group.update(&bob_phone.device).map(|_| ()),
        Err(waiting.clone())
    );
    assert_eq!(
        bob_phone.group.rotate(&bob_phone.device).map(|_| ()),
        Err(waiting)
    );
    bob_phone
        .group
        .install_ring(&bob_phone.device, out.ring.as_deref().unwrap())
        .unwrap();
    assert!(bob_phone.group.update(&bob_phone.device).is_ok());
    drop(bob_mac);
}

// What was made and not answered yet (`group/unsent.rs`).

fn same_request(a: &Outgoing, b: &Outgoing) -> bool {
    a.commit == b.commit
        && a.group_info == b.group_info
        && a.welcome == b.welcome
        && a.ring == b.ring
}

/// The app stops between making a change and the server's answer. It finds the very same request again, with copies
/// for the version it makes, and can end it either way.
#[test]
fn an_unanswered_commit_survives_a_restart_byte_for_byte() {
    for accepted in [true, false] {
        let mut server = Server::new();
        let (alice, bob) = (Person::new("alice"), Person::new("bob"));
        let (mut alice_phone, mut bob_phone) = server.chat(&alice, &bob);
        assert!(alice_phone.group.unsent().is_none());
        let out = alice_phone.group.rotate(&alice_phone.device).unwrap();

        let mut alice_phone = alice_phone.restarted();
        assert_eq!(alice_phone.group.unsent_kind(), Some(UnsentKind::Commit));
        let again = alice_phone.group.unsent().unwrap();
        assert!(same_request(&again.outgoing, &out));
        // Nothing else happens in the group meanwhile: neither another change nor a commit of someone else.
        let pending = MlsError::State("a commit is pending");
        assert_eq!(
            alice_phone
                .group
                .rotate(&alice_phone.device)
                .map(|_| ())
                .unwrap_err(),
            pending
        );
        assert_eq!(
            alice_phone.group.process(&alice_phone.device, &out.commit),
            Err(pending)
        );
        assert_eq!(
            alice_phone.group.sent(&alice_phone.device),
            Err(MlsError::State("nothing of this kind was sent"))
        );
        let copies = alice_phone
            .group
            .key_copies(&alice_phone.device, &[alice.address(), bob.address()], 1)
            .unwrap();
        assert_eq!(
            copies.iter().map(|c| c.ring_version).collect::<Vec<_>>(),
            [2, 2]
        );

        if accepted {
            alice_phone.group.confirm(&alice_phone.device).unwrap();
            follow(&mut bob_phone, &out);
        } else {
            // Bob's commit came first.
            alice_phone.group.discard(&alice_phone.device).unwrap();
            let first = bob_phone.group.rotate(&bob_phone.device).unwrap();
            bob_phone.group.confirm(&bob_phone.device).unwrap();
            follow(&mut alice_phone, &first);
        }
        let alice_phone = alice_phone.restarted();
        assert!(alice_phone.group.unsent().is_none());
        let block = alice_phone.say("m1", "дальше").unwrap();
        assert_eq!(bob_phone.read("m1", "alice", &block).unwrap(), "дальше");
    }
}

/// The same for a new group and for a device's own way in: on disk there is a group, and it says the server may not
/// know of it.
#[test]
fn a_new_group_and_a_join_wait_for_their_answer_too() {
    let mut server = Server::new();
    let me = Person::new("me");
    let (path, device) = server.device(&me, 1, DeviceKind::Full);
    let (group, out) = Group::create_own(&device, b"own", me.entry(Role::Owner)).unwrap();
    server.keep(&out);
    let mut phone = Seat {
        path,
        device,
        group,
    }
    .restarted();
    let unsent = phone.group.unsent().unwrap();
    assert_eq!(unsent.kind, UnsentKind::Create);
    assert!(same_request(&unsent.outgoing, &out));
    // A refused commit is no answer to this request.
    phone.group.discard(&phone.device).unwrap();
    assert_eq!(phone.group.unsent_kind(), Some(UnsentKind::Create));
    phone.group.sent(&phone.device).unwrap();
    let mut phone = phone.restarted();
    assert_eq!(phone.group.unsent_kind(), None);

    let (mac, join) = server.join(&me, 2);
    let mut mac = mac.restarted();
    let unsent = mac.group.unsent().unwrap();
    assert_eq!(unsent.kind, UnsentKind::Join);
    assert_eq!(unsent.outgoing.commit, join);
    phone.group.process(&phone.device, &join).unwrap();
    mac.group.sent(&mac.device).unwrap();
    assert_eq!(mac.restarted().group.unsent_kind(), None);

    // The server refused a join: the group goes whole, and the device can join anew.
    let (tablet, _) = server.join(&me, 3);
    let Seat {
        path,
        device,
        mut group,
    } = tablet.restarted();
    group.delete(&device).unwrap();
    assert!(device.groups().unwrap().is_empty());
    let (group, _) = Group::join_external(&device, &server.group_info).unwrap();
    assert_eq!(group.unsent_kind(), Some(UnsentKind::Join));
    drop((path, group));
}

/// A device knows on its own, after a restart too, that a commit is waited for; and the server's proposal read twice —
/// the app stopped before it noted how far it had read — is committed once.
#[test]
fn what_a_group_waits_for_is_known_and_committed_once() {
    let mut server = Server::new();
    let (alice, bob) = (Person::new("alice"), Person::new("bob"));
    let (mut alice_phone, mut bob_phone) = server.chat(&alice, &bob);
    let (_mac, join) = server.join(&bob, 3);
    for seat in [&mut alice_phone, &mut bob_phone] {
        seat.group.process(&seat.device, &join).unwrap();
        assert!(!seat.group.owes_commit(&seat.device).unwrap());
    }
    let leaf = alice_phone.group.leaf_index(&[3; 16]).unwrap().unwrap();
    let proposal: MlsMessageOut = ExternalProposal::new_remove::<OpenMlsRustCrypto>(
        LeafNodeIndex::new(leaf),
        GroupId::from_slice(alice_phone.group.group_id()),
        GroupEpoch::from(alice_phone.group.epoch()),
        &server.key,
        SenderExtensionIndex::new(0),
    )
    .unwrap();
    let proposal = proposal.tls_serialize_detached().unwrap();
    for _ in 0..2 {
        alice_phone
            .group
            .process(&alice_phone.device, &proposal)
            .unwrap();
        alice_phone = alice_phone.restarted();
    }
    bob_phone
        .group
        .process(&bob_phone.device, &proposal)
        .unwrap();
    assert!(alice_phone.group.owes_commit(&alice_phone.device).unwrap());
    let out = alice_phone
        .group
        .commit_pending(&alice_phone.device)
        .unwrap();
    // Refused, it is still owed.
    alice_phone.group.discard(&alice_phone.device).unwrap();
    assert!(alice_phone.group.owes_commit(&alice_phone.device).unwrap());
    drop(out);
    let out = alice_phone
        .group
        .commit_pending(&alice_phone.device)
        .unwrap();
    alice_phone.group.confirm(&alice_phone.device).unwrap();
    follow(&mut bob_phone, &out);
    for seat in [&alice_phone, &bob_phone] {
        assert!(!seat.group.owes_commit(&seat.device).unwrap());
        assert_eq!(seat.group.leaf_index(&[3; 16]).unwrap(), None);
    }

    // Another account's revoked device is not this one's to remove by itself.
    let revocation = Revocation::issue(&alice.account, "alice", 1, [1; 16], 500).unwrap();
    bob_phone
        .device
        .note_revoked(revocation.to_bytes())
        .unwrap();
    assert!(!bob_phone.group.owes_commit(&bob_phone.device).unwrap());
}

/// The same group is opened twice on one device (an app that made its engine anew while a request was still out). What
/// the first one holds is of the past by then: it changes nothing, and reads the group anew.
#[test]
fn a_group_changed_elsewhere_is_not_overwritten() {
    for late in ["confirm", "discard", "rotate", "install", "delete"] {
        let alice = Person::new("acc_alice");
        let mut server = Server::new();
        let mut seat = server.own_group(&alice, 1);
        let before = seat.group.seal_ring(&seat.device).unwrap();
        let waits = ["confirm", "discard"].contains(&late);
        if waits {
            seat.group.rotate(&seat.device).unwrap();
        }

        // Opened anew, what was out is sent again and answered, and the group goes on.
        let device = Device::open(&seat.path, &STORAGE_KEY).unwrap();
        let id = seat.group.group_id().to_vec();
        let mut group = Group::load(&device, &id).unwrap();
        if waits {
            group.confirm(&device).unwrap();
        }
        group.rotate(&device).unwrap();
        group.confirm(&device).unwrap();
        let (epoch, version) = (group.epoch(), group.ring_version());

        let elsewhere = MlsError::State("the group was changed elsewhere");
        let refused = match late {
            "confirm" => seat.group.confirm(&seat.device),
            "discard" => seat.group.discard(&seat.device),
            "rotate" => seat.group.rotate(&seat.device).map(drop),
            "install" => seat.group.install_ring(&seat.device, &before),
            _ => {
                let held = Group::load(&seat.device, &id).unwrap();
                let mut stale = std::mem::replace(&mut seat.group, held);
                stale.delete(&seat.device)
            }
        };
        assert_eq!(refused, Err(elsewhere), "{late}");
        assert_eq!(
            (seat.group.epoch(), seat.group.ring_version()),
            (epoch, version)
        );

        // What is on disk is the newer one, whole: it goes on from there.
        drop((group, device));
        let mut seat = seat.restarted();
        assert_eq!(
            (seat.group.epoch(), seat.group.ring_version()),
            (epoch, version)
        );
        seat.group.rotate(&seat.device).unwrap();
        seat.group.confirm(&seat.device).unwrap();
        let block = seat.say("m1", "x").unwrap();
        assert_eq!(seat.read("m1", "acc_alice", &block).unwrap(), "x");
    }
}
