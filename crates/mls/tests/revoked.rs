// SPDX-License-Identifier: Apache-2.0
//! A device of the account was revoked. Every member and the server take the same commits whatever
//! they know of that and whenever they heard it, and whoever knows seals and hands on nothing until it is out.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::types::SignatureScheme;
use zeyt_keys::copy::{CopyAddress, CopySecret};
use zeyt_keys::{AccountSecret, DeviceCert, DeviceCertFields, DeviceKind, Revocation};
use zeyt_mls::{
    Device, DeviceSigner, Group, MlsError, Outgoing, Purpose, RecordKind, Role, Roster,
    RosterEntry, UnsentKind,
};
use zeyt_mls_rules::policy;

const CONVERSATION: i64 = 7_001;
const STORAGE_KEY: [u8; 32] = [0x5a; 32];
const STILL_HERE: MlsError = MlsError::State("a revoked device is still in the group");
const NOT_READ: MlsError = MlsError::State("the group is not read since a revocation");
const PHONE: u8 = 1;
const BOBS: u8 = 2;
const MAC: u8 = 3;
const TABLET: u8 = 4;

struct Person {
    id: &'static str,
    version: u32,
    account: AccountSecret,
}

impl Person {
    fn new(id: &'static str, version: u32) -> Self {
        let account = AccountSecret::generate().unwrap();
        Self {
            id,
            version,
            account,
        }
    }

    fn entry(&self, role: Role) -> RosterEntry {
        RosterEntry::new(self.id, self.version, self.account.public(), role)
    }

    fn address(&self) -> CopyAddress {
        CopyAddress::issue(&self.account, self.id, self.version).unwrap()
    }

    fn revokes(&self, number: u8) -> Vec<u8> {
        Revocation::issue(&self.account, self.id, self.version, [number; 16], 5_000)
            .unwrap()
            .to_bytes()
            .to_vec()
    }
}

/// A device and its view of one group.
struct Seat {
    path: PathBuf,
    device: Device,
    group: Group,
}

impl Seat {
    fn restarted(self) -> Self {
        let id = self.group.group_id().to_vec();
        drop((self.group, self.device));
        Self::opened(self.path, &id)
    }

    fn opened(path: PathBuf, id: &[u8]) -> Self {
        let device = Device::open(&path, &STORAGE_KEY).unwrap();
        let group = Group::load(&device, id).unwrap();
        Self {
            path,
            device,
            group,
        }
    }

    fn say(&self, id: &str, text: &str) -> Result<Vec<u8>, MlsError> {
        let (kind, id, text) = (RecordKind::Message, id.as_bytes(), text.as_bytes());
        let sealed = self
            .group
            .seal_record(&self.device, kind, CONVERSATION, id, text);
        sealed.map(|(_, block)| block)
    }

    fn read(&self, id: &str, author: &str, block: &[u8]) -> Result<String, MlsError> {
        let (kind, id) = (RecordKind::Message, id.as_bytes());
        let opened =
            self.group
                .open_record(&self.device, kind, CONVERSATION, id, author, 1_000, block);
        opened.map(|opened| String::from_utf8(opened.content).unwrap())
    }

    fn follow(&mut self, commit: &[u8], ring: Option<&[u8]>) {
        self.group.process(&self.device, commit).unwrap();
        if let Some(ring) = ring {
            self.group.install_ring(&self.device, ring).unwrap();
        }
    }

    /// The app has read the group's log to its end, all of it after what this device knows now.
    fn reads_to_the_end(&mut self) {
        let known = self.group.catching_up(&self.device);
        self.group.caught_up(&self.device, known).unwrap();
    }

    fn has(&self, number: u8) -> bool {
        self.group.leaf_index(&[number; 16]).unwrap().is_some()
    }

    /// Nothing leaves this device for the group: no record of any kind, no ring, no copies.
    fn hands_on_nothing(&mut self, person: &Person) {
        self.hands_on_nothing_as(person, &STILL_HERE);
    }

    fn hands_on_nothing_as(&mut self, person: &Person, reason: &MlsError) {
        for kind in [
            RecordKind::Message,
            RecordKind::Notice,
            RecordKind::Reaction,
        ] {
            let sealed =
                self.group
                    .seal_record(&self.device, kind, CONVERSATION, &[7; 16], b"nothing");
            assert_eq!(sealed.map(|_| ()), Err(reason.clone()), "{kind:?}");
        }
        let content = self.group.seal_content(&self.device, b"entry", b"nothing");
        assert_eq!(content.map(|_| ()), Err(reason.clone()));
        let ring = self.group.seal_ring(&self.device);
        assert_eq!(ring.map(|_| ()), Err(reason.clone()));
        let copies = self
            .group
            .key_copies(&self.device, &[person.address()], 0)
            .map(|_| ());
        assert_eq!(copies, Err(reason.clone()));
        let sent = self.group.send(&self.device, b"nothing").map(|_| ());
        assert_eq!(sent, Err(reason.clone()));
    }
}

/// What the server keeps of the group and how it checks a commit, as messaging-rs does (`ops::commit`).
struct Server {
    key: SignatureKeyPair,
    provider: OpenMlsRustCrypto,
    public: Option<PublicGroup>,
    group_info: Vec<u8>,
}

impl Server {
    fn new() -> Self {
        Self {
            key: SignatureKeyPair::new(SignatureScheme::ED25519).unwrap(),
            provider: OpenMlsRustCrypto::default(),
            public: None,
            group_info: Vec::new(),
        }
    }

    fn device(&self, person: &Person, number: u8) -> (PathBuf, Device) {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!("zeyt-revoked-tests-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{}.db", NEXT.fetch_add(1, Ordering::Relaxed)));
        let signer = DeviceSigner::generate().unwrap();
        let fields = DeviceCertFields {
            account_id: person.id.to_owned(),
            account_key_version: person.version,
            device_id: [number; 16],
            signature_key: signer.public_key(),
            kind: DeviceKind::Full,
            created_at: 0,
        };
        let cert = DeviceCert::issue(&person.account, fields).unwrap();
        let key = self.key.to_public_vec();
        let device = Device::create(&path, &STORAGE_KEY, signer, cert.to_bytes(), &key).unwrap();
        (path, device)
    }

    fn create(&mut self, group_info: &[u8]) {
        let message = MlsMessageIn::tls_deserialize_exact(group_info).unwrap();
        let MlsMessageBodyIn::GroupInfo(info) = message.extract() else {
            panic!("a group info")
        };
        let tree = info.extensions().ratchet_tree().unwrap();
        let tree = tree.ratchet_tree().clone();
        let (crypto, storage) = (self.provider.crypto(), self.provider.storage());
        let store = ProposalStore::new();
        let (public, _) = PublicGroup::from_external(crypto, storage, tree, info, store).unwrap();
        self.public = Some(public);
        self.group_info = group_info.to_vec();
    }

    /// The server's answer to a commit. One it takes is the group's.
    fn takes(&mut self, commit: &[u8]) -> Result<(), String> {
        let public = self.public.as_mut().unwrap();
        let message = MlsMessageIn::tls_deserialize_exact(commit).unwrap();
        let message = message.try_into_protocol_message().unwrap();
        let processed = public
            .process_message(self.provider.crypto(), message)
            .map_err(|error| error.to_string())?;
        let sender = processed.sender().clone();
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            panic!("a commit")
        };
        policy::check_commit(public, &staged, &sender, &self.key.to_public_vec())
            .map_err(|error| error.to_string())?;
        public
            .merge_commit(self.provider.storage(), *staged)
            .unwrap();
        Ok(())
    }

    fn accept(&mut self, out: &Outgoing) {
        self.takes(&out.commit).unwrap();
        self.group_info.clone_from(&out.group_info);
    }
}

/// Alice's phone and tablet and Bob's phone in their chat, and her Mac unless it comes later.
struct World {
    server: Server,
    alice: Person,
    bob: Person,
    phone: Seat,
    tablet: Seat,
    bobs: Seat,
    mac: Option<Seat>,
}

impl World {
    fn new(with_mac: bool) -> Self {
        let mut server = Server::new();
        let (alice, bob) = (Person::new("alice", 1), Person::new("bob", 1));
        let (path, device) = server.device(&alice, PHONE);
        let (mine, theirs) = (alice.entry(Role::Member), bob.entry(Role::Member));
        let (group, out) = Group::create_conversation(&device, b"chat", mine, theirs).unwrap();
        server.create(&out.group_info);
        let mut phone = Seat {
            path,
            device,
            group,
        };
        let mut others = vec![server.device(&bob, BOBS), server.device(&alice, TABLET)];
        if with_mac {
            others.push(server.device(&alice, MAC));
        }
        let packages: Vec<_> = others
            .iter()
            .map(|(_, device)| device.key_package(false).unwrap())
            .collect();
        let out = phone.group.add_devices(&phone.device, &packages).unwrap();
        server.accept(&out);
        phone.group.confirm(&phone.device).unwrap();
        let mut joined = others.into_iter().map(|(path, device)| {
            let welcome = out.welcome.as_deref().unwrap();
            let group = Group::join_welcome(&device, welcome, out.ring.as_deref()).unwrap();
            Seat {
                path,
                device,
                group,
            }
        });
        let (bobs, tablet) = (joined.next().unwrap(), joined.next().unwrap());
        let mac = joined.next();
        drop(joined);
        Self {
            server,
            alice,
            bob,
            phone,
            tablet,
            bobs,
            mac,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Change {
    Update,
    Rotate,
    Adds,
    Removes,
    SharesHistory,
    Joins,
    IsAdded,
}

const CHANGES: [Change; 7] = [
    Change::Update,
    Change::Rotate,
    Change::Adds,
    Change::Removes,
    Change::SharesHistory,
    Change::Joins,
    Change::IsAdded,
];

/// Whatever the Mac honestly did, or came in by, before it was revoked, Alice's phone reads whether it hears of the
/// revocation before or after. It writes and hands on nothing until the Mac is out, and the Mac gets nothing after.
#[test]
fn what_a_device_did_before_it_was_revoked_is_read_in_any_order() {
    for change in CHANGES {
        for (hears_first, restarts) in [(false, false), (true, false), (true, true)] {
            let what = format!("{change:?}, hears first: {hears_first}, restarts: {restarts}");
            let comes = matches!(change, Change::Joins | Change::IsAdded);
            let mut world = World::new(!comes);
            let mut new_bob = None;
            let mut mac = world.mac.take();
            let out = match change {
                Change::Update => {
                    let mac = mac.as_mut().unwrap();
                    mac.group.update(&mac.device).unwrap()
                }
                Change::Rotate => {
                    let mac = mac.as_mut().unwrap();
                    mac.group.rotate(&mac.device).unwrap()
                }
                Change::Adds => {
                    let mac = mac.as_mut().unwrap();
                    let (_, more) = world.server.device(&world.alice, 9);
                    let package = more.key_package(false).unwrap();
                    mac.group.add_devices(&mac.device, &[package]).unwrap()
                }
                Change::Removes => {
                    let mac = mac.as_mut().unwrap();
                    let tablet = [[TABLET; 16]];
                    mac.group.remove_devices(&mac.device, &tablet).unwrap()
                }
                Change::SharesHistory => {
                    let mac = mac.as_mut().unwrap();
                    let person = Person::new("bob", 2);
                    let (path, device) = world.server.device(&person, 8);
                    let packages = [device.key_package(false).unwrap()];
                    let key = person.account.public();
                    let out = mac
                        .group
                        .replace_peer_key(&mac.device, "bob", 2, key, &packages)
                        .unwrap();
                    new_bob = Some((path, device));
                    out
                }
                Change::Joins => {
                    let (path, device) = world.server.device(&world.alice, MAC);
                    let (group, out) =
                        Group::join_external(&device, &world.server.group_info).unwrap();
                    mac = Some(Seat {
                        path,
                        device,
                        group,
                    });
                    out
                }
                Change::IsAdded => {
                    let (path, device) = world.server.device(&world.alice, MAC);
                    let package = device.key_package(false).unwrap();
                    let tablet = &mut world.tablet;
                    let out = tablet
                        .group
                        .add_devices(&tablet.device, &[package])
                        .unwrap();
                    tablet.group.confirm(&tablet.device).unwrap();
                    let welcome = out.welcome.as_deref().unwrap();
                    let group = Group::join_welcome(&device, welcome, out.ring.as_deref()).unwrap();
                    mac = Some(Seat {
                        path,
                        device,
                        group,
                    });
                    out
                }
            };
            world.server.accept(&out);
            let mut mac = mac.unwrap();
            match change {
                Change::Joins => mac.group.sent(&mac.device).unwrap(),
                Change::IsAdded => {}
                _ => mac.group.confirm(&mac.device).unwrap(),
            }
            let mut bobs = match new_bob {
                None => {
                    world.bobs.follow(&out.commit, out.ring.as_deref());
                    world.bobs
                }
                Some((path, device)) => {
                    let welcome = out.welcome.as_deref().unwrap();
                    let group = Group::join_welcome(&device, welcome, out.ring.as_deref()).unwrap();
                    Seat {
                        path,
                        device,
                        group,
                    }
                }
            };

            let mut phone = world.phone;
            let revocation = world.alice.revokes(MAC);
            if hears_first {
                phone.device.note_revoked(&revocation).unwrap();
            }
            if restarts {
                phone = phone.restarted();
            }
            phone.follow(&out.commit, out.ring.as_deref());
            if !hears_first {
                phone.device.note_revoked(&revocation).unwrap();
            }
            if restarts {
                phone = phone.restarted();
            }
            assert!(phone.has(MAC), "{what}");
            phone.hands_on_nothing(&world.alice);
            assert!(phone.group.owes_commit(&phone.device).unwrap(), "{what}");

            let before = phone.group.ring_version();
            let removal = phone.group.commit_pending(&phone.device).unwrap();
            // Made, and not taken yet: its copies go with it, and nothing else goes.
            let address = [world.alice.address()];
            let copies = phone.group.key_copies(&phone.device, &address, before);
            assert_eq!(copies.unwrap().len(), 1, "{what}");
            assert_eq!(phone.group.unsent_kind(), Some(UnsentKind::Commit));
            assert!(phone.say("early", "x").is_err(), "{what}");
            if restarts {
                phone = phone.restarted();
                let again = phone.group.unsent().unwrap().outgoing;
                assert_eq!(again.commit, removal.commit, "{what}");
            }
            world.server.accept(&removal);
            phone.group.confirm(&phone.device).unwrap();
            bobs.follow(&removal.commit, removal.ring.as_deref());
            assert!(!phone.has(MAC) && !bobs.has(MAC), "{what}");
            assert!(!phone.group.owes_commit(&phone.device).unwrap(), "{what}");
            assert!(phone.group.ring_version() > before, "{what}");
            // It is out, and another may have come in meanwhile: not before the log is read.
            phone.hands_on_nothing_as(&world.alice, &NOT_READ);
            phone.reads_to_the_end();

            let words = phone.say("m1", "без Мака").unwrap();
            assert_eq!(bobs.read("m1", "alice", &words).unwrap(), "без Мака");
            let words = bobs.say("m2", "и мне видно").unwrap();
            assert_eq!(phone.read("m2", "bob", &words).unwrap(), "и мне видно");
            // It reads the removal, and whatever the server has, and opens none of what comes after.
            let _ = mac.group.process(&mac.device, &removal.commit);
            let ring = removal.ring.as_deref().unwrap();
            assert!(mac.group.install_ring(&mac.device, ring).is_err(), "{what}");
            assert!(mac.read("m2", "bob", &words).is_err(), "{what}");
        }
    }
}

/// The removal comes too late: someone else's commit is first. It is made anew on top of that one, and until the server
/// takes it nothing is sealed, though this device has made it already.
#[test]
fn nothing_is_sealed_until_the_server_takes_the_removal() {
    let mut world = World::new(true);
    let mut phone = world.phone;
    phone
        .device
        .note_revoked(&world.alice.revokes(MAC))
        .unwrap();
    let late = phone.group.commit_pending(&phone.device).unwrap();
    let first = world.bobs.group.rotate(&world.bobs.device).unwrap();
    world.server.accept(&first);
    world.bobs.group.confirm(&world.bobs.device).unwrap();
    assert!(world.server.takes(&late.commit).is_err());
    phone.group.discard(&phone.device).unwrap();
    phone.hands_on_nothing(&world.alice);
    phone = phone.restarted();
    phone.hands_on_nothing(&world.alice);
    phone.follow(&first.commit, first.ring.as_deref());
    phone.hands_on_nothing(&world.alice);
    let removal = phone.group.commit_pending(&phone.device).unwrap();
    world.server.accept(&removal);
    phone.group.confirm(&phone.device).unwrap();
    assert!(!phone.has(MAC));
    phone.reads_to_the_end();
    assert!(phone.say("m1", "x").is_ok());
}

/// Two of Alice's devices remove the same one at once: the second reads the first's commit and owes nothing any more.
#[test]
fn two_devices_remove_it_at_once() {
    let mut world = World::new(true);
    let revocation = world.alice.revokes(MAC);
    for seat in [&mut world.phone, &mut world.tablet] {
        seat.device.note_revoked(&revocation).unwrap();
    }
    let (phone, tablet) = (&mut world.phone, &mut world.tablet);
    let first = phone.group.commit_pending(&phone.device).unwrap();
    let second = tablet.group.commit_pending(&tablet.device).unwrap();
    world.server.accept(&first);
    phone.group.confirm(&phone.device).unwrap();
    assert!(world.server.takes(&second.commit).is_err());
    tablet.group.discard(&tablet.device).unwrap();
    tablet.follow(&first.commit, first.ring.as_deref());
    for seat in [phone, tablet] {
        assert!(!seat.has(MAC));
        assert!(!seat.group.owes_commit(&seat.device).unwrap());
        seat.reads_to_the_end();
        assert!(seat.say("m1", "x").is_ok());
    }
}

/// A change made before the device heard of the revocation is still on its way: it goes as it was made, byte for byte.
/// Its version reaches the revoked device too, so nothing is sealed with it.
#[test]
fn a_change_made_before_is_taken_and_not_written_with() {
    let mut world = World::new(true);
    let mut phone = world.phone;
    let made = phone.group.rotate(&phone.device).unwrap();
    phone
        .device
        .note_revoked(&world.alice.revokes(MAC))
        .unwrap();
    let mut phone = phone.restarted();
    let again = phone.group.unsent().unwrap().outgoing;
    assert_eq!(again.commit, made.commit);
    world.server.accept(&made);
    phone.group.confirm(&phone.device).unwrap();
    let mut mac = world.mac.unwrap();
    mac.follow(&made.commit, made.ring.as_deref());
    phone.hands_on_nothing(&world.alice);
    let removal = phone.group.commit_pending(&phone.device).unwrap();
    world.server.accept(&removal);
    phone.group.confirm(&phone.device).unwrap();
    phone.reads_to_the_end();
    let words = phone.say("m1", "уже без него").unwrap();
    let _ = mac.group.process(&mac.device, &removal.commit);
    assert!(mac.read("m1", "alice", &words).is_err());
}

/// The server lets a removed device back in, again and again, and Bob's phone, which knows of no revocation, hands it
/// the keys. Alice's phone takes that too, hands on nothing, and puts it out: what Bob says then is not for it. Had it
/// refused, nobody could have.
#[test]
fn a_removed_device_that_is_let_back_in_goes_again() {
    let mut world = World::new(true);
    let (mut phone, mut bobs) = (world.phone, world.bobs);
    let mut mac = world.mac.unwrap();
    phone
        .device
        .note_revoked(&world.alice.revokes(MAC))
        .unwrap();
    for round in 0..3 {
        let removal = phone.group.commit_pending(&phone.device).unwrap();
        world.server.accept(&removal);
        phone.group.confirm(&phone.device).unwrap();
        bobs.follow(&removal.commit, removal.ring.as_deref());
        assert!(!phone.has(MAC) && !bobs.has(MAC), "{round}");
        let secret = bobs.say(&format!("b{round}"), "не для него").unwrap();
        assert_eq!(
            phone.read(&format!("b{round}"), "bob", &secret).unwrap(),
            "не для него"
        );
        assert!(
            mac.read(&format!("b{round}"), "bob", &secret).is_err(),
            "{round}"
        );

        let path = mac.path.clone();
        drop(mac);
        let device = Device::open(&path, &STORAGE_KEY).unwrap();
        let mut old = Group::load(&device, b"chat").unwrap();
        old.delete(&device).unwrap();
        let (group, back) = Group::join_external(&device, &world.server.group_info).unwrap();
        world.server.accept(&back);
        mac = Seat {
            path,
            device,
            group,
        };
        mac.group.sent(&mac.device).unwrap();
        bobs.follow(&back.commit, None);
        let handed = bobs.group.seal_ring(&bobs.device).unwrap();
        mac.group.install_ring(&mac.device, &handed).unwrap();
        phone.follow(&back.commit, None);
        phone = phone.restarted();
        phone.hands_on_nothing(&world.alice);
        assert!(phone.group.owes_commit(&phone.device).unwrap());
    }
}

/// A device that comes into a group with a revoked one still in it, by a welcome or by itself, comes in. It writes
/// nothing until the revoked one is out, with the whole ring or only with one put together from the copies.
#[test]
fn a_new_device_comes_in_and_removes_it() {
    for (welcomed, with_ring) in [(true, true), (true, false), (false, false)] {
        let mut world = World::new(true);
        let copies: Vec<_> = {
            let phone = &world.phone;
            let address = [world.alice.address()];
            let copies = phone.group.key_copies(&phone.device, &address, 0).unwrap();
            copies.into_iter().map(|copy| copy.sealed).collect()
        };
        let (path, mut device) = world.server.device(&world.alice, 7);
        let package = device.key_package(false).unwrap();
        let mut join = None;
        let out = if welcomed {
            let phone = &mut world.phone;
            let out = phone.group.add_devices(&phone.device, &[package]).unwrap();
            phone.group.confirm(&phone.device).unwrap();
            world.server.accept(&out);
            Some(out)
        } else {
            None
        };
        device.note_revoked(&world.alice.revokes(MAC)).unwrap();
        let group = match &out {
            Some(out) => {
                let ring = with_ring.then(|| out.ring.as_deref().unwrap());
                Group::join_welcome(&device, out.welcome.as_deref().unwrap(), ring).unwrap()
            }
            None => {
                let (mut group, made) =
                    Group::join_external(&device, &world.server.group_info).unwrap();
                world.server.accept(&made);
                group.sent(&device).unwrap();
                join = Some(made);
                group
            }
        };
        if let Some(commit) = out.as_ref().or(join.as_ref()).map(|out| &out.commit) {
            world.bobs.follow(commit, None);
        }
        let mut seat = Seat {
            path,
            device,
            group,
        };
        assert!(seat.has(MAC) && seat.say("m1", "x").is_err());
        if with_ring {
            seat.hands_on_nothing(&world.alice);
        } else {
            let secret = CopySecret::of(&world.alice.account, "alice", 1).unwrap();
            let restored = seat
                .group
                .restore_ring(&seat.device, &secret, &copies, 1)
                .unwrap();
            assert!(restored.whole);
            assert!(seat.say("m1", "x").is_err());
            assert!(seat.group.seal_ring(&seat.device).is_err());
        }
        let removal = seat.group.commit_pending(&seat.device).unwrap();
        world.server.accept(&removal);
        seat.group.confirm(&seat.device).unwrap();
        seat.reads_to_the_end();
        world.bobs.follow(&removal.commit, removal.ring.as_deref());
        assert!(!seat.has(MAC) && !world.bobs.has(MAC));
        let words = seat.say("m1", "с нового").unwrap();
        assert_eq!(world.bobs.read("m1", "alice", &words).unwrap(), "с нового");
    }
}

/// A device adds no revoked one itself, by any of the ways to add one. What was made up by another key says nothing,
/// and another person's revoked device stops nothing here: only their own devices remove it.
#[test]
fn a_device_brings_in_no_revoked_one() {
    let mut world = World::new(false);
    let (_, gone) = world.server.device(&world.alice, MAC);
    let packages = [gone.key_package(false).unwrap()];
    let newer = Person::new("bob", 2);
    let (_, theirs) = world.server.device(&newer, 8);
    let their_packages = [theirs.key_package(false).unwrap()];
    let phone = &mut world.phone;
    let refused = Err(MlsError::Refused("a revoked device"));

    let forged = Revocation::issue(&newer.account, "alice", 1, [MAC; 16], 1).unwrap();
    assert!(phone.device.note_revoked(forged.to_bytes()).is_err());
    phone.group.add_devices(&phone.device, &packages).unwrap();
    phone.group.discard(&phone.device).unwrap();

    phone
        .device
        .note_revoked(&world.alice.revokes(MAC))
        .unwrap();
    phone.device.note_revoked(&newer.revokes(8)).unwrap();
    phone.device.note_revoked(&world.bob.revokes(BOBS)).unwrap();
    let added = phone.group.add_devices(&phone.device, &packages);
    assert_eq!(added.map(|_| ()), refused);
    let key = newer.account.public();
    let replaced = phone
        .group
        .replace_peer_key(&phone.device, "bob", 2, key, &their_packages);
    assert_eq!(replaced.map(|_| ()), refused);
    assert!(!phone.group.owes_commit(&phone.device).unwrap());
    phone.reads_to_the_end();
    assert!(phone.say("m1", "x").is_ok());
}

/// The account's own group keeps its notes and drafts by the same rule.
#[test]
fn notes_and_drafts_wait_too() {
    let mut server = Server::new();
    let alice = Person::new("alice", 1);
    let (_, mut phone) = server.device(&alice, PHONE);
    let owner = alice.entry(Role::Owner);
    let (mut group, out) = Group::create_own(&phone, b"own", owner).unwrap();
    server.create(&out.group_info);
    let (_, mac) = server.device(&alice, MAC);
    let package = mac.key_package(false).unwrap();
    let out = group.add_devices(&phone, &[package]).unwrap();
    server.accept(&out);
    group.confirm(&phone).unwrap();
    let seal = |group: &Group, phone: &Device, kind| {
        let sealed = group.seal_record(phone, kind, CONVERSATION, &[7; 16], b"draft");
        sealed.map(|_| ())
    };
    let kinds = [RecordKind::Message, RecordKind::Draft];
    for kind in kinds {
        assert_eq!(seal(&group, &phone, kind), Ok(()));
    }
    phone.note_revoked(&alice.revokes(MAC)).unwrap();
    for kind in kinds {
        assert_eq!(seal(&group, &phone, kind), Err(STILL_HERE));
    }
    let removal = group.commit_pending(&phone).unwrap();
    server.accept(&removal);
    group.confirm(&phone).unwrap();
    for kind in kinds {
        assert_eq!(seal(&group, &phone, kind), Err(NOT_READ));
    }
    let known = group.catching_up(&phone);
    assert!(group.caught_up(&phone, known).unwrap());
    for kind in kinds {
        assert_eq!(seal(&group, &phone, kind), Ok(()));
    }
}

/// A device came in and got the keys, and was revoked, and this one has read none of it: it is not in the group as this
/// device knows it, and opens what is sealed with the keys it has. Nothing is, until the log is read to its end — all
/// of it after the revocation was heard of.
#[test]
fn nothing_is_sealed_before_the_group_is_read_since_the_revocation() {
    for restarts in [false, true] {
        let mut world = World::new(false);
        let (mut phone, mut bobs) = (world.phone, world.bobs);
        let (path, device) = world.server.device(&world.alice, MAC);
        let (group, join) = Group::join_external(&device, &world.server.group_info).unwrap();
        world.server.accept(&join);
        let mut mac = Seat {
            path,
            device,
            group,
        };
        mac.group.sent(&mac.device).unwrap();
        bobs.follow(&join.commit, None);
        let ring = bobs.group.seal_ring(&bobs.device).unwrap();
        mac.group.install_ring(&mac.device, &ring).unwrap();
        let before = phone.say("m0", "до отзыва").unwrap();
        assert_eq!(mac.read("m0", "alice", &before).unwrap(), "до отзыва");

        // The app was reading the log when it heard: the answer may be from before.
        let reading = phone.group.catching_up(&phone.device);
        let revocation = world.alice.revokes(MAC);
        phone.device.note_revoked(&revocation).unwrap();
        assert!(!phone.has(MAC));
        phone.hands_on_nothing_as(&world.alice, &NOT_READ);
        assert!(!phone.group.caught_up(&phone.device, reading).unwrap());
        phone.hands_on_nothing_as(&world.alice, &NOT_READ);
        if restarts {
            phone = phone.restarted();
            phone.hands_on_nothing_as(&world.alice, &NOT_READ);
        }
        // It cannot say that it knew of more than it does.
        let known = phone.group.catching_up(&phone.device);
        assert_eq!((reading, known), (0, 1));
        let more = phone.group.caught_up(&phone.device, known + 1);
        let too_many = MlsError::Invalid("more revocations than there are");
        assert_eq!(more, Err(too_many));

        phone.follow(&join.commit, None);
        assert!(phone.group.caught_up(&phone.device, known).unwrap());
        assert!(!phone.group.caught_up(&phone.device, known).unwrap());
        if restarts {
            phone = phone.restarted();
        }
        phone.hands_on_nothing(&world.alice);
        let removal = phone.group.commit_pending(&phone.device).unwrap();
        world.server.accept(&removal);
        phone.group.confirm(&phone.device).unwrap();
        let words = phone.say("m1", "не для него").unwrap();
        bobs.follow(&removal.commit, removal.ring.as_deref());
        assert_eq!(bobs.read("m1", "alice", &words).unwrap(), "не для него");
        let _ = mac.group.process(&mac.device, &removal.commit);
        assert!(mac.read("m1", "alice", &words).is_err());

        // The same revocation again is no news, and the next one is; another person's is not this account's. A group
        // made now knows of both.
        phone.device.note_revoked(&revocation).unwrap();
        phone.device.note_revoked(&world.bob.revokes(9)).unwrap();
        assert!(phone.say("m2", "x").is_ok());
        phone.device.note_revoked(&world.alice.revokes(9)).unwrap();
        phone.hands_on_nothing_as(&world.alice, &NOT_READ);
        let owner = world.alice.entry(Role::Owner);
        let (own, _) = Group::create_own(&phone.device, b"own", owner).unwrap();
        assert!(own.seal_content(&phone.device, b"entry", b"note").is_ok());
        // What was read stays read when the app starts anew.
        phone.reads_to_the_end();
        let phone = phone.restarted();
        assert!(phone.say("m3", "x").is_ok());
    }
}

/// A welcome waited while the group went on: whoever comes in by it with a revocation known reads the log first.
#[test]
fn a_late_welcome_is_read_on_from_first() {
    let mut world = World::new(false);
    let (path, mut device) = world.server.device(&world.alice, 7);
    let package = device.key_package(false).unwrap();
    let phone = &mut world.phone;
    let out = phone.group.add_devices(&phone.device, &[package]).unwrap();
    device.note_revoked(&world.alice.revokes(MAC)).unwrap();
    let welcome = out.welcome.as_deref().unwrap();
    let group = Group::join_welcome(&device, welcome, out.ring.as_deref()).unwrap();
    let mut seat = Seat {
        path,
        device,
        group,
    };
    assert!(!seat.has(MAC));
    seat.hands_on_nothing_as(&world.alice, &NOT_READ);
    seat.reads_to_the_end();
    assert!(seat.say("m1", "x").is_ok());
}

/// Anyone can give their device the id of someone else's. Bob's with the id of Alice's revoked one is not hers: it
/// stops nothing, and she owes nothing for it.
#[test]
fn another_persons_device_with_the_same_id_is_not_it() {
    let mut world = World::new(false);
    let (_, same) = world.server.device(&world.bob, MAC);
    let package = same.key_package(false).unwrap();
    let bobs = &mut world.bobs;
    let out = bobs.group.add_devices(&bobs.device, &[package]).unwrap();
    world.server.accept(&out);
    let mut phone = world.phone;
    phone
        .device
        .note_revoked(&world.alice.revokes(MAC))
        .unwrap();
    phone.follow(&out.commit, out.ring.as_deref());
    phone.reads_to_the_end();
    assert!(phone.has(MAC));
    assert!(!phone.group.owes_commit(&phone.device).unwrap());
    assert!(phone.say("m1", "x").is_ok());
    let rotated = phone.group.rotate(&phone.device).unwrap();
    world.server.accept(&rotated);
    phone.group.confirm(&phone.device).unwrap();
    assert!(phone.has(MAC));
}

/// Nor the other way round: Bob revokes a device of his with the id of Alice's tablet, and hers stays what it was.
#[test]
fn another_persons_revocation_of_the_same_id_is_not_of_it() {
    let mut world = World::new(false);
    let phone = &mut world.phone;
    let revocation = world.bob.revokes(TABLET);
    phone.device.note_revoked(&revocation).unwrap();
    assert!(!phone.group.owes_commit(&phone.device).unwrap());
    assert!(phone.say("m1", "x").is_ok());
    // Not even once one of Alice's own is revoked as well.
    phone
        .device
        .note_revoked(&world.alice.revokes(MAC))
        .unwrap();
    phone.reads_to_the_end();
    assert!(!phone.group.owes_commit(&phone.device).unwrap());
    assert!(phone.say("m2", "x").is_ok());
    let out = phone.group.rotate(&phone.device).unwrap();
    world.server.accept(&out);
    phone.group.confirm(&phone.device).unwrap();
    assert!(phone.has(TABLET));
}

/// Coming in by itself removes nobody, not even what the device was before: neither the server nor any member takes
/// that, and a device that cannot follow does not put itself back by it (RFC 9750, 5.3).
#[test]
fn a_member_does_not_join_anew() {
    let mut world = World::new(true);
    let path = world.phone.path.clone();
    drop(world.phone);
    let device = Device::open(&path, &STORAGE_KEY).unwrap();
    // Overwriting an existing local group is refused before touching SQLite (prevents state/ring rollback).
    assert_eq!(
        Group::join_external(&device, &world.server.group_info)
            .map(|_| ())
            .unwrap_err(),
        MlsError::State("group already exists")
    );
    // Even if the device deletes its local copy and tries to re-enter with the same leaf, server and peers refuse.
    Group::load(&device, world.bobs.group.group_id())
        .unwrap()
        .delete(&device)
        .unwrap();
    let (_, again) = Group::join_external(&device, &world.server.group_info).unwrap();
    let reason = "an external commit that removes devices";
    let answer = world.server.takes(&again.commit).unwrap_err();
    assert!(answer.contains(reason), "{answer}");
    for seat in [&mut world.tablet, &mut world.bobs] {
        let taken = seat.group.process(&seat.device, &again.commit);
        assert_eq!(taken, Err(MlsError::Refused(reason)));
    }
}

/// A device that was revoked itself still reads, and hands on nothing.
#[test]
fn a_device_that_was_revoked_itself_only_reads() {
    let mut world = World::new(true);
    let mut mac = world.mac.unwrap();
    mac.device.note_revoked(&world.alice.revokes(MAC)).unwrap();
    let words = world.bobs.say("m1", "ещё видно").unwrap();
    assert_eq!(mac.read("m1", "bob", &words).unwrap(), "ещё видно");
    mac.hands_on_nothing(&world.alice);
    let rotated = mac.group.rotate(&mac.device).map(|_| ());
    assert_eq!(rotated, Err(MlsError::State("this device was revoked")));
    let out = world.phone.group.rotate(&world.phone.device).unwrap();
    world.server.accept(&out);
    mac.follow(&out.commit, None);
}

/// Every commit that breaks the rules is refused by the server and by each member alike, whether or not the member
/// knows that its author, or a device it names, was revoked; and the group stays where it was.
#[test]
fn the_server_and_every_member_refuse_the_same_commits() {
    for knows in [false, true] {
        let mut world = World::new(true);
        let carol = Person::new("carol", 1);
        let (_, carols) = world.server.device(&carol, 9);
        let packages = [carols.key_package(false).unwrap()];
        let (mine, theirs) = (
            world.alice.entry(Role::Member),
            world.bob.entry(Role::Member),
        );
        let newer = Person::new("alice", 2);
        let roster = |purpose, accounts| Roster::new(purpose, accounts, Vec::new()).unwrap();
        type Forged = (Option<Roster>, Vec<Vec<u8>>, Vec<[u8; 16]>);
        let forged: Vec<(&str, Forged)> = vec![
            (
                "someone else's device",
                (None, Vec::new(), vec![[BOBS; 16]]),
            ),
            ("a stranger", (None, packages.to_vec(), Vec::new())),
            (
                "another person",
                (
                    Some(roster(
                        Purpose::Conversation,
                        vec![mine.clone(), carol.entry(Role::Member)],
                    )),
                    packages.to_vec(),
                    vec![[BOBS; 16]],
                ),
            ),
            (
                "another purpose",
                (
                    Some(roster(
                        Purpose::Folder,
                        vec![world.alice.entry(Role::Owner), theirs.clone()],
                    )),
                    Vec::new(),
                    Vec::new(),
                ),
            ),
            (
                "their own key",
                (
                    Some(roster(
                        Purpose::Conversation,
                        vec![mine.rekeyed(2, newer.account.public()), theirs],
                    )),
                    Vec::new(),
                    vec![[PHONE; 16], [TABLET; 16]],
                ),
            ),
        ];
        if knows {
            let (alices, bobs) = (world.alice.revokes(MAC), world.bob.revokes(BOBS));
            for seat in [&mut world.phone, &mut world.tablet, &mut world.bobs] {
                // Neither of their own revocations is told to Bob's phone: it would be of itself.
                seat.device.note_revoked(&alices).unwrap();
                if seat.device.note_revoked(&bobs).is_err() {
                    panic!("a revocation by its own key");
                }
            }
        }
        let mut refused = 0;
        for (what, (roster, packages, removes)) in forged {
            let mac = world.mac.as_mut().unwrap();
            let out = mac
                .group
                .forge(&mac.device, roster, &packages, &removes)
                .unwrap();
            refused += 1;
            let what = format!("{what}, knows: {knows}");
            let answer = world.server.takes(&out.commit).unwrap_err();
            for seat in [&mut world.phone, &mut world.tablet, &mut world.bobs] {
                let epoch = seat.group.epoch();
                let Err(MlsError::Refused(reason)) = seat.group.process(&seat.device, &out.commit)
                else {
                    panic!("{what}: taken, or refused for another reason")
                };
                assert!(answer.contains(reason), "{what}: {answer}, {reason}");
                assert_eq!(seat.group.epoch(), epoch, "{what}");
            }
            let mac = world.mac.as_mut().unwrap();
            mac.group.discard(&mac.device).unwrap();
        }
        assert_eq!(refused, 5);
        // And an honest one is everyone's.
        let mac = world.mac.as_mut().unwrap();
        let out = mac.group.rotate(&mac.device).unwrap();
        world.server.accept(&out);
        for seat in [&mut world.phone, &mut world.tablet, &mut world.bobs] {
            seat.follow(&out.commit, out.ring.as_deref());
        }
    }
}
