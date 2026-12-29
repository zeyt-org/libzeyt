// SPDX-License-Identifier: Apache-2.0
//! Personal chats and an account's own group on virtual devices: who reads what,
//! who can write as whom, what a changed client and the server cannot do.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::types::SignatureScheme;
use zeyt_keys::{AccountSecret, DeviceCert, DeviceCertFields, DeviceKind, Revocation};
use zeyt_mls::{
    Device, DeviceSigner, Group, Incoming, MlsError, Outgoing, Purpose, RecordKind, Role, Roster,
    RosterEntry,
};

const CHAT: &[u8] = b"chat-alice-bob-1";
const CONVERSATION: i64 = 7_001;
const STORAGE_KEY: [u8; 32] = [0x5a; 32];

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

    /// The same person after losing every device and the recovery code: a new account key.
    fn with_new_key(&self) -> Self {
        Self {
            id: self.id.clone(),
            account: AccountSecret::generate().unwrap(),
            version: self.version + 1,
        }
    }

    fn entry(&self, role: Role) -> RosterEntry {
        RosterEntry::new(self.id.clone(), self.version, self.account.public(), role)
    }

    fn device(&self, server: &Server, number: u8) -> Device {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!("zeyt-chat-tests-{}", std::process::id()));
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
        Device::create(&path, &STORAGE_KEY, signer, cert.to_bytes(), &server.key()).unwrap()
    }
}

/// One device's view of a chat.
struct Seat {
    device: Device,
    group: Group,
}

impl Seat {
    fn say(&self, id: &str, text: &str) -> Vec<u8> {
        self.group
            .seal_record(
                &self.device,
                RecordKind::Message,
                CONVERSATION,
                id.as_bytes(),
                text.as_bytes(),
            )
            .unwrap()
            .1
    }

    fn read(&self, id: &str, author: &str, block: &[u8]) -> Result<String, MlsError> {
        self.read_at(id, author, 1_000, block)
    }

    fn read_at(&self, id: &str, author: &str, at: u64, block: &[u8]) -> Result<String, MlsError> {
        self.group
            .open_record(
                &self.device,
                RecordKind::Message,
                CONVERSATION,
                id.as_bytes(),
                author,
                at,
                block,
            )
            .map(|opened| String::from_utf8(opened.content).unwrap())
    }
}

/// The server accepted the author's commit: the author merges it; the others process it and take its ring.
fn deliver(author: &mut Seat, others: &mut [&mut Seat], out: &Outgoing) {
    author.group.confirm(&author.device).unwrap();
    for seat in others.iter_mut() {
        assert!(matches!(
            seat.group.process(&seat.device, &out.commit).unwrap(),
            Incoming::Commit { .. }
        ));
        seat.group
            .install_ring(&seat.device, out.ring.as_deref().unwrap())
            .unwrap();
    }
}

/// Alice (phone 1) and Bob (phone 2, Mac 3) in a personal chat Alice's phone started.
struct World {
    server: Server,
    alice: Person,
    bob: Person,
    alice_phone: Seat,
    bob_phone: Seat,
    bob_mac: Seat,
    /// The group info of the current epoch, as the server keeps it.
    group_info: Vec<u8>,
}

impl World {
    fn new() -> Self {
        let server = Server::new();
        let alice = Person::new("alice");
        let bob = Person::new("bob");
        let alice_device = alice.device(&server, 1);
        let bob_phone = bob.device(&server, 2);
        let bob_mac = bob.device(&server, 3);
        let (mut group, _) = Group::create_conversation(
            &alice_device,
            CHAT,
            alice.entry(Role::Member),
            bob.entry(Role::Member),
        )
        .unwrap();
        let packages = vec![
            bob_phone.key_package(false).unwrap(),
            bob_mac.key_package(false).unwrap(),
        ];
        let out = group.add_devices(&alice_device, &packages).unwrap();
        group.confirm(&alice_device).unwrap();
        let join = |device: Device| {
            let group =
                Group::join_welcome(&device, out.welcome.as_ref().unwrap(), out.ring.as_deref())
                    .unwrap();
            Seat { device, group }
        };
        Self {
            bob_phone: join(bob_phone),
            bob_mac: join(bob_mac),
            alice_phone: Seat {
                device: alice_device,
                group,
            },
            server,
            alice,
            bob,
            group_info: out.group_info,
        }
    }
}

#[test]
fn a_personal_chat_is_read_by_the_devices_of_its_two_people() {
    let world = World::new();
    let roster = world.alice_phone.group.roster().unwrap();
    assert_eq!(roster.purpose(), Purpose::Conversation);
    assert_eq!(roster.accounts().len(), 2);

    let hello = world.alice_phone.say("m1", "привет");
    assert_eq!(
        world.bob_phone.read("m1", "alice", &hello).unwrap(),
        "привет"
    );
    assert_eq!(world.bob_mac.read("m1", "alice", &hello).unwrap(), "привет");
    assert_eq!(
        world.alice_phone.read("m1", "alice", &hello).unwrap(),
        "привет"
    );
    let answer = world.bob_mac.say("m2", "и вам");
    assert_eq!(
        world.alice_phone.read("m2", "bob", &answer).unwrap(),
        "и вам"
    );

    // The server says Bob wrote Alice's message, or moves it to another id or chat.
    assert!(matches!(
        world.bob_phone.read("m1", "bob", &hello),
        Err(MlsError::Unverified(_))
    ));
    assert!(matches!(
        world.bob_phone.read("m1", "carol", &hello),
        Err(MlsError::Unverified(_))
    ));
    assert_eq!(
        world.bob_phone.read("m9", "alice", &hello),
        Err(MlsError::Undecryptable)
    );
    assert_eq!(
        world.bob_phone.group.open_record(
            &world.bob_phone.device,
            RecordKind::Message,
            CONVERSATION + 1,
            b"m1",
            "alice",
            1_000,
            &hello
        ),
        Err(MlsError::Undecryptable)
    );

    // A notice and a reaction are records of their own kinds: neither passes for a message.
    for kind in [RecordKind::Notice, RecordKind::Reaction] {
        let (_, block) = world
            .alice_phone
            .group
            .seal_record(&world.alice_phone.device, kind, CONVERSATION, b"m1", b"x")
            .unwrap();
        let opened = world
            .bob_phone
            .group
            .open_record(
                &world.bob_phone.device,
                kind,
                CONVERSATION,
                b"m1",
                "alice",
                1_000,
                &block,
            )
            .unwrap();
        assert_eq!(opened.content, b"x");
        assert_eq!(opened.device_id, [1; 16]);
        assert_eq!(
            world.bob_phone.read("m1", "alice", &block),
            Err(MlsError::Undecryptable)
        );
    }
    // Drafts are the account's own, not the chat's.
    assert!(matches!(
        world.alice_phone.group.seal_record(
            &world.alice_phone.device,
            RecordKind::Draft,
            CONVERSATION,
            b"d1",
            b"x"
        ),
        Err(MlsError::Invalid(_))
    ));
    // So are personal names.
    assert!(matches!(
        world.alice_phone.group.seal_record(
            &world.alice_phone.device,
            RecordKind::Contact,
            0,
            b"c1",
            b"x"
        ),
        Err(MlsError::Invalid(_))
    ));
}

#[test]
fn nobody_else_joins_a_personal_chat() {
    let mut world = World::new();
    let carol = Person::new("carol");
    let carol_phone = carol.device(&world.server, 9);
    let package = carol_phone.key_package(false).unwrap();

    // This crate's own calls refuse.
    assert!(matches!(
        world.alice_phone.group.add_people(
            &world.alice_phone.device,
            vec![carol.entry(Role::Member)],
            std::slice::from_ref(&package)
        ),
        Err(MlsError::Refused(_))
    ));
    assert!(
        world
            .alice_phone
            .group
            .add_devices(&world.alice_phone.device, std::slice::from_ref(&package))
            .is_err()
    );
    // A roster of a personal chat is two members, whatever the client: three accounts, an owner or an agent are not one.
    let two = |a: Role, b: Role| vec![world.alice.entry(a), world.bob.entry(b)];
    assert!(
        Roster::new(
            Purpose::Conversation,
            two(Role::Member, Role::Member),
            vec![]
        )
        .is_ok()
    );
    assert!(
        Roster::new(
            Purpose::Conversation,
            two(Role::Owner, Role::Member),
            vec![]
        )
        .is_err()
    );
    assert!(
        Roster::new(
            Purpose::Conversation,
            two(Role::Member, Role::Member),
            vec![[7; 16]]
        )
        .is_err()
    );
    let mut three = two(Role::Member, Role::Member);
    three.push(carol.entry(Role::Member));
    assert!(Roster::new(Purpose::Conversation, three, vec![]).is_err());
    assert!(
        Roster::new(
            Purpose::Conversation,
            vec![world.alice.entry(Role::Member)],
            vec![]
        )
        .is_err()
    );

    // A changed client of Alice turns the chat into a folder she owns and lets Carol in: every device refuses, and
    // the chat stays as it was. (Swapping Bob for Carol: `a_member_cannot_swap_the_other_person`.)
    let widened = Roster::new(
        Purpose::Folder,
        vec![
            world.alice.entry(Role::Owner),
            world.bob.entry(Role::Member),
            carol.entry(Role::Member),
        ],
        vec![],
    )
    .unwrap();
    let out = world
        .alice_phone
        .group
        .forge(&world.alice_phone.device, Some(widened), &[package], &[])
        .unwrap();
    assert_eq!(
        world
            .bob_phone
            .group
            .process(&world.bob_phone.device, &out.commit),
        Err(MlsError::Refused("a group's purpose changed"))
    );
    assert_eq!(world.bob_phone.group.epoch(), 1);
    assert_eq!(world.bob_phone.group.roster().unwrap().accounts().len(), 2);
}

#[test]
fn a_member_cannot_swap_the_other_person() {
    // Alice (phone 1, Mac 4) and Bob: Alice's phone swaps Bob for Carol, and Alice's own Mac — which stays — refuses.
    let mut world = World::new();
    let alice_mac = world.alice.device(&world.server, 4);
    let out = world
        .alice_phone
        .group
        .add_devices(
            &world.alice_phone.device,
            &[alice_mac.key_package(false).unwrap()],
        )
        .unwrap();
    let mut mac = Seat {
        group: Group::join_welcome(
            &alice_mac,
            out.welcome.as_ref().unwrap(),
            out.ring.as_deref(),
        )
        .unwrap(),
        device: alice_mac,
    };
    deliver(
        &mut world.alice_phone,
        &mut [&mut world.bob_phone, &mut world.bob_mac],
        &out,
    );

    let carol = Person::new("carol");
    let carol_phone = carol.device(&world.server, 9);
    let swapped = Roster::new(
        Purpose::Conversation,
        vec![world.alice.entry(Role::Member), carol.entry(Role::Member)],
        vec![],
    )
    .unwrap();
    let out = world
        .alice_phone
        .group
        .forge(
            &world.alice_phone.device,
            Some(swapped),
            &[carol_phone.key_package(false).unwrap()],
            &[[2; 16], [3; 16]],
        )
        .unwrap();
    assert_eq!(
        mac.group.process(&mac.device, &out.commit),
        Err(MlsError::Refused("a member added or changed an account"))
    );
    assert_eq!(mac.group.epoch(), 2);
}

#[test]
fn a_new_phone_joins_by_itself_and_reads_the_whole_history() {
    let mut world = World::new();
    let first = world.alice_phone.say("m1", "первое");
    let second = world.bob_phone.say("m2", "второе");

    let new_phone = world.bob.device(&world.server, 5);
    let (group, out) = Group::join_external(&new_phone, &world.group_info).unwrap();
    let mut new_phone = Seat {
        device: new_phone,
        group,
    };
    for seat in [
        &mut world.alice_phone,
        &mut world.bob_phone,
        &mut world.bob_mac,
    ] {
        seat.group.process(&seat.device, &out.commit).unwrap();
    }
    // Any member seals the ring for the newcomer's epoch.
    let ring = world
        .alice_phone
        .group
        .seal_ring(&world.alice_phone.device)
        .unwrap();
    assert_eq!(
        new_phone.read("m1", "alice", &first),
        Err(MlsError::State("no ring yet"))
    );
    new_phone
        .group
        .install_ring(&new_phone.device, &ring)
        .unwrap();
    assert_eq!(new_phone.read("m1", "alice", &first).unwrap(), "первое");
    assert_eq!(new_phone.read("m2", "bob", &second).unwrap(), "второе");
    let third = new_phone.say("m3", "с нового телефона");
    assert_eq!(
        world.alice_phone.read("m3", "bob", &third).unwrap(),
        "с нового телефона"
    );
}

#[test]
fn a_removed_device_reads_nothing_new_and_writes_nothing_new() {
    let mut world = World::new();
    let before = world.bob_mac.say("m1", "до отзыва");

    // Bob ends the Mac's session: the server proposes its removal, Alice's phone commits it.
    let leaf = world
        .alice_phone
        .group
        .leaf_index(&[3; 16])
        .unwrap()
        .unwrap();
    let proposal = world.server.propose_remove(&world.alice_phone.group, leaf);
    for seat in [
        &mut world.alice_phone,
        &mut world.bob_phone,
        &mut world.bob_mac,
    ] {
        assert_eq!(
            seat.group.process(&seat.device, &proposal).unwrap(),
            Incoming::Proposal
        );
    }
    let out = world
        .alice_phone
        .group
        .commit_pending(&world.alice_phone.device)
        .unwrap();
    deliver(&mut world.alice_phone, &mut [&mut world.bob_phone], &out);

    let after = world.alice_phone.say("m2", "после отзыва");
    assert_eq!(
        world.bob_phone.read("m2", "alice", &after).unwrap(),
        "после отзыва"
    );
    // The Mac never learns the new ring version.
    assert!(
        world
            .bob_mac
            .group
            .install_ring(&world.bob_mac.device, out.ring.as_deref().unwrap())
            .is_err()
    );
    assert_eq!(
        world.bob_mac.read("m2", "alice", &after),
        Err(MlsError::Mismatch("ring version"))
    );

    // The notification extension keeps only the notice keys a new message may come with: the version made at the
    // removal. What the Mac seals with the old one opens no notification on Alice's phone.
    let kept = world.alice_phone.group.notice_keys().unwrap();
    assert_eq!(
        kept.iter().map(|(version, _)| *version).collect::<Vec<_>>(),
        [2]
    );
    let (old_version, forged) = world
        .bob_mac
        .group
        .seal_record(
            &world.bob_mac.device,
            RecordKind::Notice,
            CONVERSATION,
            b"m3",
            b"x",
        )
        .unwrap();
    assert_eq!(old_version, 1);
    let place = zeyt_content::Place {
        kind: RecordKind::Notice,
        group_id: CHAT,
        conversation_id: CONVERSATION,
        entry_id: b"m3",
    };
    for (_, key) in &kept {
        assert!(
            zeyt_content::open(&place, zeyt_content::Secret::NoticeRoot(key), &forged).is_err()
        );
    }
    // An honest device's notice of the new version opens.
    let (_, honest) = world
        .bob_phone
        .group
        .seal_record(
            &world.bob_phone.device,
            RecordKind::Notice,
            CONVERSATION,
            b"m3",
            b"x",
        )
        .unwrap();
    assert!(
        zeyt_content::open(
            &place,
            zeyt_content::Secret::NoticeRoot(&kept[0].1),
            &honest
        )
        .is_ok()
    );

    // Whoever took the Mac still has its key and the old ring, and writes with them.
    let stolen = world.bob_mac.say("m3", "я всё ещё Боб");
    let revocation = Revocation::issue(&world.bob.account, "bob", 1, [3; 16], 5_000).unwrap();
    for seat in [&mut world.alice_phone, &mut world.bob_phone] {
        seat.device.note_revoked(revocation.to_bytes()).unwrap();
    }
    // Recorded after the revocation: refused. What the Mac wrote before stays Bob's.
    assert_eq!(
        world.alice_phone.read_at("m3", "bob", 5_000, &stolen),
        Err(MlsError::Unverified("signed by a revoked device"))
    );
    assert_eq!(
        world
            .alice_phone
            .read_at("m1", "bob", 4_999, &before)
            .unwrap(),
        "до отзыва"
    );
    // Bob's own phone judges the same.
    assert_eq!(
        world
            .bob_phone
            .read_at("m1", "bob", 4_999, &before)
            .unwrap(),
        "до отзыва"
    );
    assert!(
        world
            .bob_phone
            .read_at("m3", "bob", 6_000, &stolen)
            .is_err()
    );
}

/// A device that comes after a removal gets the whole ring to read the history with, and cannot tell which of its
/// older versions the removed device knows: for notifications it keeps the key of the newest alone, however it came
/// by the ring.
#[test]
fn a_device_that_comes_later_keeps_no_notice_key_from_before_a_removal() {
    let mut world = World::new();
    let leaf = world
        .alice_phone
        .group
        .leaf_index(&[3; 16])
        .unwrap()
        .unwrap();
    let proposal = world.server.propose_remove(&world.alice_phone.group, leaf);
    for seat in [&mut world.alice_phone, &mut world.bob_phone] {
        seat.group.process(&seat.device, &proposal).unwrap();
    }
    let out = world
        .alice_phone
        .group
        .commit_pending(&world.alice_phone.device)
        .unwrap();
    deliver(&mut world.alice_phone, &mut [&mut world.bob_phone], &out);
    let versions = |group: &Group| -> Vec<u32> {
        let keys = group.notice_keys().unwrap();
        keys.iter().map(|(version, _)| *version).collect()
    };
    assert_eq!(versions(&world.bob_phone.group), [2]);

    // A new phone joins by itself and takes the ring a member seals for its epoch: versions 1 and 2.
    let device = world.bob.device(&world.server, 5);
    let (group, join) = Group::join_external(&device, &out.group_info).unwrap();
    let mut new_phone = Seat { device, group };
    for seat in [&mut world.alice_phone, &mut world.bob_phone] {
        seat.group.process(&seat.device, &join.commit).unwrap();
    }
    assert!(versions(&new_phone.group).is_empty());
    let ring = world
        .alice_phone
        .group
        .seal_ring(&world.alice_phone.device)
        .unwrap();
    new_phone
        .group
        .install_ring(&new_phone.device, &ring)
        .unwrap();
    assert_eq!(new_phone.group.ring_version(), 2);
    assert_eq!(versions(&new_phone.group), [2]);
    // It is kept with the group.
    let loaded = Group::load(&new_phone.device, CHAT).unwrap();
    assert_eq!(versions(&loaded), [2]);

    // A tablet is added, and takes its welcome before the ring.
    let device = world.bob.device(&world.server, 6);
    let package = device.key_package(false).unwrap();
    let out = world
        .alice_phone
        .group
        .add_devices(&world.alice_phone.device, &[package])
        .unwrap();
    deliver(
        &mut world.alice_phone,
        &mut [&mut world.bob_phone, &mut new_phone],
        &out,
    );
    let mut tablet = Group::join_welcome(&device, out.welcome.as_ref().unwrap(), None).unwrap();
    assert!(versions(&tablet).is_empty());
    tablet
        .install_ring(&device, out.ring.as_deref().unwrap())
        .unwrap();
    assert_eq!(tablet.ring_version(), 2);
    assert_eq!(versions(&tablet), [2]);
    assert_eq!(versions(&Group::load(&device, CHAT).unwrap()), [2]);
}

#[test]
fn a_planned_refresh_makes_a_new_ring_version() {
    let mut world = World::new();
    let old = world.alice_phone.say("m1", "старое");
    let out = world
        .bob_phone
        .group
        .rotate(&world.bob_phone.device)
        .unwrap();
    world
        .bob_phone
        .group
        .confirm(&world.bob_phone.device)
        .unwrap();
    for seat in [&mut world.alice_phone, &mut world.bob_mac] {
        seat.group.process(&seat.device, &out.commit).unwrap();
    }
    let (version, new) = world
        .bob_phone
        .group
        .seal_record(
            &world.bob_phone.device,
            RecordKind::Message,
            CONVERSATION,
            b"m2",
            "новое".as_bytes(),
        )
        .unwrap();
    assert_eq!(version, 2);
    // Until a device takes the epoch's ring it lacks the version; then it reads both.
    assert_eq!(
        world.alice_phone.read("m2", "bob", &new),
        Err(MlsError::Mismatch("ring version"))
    );
    world
        .alice_phone
        .group
        .install_ring(&world.alice_phone.device, out.ring.as_deref().unwrap())
        .unwrap();
    assert_eq!(world.alice_phone.read("m2", "bob", &new).unwrap(), "новое");
    assert_eq!(
        world.alice_phone.read("m1", "alice", &old).unwrap(),
        "старое"
    );
    // A ring stolen before the refresh (the Mac never took the new one) does not open what came after.
    assert_eq!(
        world.bob_mac.read("m2", "bob", &new),
        Err(MlsError::Mismatch("ring version"))
    );
}

#[test]
fn a_new_account_key_starts_over_until_history_is_shared_on_purpose() {
    let mut world = World::new();
    let from_alice = world.alice_phone.say("m1", "от Алисы");
    let from_bob = world.bob_phone.say("m2", "от Боба");

    // Bob lost every device and his recovery code: a new account key, a new phone.
    let new_bob = world.bob.with_new_key();
    let new_phone = new_bob.device(&world.server, 6);

    // The new key does not let itself into the old chat: whoever took over Bob's mail and password gets nothing.
    assert!(matches!(
        Group::join_external(&new_phone, &world.group_info),
        Err(MlsError::Refused(_))
    ));

    // Alice's phone starts the next generation with the new key; the old chat's blocks do not open there.
    let (mut next, _) = Group::create_conversation(
        &world.alice_phone.device,
        b"chat-alice-bob-2",
        world.alice.entry(Role::Member),
        new_bob.entry(Role::Member),
    )
    .unwrap();
    let out = next
        .add_devices(
            &world.alice_phone.device,
            &[new_phone.key_package(false).unwrap()],
        )
        .unwrap();
    next.confirm(&world.alice_phone.device).unwrap();
    let next_bob = Group::join_welcome(
        &new_phone,
        out.welcome.as_ref().unwrap(),
        out.ring.as_deref(),
    )
    .unwrap();
    let (_, fresh) = next
        .seal_record(
            &world.alice_phone.device,
            RecordKind::Message,
            CONVERSATION,
            b"m3",
            b"new",
        )
        .unwrap();
    assert_eq!(
        next_bob
            .open_record(
                &new_phone,
                RecordKind::Message,
                CONVERSATION,
                b"m3",
                "alice",
                1_000,
                &fresh
            )
            .unwrap()
            .content,
        b"new"
    );
    assert!(
        next_bob
            .open_record(
                &new_phone,
                RecordKind::Message,
                CONVERSATION,
                b"m1",
                "alice",
                1_000,
                &from_alice
            )
            .is_err()
    );

    // Alice cannot hand the old chat to a key of her own, nor to a key that is not newer.
    assert!(matches!(
        world.alice_phone.group.replace_peer_key(
            &world.alice_phone.device,
            "alice",
            2,
            new_bob.account.public(),
            &[new_phone.key_package(false).unwrap()]
        ),
        Err(MlsError::Refused(_))
    ));
    assert!(matches!(
        world.alice_phone.group.replace_peer_key(
            &world.alice_phone.device,
            "bob",
            1,
            new_bob.account.public(),
            &[new_phone.key_package(false).unwrap()]
        ),
        Err(MlsError::Refused(_))
    ));

    // After comparing the safety code, Alice shares the history: the old key's devices leave, the new one comes in.
    let out = world
        .alice_phone
        .group
        .replace_peer_key(
            &world.alice_phone.device,
            "bob",
            new_bob.version,
            new_bob.account.public(),
            &[new_phone.key_package(false).unwrap()],
        )
        .unwrap();
    world
        .alice_phone
        .group
        .confirm(&world.alice_phone.device)
        .unwrap();
    let old_chat = Seat {
        group: Group::join_welcome(
            &new_phone,
            out.welcome.as_ref().unwrap(),
            out.ring.as_deref(),
        )
        .unwrap(),
        device: new_phone,
    };
    let roster = old_chat.group.roster().unwrap();
    let bob = roster.get("bob").unwrap();
    assert_eq!(bob.account_key, new_bob.account.public());
    assert_eq!(bob.previous_keys, vec![(1, world.bob.account.public())]);
    assert_eq!(old_chat.group.devices().unwrap().len(), 2);
    // The new phone reads the history, and what Bob's lost devices signed is still Bob's.
    assert_eq!(
        old_chat.read("m1", "alice", &from_alice).unwrap(),
        "от Алисы"
    );
    assert_eq!(old_chat.read("m2", "bob", &from_bob).unwrap(), "от Боба");
    assert_eq!(
        world.alice_phone.read("m2", "bob", &from_bob).unwrap(),
        "от Боба"
    );
    // Bob's old devices are out: they do not get the ring that follows.
    assert!(
        world
            .bob_phone
            .group
            .install_ring(&world.bob_phone.device, out.ring.as_deref().unwrap())
            .is_err()
    );
}

#[test]
fn a_changed_client_cannot_bend_a_key_replacement() {
    let mut world = World::new();
    let new_bob = world.bob.with_new_key();
    let new_phone = new_bob.device(&world.server, 6);
    let package = new_phone.key_package(false).unwrap();
    let bob_now = world.bob.entry(Role::Member);
    let roster = |bob: RosterEntry| {
        Roster::new(
            Purpose::Conversation,
            vec![world.alice.entry(Role::Member), bob],
            vec![],
        )
        .unwrap()
    };

    // The old key's devices stay beside the new key.
    let kept = roster(bob_now.rekeyed(2, new_bob.account.public()));
    let out = world
        .alice_phone
        .group
        .forge(
            &world.alice_phone.device,
            Some(kept),
            std::slice::from_ref(&package),
            &[],
        )
        .unwrap();
    assert!(matches!(
        world
            .bob_phone
            .group
            .process(&world.bob_phone.device, &out.commit),
        Err(MlsError::Refused(_))
    ));
    world
        .alice_phone
        .group
        .discard(&world.alice_phone.device)
        .unwrap();

    // The replaced key vanishes from the history, so what Bob signed would stop verifying — or pass for forged.
    let mut forgotten = bob_now.rekeyed(2, new_bob.account.public());
    forgotten.previous_keys.clear();
    let out = world
        .alice_phone
        .group
        .forge(
            &world.alice_phone.device,
            Some(roster(forgotten)),
            std::slice::from_ref(&package),
            &[[3; 16]],
        )
        .unwrap();
    assert_eq!(
        world
            .bob_phone
            .group
            .process(&world.bob_phone.device, &out.commit),
        Err(MlsError::Refused(
            "an account key replaced without its history"
        ))
    );
    world
        .alice_phone
        .group
        .discard(&world.alice_phone.device)
        .unwrap();

    // Bob's own device replaces Bob's key: a stolen device would hand the chat to a key of the thief.
    let own = roster(bob_now.rekeyed(2, new_bob.account.public()));
    let out = world
        .bob_mac
        .group
        .forge(&world.bob_mac.device, Some(own), &[package], &[[2; 16]])
        .unwrap();
    assert!(matches!(
        world
            .alice_phone
            .group
            .process(&world.alice_phone.device, &out.commit),
        Err(MlsError::Refused(_))
    ));
    assert_eq!(world.alice_phone.group.epoch(), 1);
}

#[test]
fn an_accounts_own_group_keeps_notes_and_drafts() {
    let server = Server::new();
    let alice = Person::new("alice");
    let phone = alice.device(&server, 1);
    let mac = alice.device(&server, 2);
    let (mut group, _) = Group::create_own(&phone, b"own-alice", alice.entry(Role::Owner)).unwrap();
    assert_eq!(group.roster().unwrap().purpose(), Purpose::Own);
    let out = group
        .add_devices(&phone, &[mac.key_package(false).unwrap()])
        .unwrap();
    group.confirm(&phone).unwrap();
    let mac_group =
        Group::join_welcome(&mac, out.welcome.as_ref().unwrap(), out.ring.as_deref()).unwrap();

    let (_, draft) = group
        .seal_record(
            &phone,
            RecordKind::Draft,
            CONVERSATION,
            &[7; 16],
            "черновик".as_bytes(),
        )
        .unwrap();
    let opened = mac_group
        .open_record(
            &mac,
            RecordKind::Draft,
            CONVERSATION,
            &[7; 16],
            "alice",
            1_000,
            &draft,
        )
        .unwrap();
    assert_eq!(opened.content, "черновик".as_bytes());
    // A personal name opens on the account's other devices, and never as a draft.
    let (_, name) = group
        .seal_record(&phone, RecordKind::Contact, 0, &[8; 16], "Мама".as_bytes())
        .unwrap();
    let opened = mac_group
        .open_record(&mac, RecordKind::Contact, 0, &[8; 16], "alice", 1_000, &name)
        .unwrap();
    assert_eq!(opened.content, "Мама".as_bytes());
    assert_eq!(
        mac_group.open_record(&mac, RecordKind::Draft, 0, &[8; 16], "alice", 1_000, &name),
        Err(MlsError::Undecryptable)
    );
    // A draft of one chat is not a draft of another.
    assert_eq!(
        mac_group.open_record(
            &mac,
            RecordKind::Draft,
            CONVERSATION + 1,
            &[7; 16],
            "alice",
            1_000,
            &draft
        ),
        Err(MlsError::Undecryptable)
    );
    let (_, note) = group
        .seal_record(&phone, RecordKind::Message, 42, b"n1", "заметка".as_bytes())
        .unwrap();
    assert!(
        mac_group
            .open_record(&mac, RecordKind::Message, 42, b"n1", "alice", 1_000, &note)
            .is_ok()
    );

    // Nobody else is ever in it.
    let bob = Person::new("bob");
    let bob_phone = bob.device(&server, 3);
    assert!(
        group
            .add_people(
                &phone,
                vec![bob.entry(Role::Member)],
                &[bob_phone.key_package(false).unwrap()]
            )
            .is_err()
    );
    assert!(Group::create_own(&phone, b"own-bob", bob.entry(Role::Owner)).is_err());
    assert!(Roster::new(Purpose::Own, vec![alice.entry(Role::Member)], vec![]).is_err());
}

#[test]
fn a_folder_holds_no_chat_records() {
    let server = Server::new();
    let alice = Person::new("alice");
    let phone = alice.device(&server, 1);
    let (group, _) = Group::create(&phone, b"folder", alice.entry(Role::Owner)).unwrap();
    assert!(matches!(
        group.seal_record(&phone, RecordKind::Message, 1, b"m1", b"x"),
        Err(MlsError::Invalid(_))
    ));
}

#[test]
fn a_notice_key_opens_the_notices_of_its_version_and_nothing_else() {
    let world = World::new();
    let alice = &world.alice_phone;
    let keys = world.bob_phone.group.notice_keys().unwrap();
    assert_eq!(keys.len(), 1, "one ring version so far");
    let (version, key) = &keys[0];
    let place = |kind| zeyt_content::Place {
        kind,
        group_id: CHAT,
        conversation_id: CONVERSATION,
        entry_id: b"m1",
    };
    let seal = |kind| {
        alice
            .group
            .seal_record(&alice.device, kind, CONVERSATION, b"m1", b"hello")
            .unwrap()
    };
    // What the notification extension does: the notice key alone, no ring and no group.
    let (sealed_with, notice) = seal(RecordKind::Notice);
    assert_eq!(sealed_with, *version);
    let opened = zeyt_content::open(
        &place(RecordKind::Notice),
        zeyt_content::Secret::NoticeRoot(key),
        &notice,
    )
    .unwrap();
    assert_eq!(opened.content, b"hello");
    // The message itself, a reaction, and a notice of another message stay shut to it.
    let (_, message) = seal(RecordKind::Message);
    assert!(
        zeyt_content::open(
            &place(RecordKind::Message),
            zeyt_content::Secret::NoticeRoot(key),
            &message
        )
        .is_err()
    );
    assert!(
        zeyt_content::open(
            &place(RecordKind::Notice),
            zeyt_content::Secret::NoticeRoot(key),
            &message
        )
        .is_err()
    );
    let other = zeyt_content::Place {
        entry_id: b"m2",
        ..place(RecordKind::Notice)
    };
    assert!(zeyt_content::open(&other, zeyt_content::Secret::NoticeRoot(key), &notice).is_err());
    // The ring key is not the notice key.
    assert!(
        zeyt_content::open(
            &place(RecordKind::Message),
            zeyt_content::Secret::Ring(key),
            &message
        )
        .is_err()
    );
}
