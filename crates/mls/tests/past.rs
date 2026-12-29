// SPDX-License-Identifier: Apache-2.0
//! The groups of an earlier account key on virtual devices: what still reads after the key is
//! replaced, on this device and on one that has the archive alone, and what is never taken from anyone.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::types::SignatureScheme;
use zeyt_keys::archive::PastCopyKey;
use zeyt_keys::copy::{CopyAddress, CopySecret};
use zeyt_keys::{AccountSecret, DeviceCert, DeviceCertFields, DeviceKind, Revocation};
use zeyt_mls::{
    Device, DeviceSigner, Group, KeyCopy, MlsError, Outgoing, PastGroup, RecordKind, Role,
    RosterEntry,
};

const CONVERSATION: i64 = 7_001;
const STORAGE_KEY: [u8; 32] = [0x5a; 32];

/// A person while their account key is of this version.
struct Person {
    id: &'static str,
    version: u32,
    account: AccountSecret,
}

impl Person {
    fn new(id: &'static str) -> Self {
        Self::with_key(id, 1)
    }

    fn with_key(id: &'static str, version: u32) -> Self {
        let account = AccountSecret::generate().unwrap();
        Self {
            id,
            version,
            account,
        }
    }

    /// The account key is replaced.
    fn rekeyed(&self) -> Self {
        Self::with_key(self.id, self.version + 1)
    }

    fn entry(&self, role: Role) -> RosterEntry {
        RosterEntry::new(self.id, self.version, self.account.public(), role)
    }

    fn address(&self) -> CopyAddress {
        let address = CopyAddress::issue(&self.account, self.id, self.version).unwrap();
        CopyAddress::parse(address.to_bytes()).unwrap()
    }

    fn secret(&self) -> CopySecret {
        CopySecret::of(&self.account, self.id, self.version).unwrap()
    }

    fn past_copy_key(&self) -> PastCopyKey {
        PastCopyKey::of(&self.account, self.id, self.version).unwrap()
    }

    fn revokes(&self, number: u8, at: u64) -> Vec<u8> {
        Revocation::issue(&self.account, self.id, self.version, [number; 16], at)
            .unwrap()
            .to_bytes()
            .to_vec()
    }
}

struct Phone {
    path: PathBuf,
    device: Device,
}

impl Phone {
    /// The app starts anew: only what is on disk is left.
    fn restarted(self) -> Self {
        drop(self.device);
        let device = Device::open(&self.path, &STORAGE_KEY).unwrap();
        Self {
            path: self.path,
            device,
        }
    }

    fn say(&self, group: &Group, id: &str, text: &str) -> Vec<u8> {
        let (entry, text) = (id.as_bytes(), text.as_bytes());
        let message = RecordKind::Message;
        let sealed = group.seal_record(&self.device, message, CONVERSATION, entry, text);
        sealed.unwrap().1
    }

    fn read(
        &self,
        group: &PastGroup,
        (id, author, at): (&str, &str, u64),
        block: &[u8],
    ) -> Result<String, MlsError> {
        let message = RecordKind::Message;
        group
            .open_record(
                &self.device,
                message,
                CONVERSATION,
                id.as_bytes(),
                author,
                at,
                block,
            )
            .map(|opened| String::from_utf8(opened.content).unwrap())
    }
}

/// What the server keeps of one chat, and its key.
struct Server {
    key: SignatureKeyPair,
    group_info: Vec<u8>,
    copies: Vec<KeyCopy>,
}

impl Server {
    fn new() -> Self {
        Self {
            key: SignatureKeyPair::new(SignatureScheme::ED25519).unwrap(),
            group_info: Vec::new(),
            copies: Vec::new(),
        }
    }

    fn phone(&self, person: &Person, number: u8) -> Phone {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!("zeyt-past-tests-{}", std::process::id()));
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
        Phone { path, device }
    }

    /// Alice's phone starts a chat with Bob's.
    fn chat(
        &mut self,
        (alice, phone): (&Person, &Phone),
        (bob, bobs): (&Person, &Phone),
    ) -> (Group, Group) {
        let device = &phone.device;
        let (mut group, _) = Group::create_conversation(
            device,
            b"chat",
            alice.entry(Role::Member),
            bob.entry(Role::Member),
        )
        .unwrap();
        let both = [alice.address(), bob.address()];
        self.copies = group.key_copies(device, &both, 0).unwrap();
        let package = bobs.device.key_package(false).unwrap();
        let out = group.add_devices(device, &[package]).unwrap();
        group.confirm(device).unwrap();
        self.group_info.clone_from(&out.group_info);
        let welcome = out.welcome.as_ref().unwrap();
        let theirs = Group::join_welcome(&bobs.device, welcome, out.ring.as_deref()).unwrap();
        (group, theirs)
    }

    /// The server takes a change that makes a version, with its copies for `people`.
    fn take(&mut self, phone: &Phone, group: &mut Group, out: &Outgoing, people: &[&Person]) {
        let addresses: Vec<_> = people.iter().map(|person| person.address()).collect();
        let before = group.ring_version();
        let copies = group.key_copies(&phone.device, &addresses, before).unwrap();
        self.copies.extend(copies);
        self.group_info.clone_from(&out.group_info);
        group.confirm(&phone.device).unwrap();
    }

    fn rotate(&mut self, phone: &Phone, group: &mut Group, people: &[&Person]) -> Outgoing {
        let out = group.rotate(&phone.device).unwrap();
        self.take(phone, group, &out, people);
        out
    }

    fn copies_of(&self, person: &Person) -> Vec<Vec<u8>> {
        let theirs = self
            .copies
            .iter()
            .filter(|copy| copy.account_id == person.id);
        theirs.map(|copy| copy.sealed.clone()).collect()
    }
}

fn follow(phone: &Phone, group: &mut Group, out: &Outgoing) {
    group.process(&phone.device, &out.commit).unwrap();
    let ring = out.ring.as_deref().unwrap();
    group.install_ring(&phone.device, ring).unwrap();
}

fn notes(phone: &Phone, me: &Person) -> Group {
    let (mut group, _) = Group::create_own(&phone.device, b"own", me.entry(Role::Owner)).unwrap();
    group.sent(&phone.device).unwrap();
    group
}

/// Reads the archive as a device that has nothing else does.
fn archived(phone: &Phone, me: &Person, id: &[u8], records: &[Vec<u8>]) -> PastGroup {
    let found = PastGroup::from_archive(&phone.device, &me.secret(), id, records);
    assert_eq!((found.refused, found.disputed), (0, false));
    assert!(found.conflicting.is_empty());
    found.group.unwrap()
}

/// The whole way: the chat and the notes of the earlier key read on the phone that replaced it, after a restart and
/// without its earlier database, and on another one that has the archive alone.
#[test]
fn everything_reads_after_the_key_is_replaced() {
    let mut server = Server::new();
    let (alice, bob) = (Person::new("alice"), Person::new("bob"));
    let (phone, bobs) = (server.phone(&alice, 1), server.phone(&bob, 2));
    let (mut chat, mut theirs) = server.chat((&alice, &phone), (&bob, &bobs));
    let mine = phone.say(&chat, "m1", "от меня");
    let out = server.rotate(&bobs, &mut theirs, &[&alice, &bob]);
    follow(&phone, &mut chat, &out);
    let his = bobs.say(&theirs, "m2", "от него");
    let mut own = notes(&phone, &alice);
    let note = phone.say(&own, "n1", "заметка");
    assert!(chat.is_settled() && own.is_settled());

    // The new key has a device and a database of its own; the earlier ones are as they were.
    let newer = alice.rekeyed();
    let next = server.phone(&newer, 11);
    let pasts = [&chat, &own].map(|group| group.past(&phone.device).unwrap());
    let mut records = Vec::new();
    for past in &pasts {
        let record = past.seal(&next.device, &newer.address()).unwrap();
        let back = archived(
            &next,
            &newer,
            past.group_id(),
            std::slice::from_ref(&record),
        );
        assert!(past.is_kept_by(&back));
        past.keep(&next.device).unwrap();
        records.push(record);
    }
    assert_eq!(pasts[0].versions(), [1, 2]);
    assert_eq!(pasts[0].roster().accounts().len(), 2);
    // Nothing of it was taken from the earlier database.
    server.rotate(&phone, &mut own, &[&alice]);
    drop((chat, own, phone));

    let next = next.restarted();
    assert_eq!(next.device.past_groups().unwrap(), [&b"chat"[..], b"own"]);
    assert!(next.device.groups().unwrap().is_empty());
    let other = server.phone(&newer, 12);
    for phone in [&next, &other] {
        let load = |id: &[u8], record: &Vec<u8>| {
            PastGroup::load(&phone.device, id)
                .unwrap_or_else(|_| archived(phone, &newer, id, std::slice::from_ref(record)))
        };
        let (chat, own) = (load(b"chat", &records[0]), load(b"own", &records[1]));
        assert_eq!(
            phone.read(&chat, ("m1", "alice", 1), &mine).unwrap(),
            "от меня"
        );
        assert_eq!(
            phone.read(&chat, ("m2", "bob", 1), &his).unwrap(),
            "от него"
        );
        assert_eq!(
            phone.read(&own, ("n1", "alice", 1), &note).unwrap(),
            "заметка"
        );
        // Only as its author's, only in its place.
        assert!(matches!(
            phone.read(&chat, ("m2", "alice", 1), &his),
            Err(MlsError::Unverified(_))
        ));
        assert_eq!(
            phone.read(&chat, ("m3", "bob", 1), &his),
            Err(MlsError::Undecryptable)
        );
        assert_eq!(
            phone.read(&own, ("m1", "alice", 1), &mine),
            Err(MlsError::Undecryptable)
        );
    }
    assert_eq!(
        PastGroup::load(&other.device, b"chat"),
        Err(MlsError::State("no such past group on this device"))
    );
}

/// Between the snapshot and the chat's next generation the other person removes the replaced devices, which makes a
/// version the snapshot lacks, and writes with it. Their copy of it counts; one by a device of the earlier key does
/// not.
#[test]
fn later_versions_come_from_the_other_person_alone() {
    let mut server = Server::new();
    let (alice, bob) = (Person::new("alice"), Person::new("bob"));
    let (phone, bobs) = (server.phone(&alice, 1), server.phone(&bob, 2));
    let (mut chat, mut theirs) = server.chat((&alice, &phone), (&bob, &bobs));
    let newer = alice.rekeyed();
    let next = server.phone(&newer, 11);
    let past = chat.past(&phone.device).unwrap();

    // A version by a device of the earlier key.
    let out = server.rotate(&phone, &mut chat, &[&alice, &bob]);
    let block = phone.say(&chat, "m1", "прежним ключом");
    let by_the_earlier_key = server.copies_of(&alice);
    assert_eq!(by_the_earlier_key.len(), 2);
    let key = alice.past_copy_key();
    let found = past.with_copies(&key, &by_the_earlier_key);
    assert_eq!((found.refused, found.group.as_ref()), (2, Some(&past)));
    assert_eq!(
        next.read(&past, ("m1", "alice", 1), &block),
        Err(MlsError::Mismatch("ring version"))
    );

    // Bob removes the phone, as the server proposes after the replacement.
    follow(&bobs, &mut theirs, &out);
    bobs_revokes(&alice, &bobs, |bobs| {
        let out = theirs.remove_devices(&bobs.device, &[[1; 16]]).unwrap();
        server.take(bobs, &mut theirs, &out, &[&alice, &bob]);
    });
    let late = bobs.say(&theirs, "m2", "после замены");
    let copies = server.copies_of(&alice);
    assert_eq!(copies.len(), 3);
    let found = past.with_copies(&key, &copies);
    assert_eq!((found.refused, found.conflicting.len()), (2, 0));
    let more = found.group.unwrap();
    assert_eq!(more.versions(), [1, 3]);
    assert_eq!(
        next.read(&more, ("m2", "bob", 1), &late).unwrap(),
        "после замены"
    );

    // It is kept with what there was, again and again, and goes into the archive with what it is.
    past.keep(&next.device).unwrap();
    for _ in 0..2 {
        let kept = more.keep(&next.device).unwrap().group.unwrap();
        assert_eq!(kept.versions(), [1, 3]);
    }
    let record = more.seal(&next.device, &newer.address()).unwrap();
    let back = archived(&next, &newer, b"chat", &[record]);
    assert!(more.is_kept_by(&back) && !more.is_kept_by(&past) && past.is_kept_by(&back));
    // Another key opens no copy of these.
    for other in [newer.past_copy_key(), bob.past_copy_key()] {
        let found = past.with_copies(&other, &copies);
        assert_eq!((found.refused, found.group), (3, Some(past.clone())));
    }
}

/// Runs `work` with Bob's phone knowing that Alice's earlier phone was revoked.
fn bobs_revokes(alice: &Person, bobs: &Phone, work: impl FnOnce(&Phone)) {
    let mut device = Device::open(&bobs.path, &STORAGE_KEY).unwrap();
    device.note_revoked(&alice.revokes(1, 5)).unwrap();
    work(&Phone {
        path: bobs.path.clone(),
        device,
    });
}

/// A device that was away when the key was replaced adds what it alone has. The records are put together whichever
/// comes first, and a lost one leaves what the other says.
#[test]
fn records_of_the_accounts_devices_are_put_together() {
    let mut server = Server::new();
    let alice = Person::new("alice");
    let (phone, tablet) = (server.phone(&alice, 1), server.phone(&alice, 2));
    let mut own = notes(&phone, &alice);
    let package = tablet.device.key_package(false).unwrap();
    let out = own.add_devices(&phone.device, &[package]).unwrap();
    own.confirm(&phone.device).unwrap();
    let welcome = out.welcome.as_ref().unwrap();
    let mut on_tablet = Group::join_welcome(&tablet.device, welcome, out.ring.as_deref()).unwrap();
    let first = phone.say(&own, "n1", "общая");
    let on_phone = own.past(&phone.device).unwrap();
    // The phone has replaced the key by now; the tablet did not know.
    server.rotate(&tablet, &mut on_tablet, &[&alice]);
    let second = tablet.say(&on_tablet, "n2", "с планшета");

    let newer = alice.rekeyed();
    let (next, next_tablet) = (server.phone(&newer, 11), server.phone(&newer, 12));
    let from_tablet = on_tablet.past(&tablet.device).unwrap();
    let mut records = vec![
        on_phone.seal(&next.device, &newer.address()).unwrap(),
        from_tablet
            .seal(&next_tablet.device, &newer.address())
            .unwrap(),
    ];
    on_phone.keep(&next.device).unwrap();
    for _ in 0..2 {
        let both = archived(&next, &newer, b"own", &records);
        assert!(on_phone.is_kept_by(&both) && from_tablet.is_kept_by(&both));
        let kept = both.keep(&next.device).unwrap().group.unwrap();
        assert_eq!(
            next.read(&kept, ("n1", "alice", 1), &first).unwrap(),
            "общая"
        );
        assert_eq!(
            next.read(&kept, ("n2", "alice", 1), &second).unwrap(),
            "с планшета"
        );
        records.reverse();
    }
    let one = archived(&next, &newer, b"own", &records[..1]);
    assert!(on_phone.is_kept_by(&one) && !from_tablet.is_kept_by(&one));
    // What does not count takes nothing away.
    records.extend([b"nothing".to_vec(), records[0][..40].to_vec()]);
    let found = PastGroup::from_archive(&next.device, &newer.secret(), b"own", &records);
    assert_eq!(found.refused, 2);
    assert!(from_tablet.is_kept_by(&found.group.unwrap()));
    // A record of one group is none of another's, and nothing at all is no group.
    for records in [&records[..1], &[]] {
        let found = PastGroup::from_archive(&next.device, &newer.secret(), b"chat", records);
        assert_eq!((found.group, found.disputed), (None, false));
        assert_eq!(found.refused as usize, records.len());
    }
}

/// The version a device has made is the group's only if the server took the change: until that is known there is no
/// telling what the past group is, also after a restart.
#[test]
fn a_group_that_waits_for_an_answer_is_not_past_yet() {
    const WAITS: MlsError = MlsError::State("a request waits for its answer");
    for taken in [true, false] {
        let server = Server::new();
        let alice = Person::new("alice");
        let phone = server.phone(&alice, 1);
        let (mut own, _) =
            Group::create_own(&phone.device, b"own", alice.entry(Role::Owner)).unwrap();
        assert_eq!(own.past(&phone.device), Err(WAITS));
        own.sent(&phone.device).unwrap();
        assert_eq!(own.past(&phone.device).unwrap().versions(), [1]);
        own.rotate(&phone.device).unwrap();
        assert_eq!(own.past(&phone.device), Err(WAITS));

        drop(own);
        let phone = phone.restarted();
        let mut own = Group::load(&phone.device, b"own").unwrap();
        assert_eq!(own.past(&phone.device), Err(WAITS));
        if taken {
            own.confirm(&phone.device).unwrap();
        } else {
            own.discard(&phone.device).unwrap();
        }
        let expected: &[u32] = if taken { &[1, 2] } else { &[1] };
        assert_eq!(own.past(&phone.device).unwrap().versions(), expected);
    }
}

/// An author is checked as in the group itself: by its revocations, which the new database could not learn any other
/// way for the account's own devices, and by those this device has seen since.
#[test]
fn revoked_devices_stay_revoked() {
    let mut server = Server::new();
    let (alice, bob) = (Person::new("alice"), Person::new("bob"));
    let (phone, bobs) = (server.phone(&alice, 1), server.phone(&bob, 2));
    let (chat, theirs) = server.chat((&alice, &phone), (&bob, &bobs));
    let mine = phone.say(&chat, "m1", "от меня");
    let his = bobs.say(&theirs, "m2", "от него");
    let mut phone = phone;
    phone.device.note_revoked(&alice.revokes(1, 100)).unwrap();
    // Not of this chat: none of its business.
    let mallory = Person::new("mallory");
    phone.device.note_revoked(&mallory.revokes(1, 100)).unwrap();

    let newer = alice.rekeyed();
    let mut next = server.phone(&newer, 11);
    assert!(next.device.note_revoked(&alice.revokes(1, 100)).is_err());
    let past = chat.past(&phone.device).unwrap();
    let record = past.seal(&next.device, &newer.address()).unwrap();
    let past = archived(&next, &newer, b"chat", &[record]);
    let refused = Err(MlsError::Unverified("signed by a revoked device"));
    assert_eq!(
        next.read(&past, ("m1", "alice", 99), &mine).unwrap(),
        "от меня"
    );
    assert_eq!(next.read(&past, ("m1", "alice", 100), &mine), refused);
    assert_eq!(
        next.read(&past, ("m2", "bob", 500), &his).unwrap(),
        "от него"
    );
    for at in [400, 300, 500] {
        next.device.note_revoked(&bob.revokes(2, at)).unwrap();
    }
    assert_eq!(
        next.read(&past, ("m2", "bob", 299), &his).unwrap(),
        "от него"
    );
    assert_eq!(next.read(&past, ("m2", "bob", 300), &his), refused);
    // What the device learned stays when the app starts anew.
    let reopened = Device::open(&next.path, &STORAGE_KEY).unwrap();
    let next = Phone {
        path: next.path.clone(),
        device: reopened,
    };
    assert_eq!(next.read(&past, ("m2", "bob", 300), &his), refused);
    assert_eq!(
        next.read(&past, ("m2", "bob", 299), &his).unwrap(),
        "от него"
    );
}

/// Whoever has the account's key of now, or relays revocations, hides nothing that was said in its earlier groups: a
/// revocation counts for the devices that its own key certified.
#[test]
fn another_key_revokes_nothing_of_an_earlier_group() {
    let mut server = Server::new();
    let (alice, bob) = (Person::new("alice"), Person::new("bob"));
    let (mut phone, bobs) = (server.phone(&alice, 1), server.phone(&bob, 2));
    let (chat, theirs) = server.chat((&alice, &phone), (&bob, &bobs));
    let mine = phone.say(&chat, "m1", "от меня");
    let his = bobs.say(&theirs, "m2", "от него");
    // Before the key was replaced, someone who is not Bob told of his device.
    let impostor = Person::new("bob");
    phone.device.note_revoked(&impostor.revokes(2, 1)).unwrap();
    phone.device.note_revoked(&bob.revokes(2, 300)).unwrap();

    let newer = alice.rekeyed();
    let mut next = server.phone(&newer, 11);
    let past = chat.past(&phone.device).unwrap();
    let record = past.seal(&next.device, &newer.address()).unwrap();
    let past = archived(&next, &newer, b"chat", &[record]);
    // Whoever has the newer key, and the impostor once more.
    next.device.note_revoked(&newer.revokes(1, 1)).unwrap();
    next.device.note_revoked(&impostor.revokes(2, 2)).unwrap();
    let kept = past.keep(&next.device).unwrap().group.unwrap();
    let next = Phone {
        path: next.path.clone(),
        device: Device::open(&next.path, &STORAGE_KEY).unwrap(),
    };
    for past in [past, kept] {
        assert_eq!(
            next.read(&past, ("m1", "alice", 500), &mine).unwrap(),
            "от меня"
        );
        assert_eq!(
            next.read(&past, ("m2", "bob", 299), &his).unwrap(),
            "от него"
        );
        assert_eq!(
            next.read(&past, ("m2", "bob", 300), &his),
            Err(MlsError::Unverified("signed by a revoked device"))
        );
    }
}

/// What the other person signed with a key they had before still verifies.
#[test]
fn the_keys_people_had_before_are_kept_too() {
    let mut server = Server::new();
    let (alice, bob) = (Person::new("alice"), Person::new("bob"));
    let (phone, bobs) = (server.phone(&alice, 1), server.phone(&bob, 2));
    let (mut chat, theirs) = server.chat((&alice, &phone), (&bob, &bobs));
    let before = bobs.say(&theirs, "m1", "прежним ключом");
    let early = chat.past(&phone.device).unwrap();

    let bob_now = bob.rekeyed();
    let bobs_now = server.phone(&bob_now, 3);
    let packages = [bobs_now.device.key_package(false).unwrap()];
    let key = bob_now.account.public();
    let out = chat
        .replace_peer_key(&phone.device, "bob", 2, key, &packages)
        .unwrap();
    chat.confirm(&phone.device).unwrap();
    let welcome = out.welcome.as_ref().unwrap();
    let theirs = Group::join_welcome(&bobs_now.device, welcome, out.ring.as_deref()).unwrap();
    let after = bobs_now.say(&theirs, "m2", "новым");

    let newer = alice.rekeyed();
    let next = server.phone(&newer, 11);
    let late = chat.past(&phone.device).unwrap();
    // The chat before and after is one chat, in whichever order.
    for views in [[&early, &late], [&late, &early]] {
        let records = views.map(|view| view.seal(&next.device, &newer.address()).unwrap());
        let past = archived(&next, &newer, b"chat", &records);
        assert!(early.is_kept_by(&past) && late.is_kept_by(&past));
        assert_eq!(
            next.read(&past, ("m1", "bob", 1), &before).unwrap(),
            "прежним ключом"
        );
        assert_eq!(next.read(&past, ("m2", "bob", 1), &after).unwrap(), "новым");
        views[0].keep(&next.device).unwrap();
        let kept = views[1].keep(&next.device).unwrap().group.unwrap();
        assert_eq!(kept.roster(), late.roster());
    }
    assert!(!late.is_kept_by(&early));
}

/// Only a device of a newer key keeps or archives a past group: a group of the current key is not past, and the
/// earlier key archives nothing.
#[test]
fn only_a_newer_key_has_past_groups() {
    const CURRENT: MlsError = MlsError::Mismatch("not a group of an earlier account key");
    let server = Server::new();
    let alice = Person::new("alice");
    let phone = server.phone(&alice, 1);
    let past = notes(&phone, &alice).past(&phone.device).unwrap();
    let newer = alice.rekeyed();
    let bob = Person::with_key("bob", 2);
    for person in [&alice, &bob, &Person::with_key("alice", 1)] {
        let other = server.phone(person, 9);
        assert_eq!(past.keep(&other.device), Err(CURRENT));
        assert_eq!(past.seal(&other.device, &person.address()), Err(CURRENT));
    }
    // A device of the newer key, but another key's address.
    let next = server.phone(&newer, 11);
    for address in [alice.address(), bob.address(), newer.rekeyed().address()] {
        assert_eq!(
            past.seal(&next.device, &address),
            Err(MlsError::Mismatch("the archive of another account key"))
        );
    }
    // Nobody else's record is read, and this one not with another key.
    let record = past.seal(&next.device, &newer.address()).unwrap();
    for (phone, person) in [
        (server.phone(&newer, 12), &alice),
        (server.phone(&alice, 2), &newer),
        (server.phone(&bob, 2), &bob),
    ] {
        let records = [record.clone()];
        let found = PastGroup::from_archive(&phone.device, &person.secret(), b"own", &records);
        assert_eq!((found.group, found.refused), (None, 1));
    }

    let key = alice.past_copy_key();
    const NOT_EARLIER: MlsError = MlsError::Mismatch("not an earlier copy key of this account");
    assert_eq!(phone.device.keep_past_copy_key(&key), Err(NOT_EARLIER));
    let bobs = server.phone(&bob, 3);
    assert_eq!(bobs.device.keep_past_copy_key(&key), Err(NOT_EARLIER));
    for _ in 0..2 {
        next.device.keep_past_copy_key(&key).unwrap();
    }
    let another = Person::new("alice").past_copy_key();
    assert_eq!(
        next.device.keep_past_copy_key(&another),
        Err(MlsError::Mismatch("another copy key of that version"))
    );
    let record = |key| {
        next.device
            .seal_past_copy_key(key, &newer.address())
            .unwrap()
    };
    let find = |records: &[Vec<u8>]| {
        let found = next.device.archived_copy_key(&newer.secret(), 1, records);
        found.map(|key| key.map(|key| key.to_bytes()))
    };
    assert_eq!(find(&[]), Ok(None));
    assert_eq!(find(&[b"nothing".to_vec()]), Ok(None));
    let records = [b"nothing".to_vec(), record(&key), record(&key)];
    assert_eq!(find(&records), Ok(Some(key.to_bytes())));
    assert_eq!(
        find(&[record(&key), record(&another)]),
        Err(MlsError::Mismatch("records of different copy keys"))
    );
}

/// The key is replaced once more: everything goes over to the newest key and rests on it alone.
#[test]
fn the_archive_goes_on_to_the_next_key() {
    let mut server = Server::new();
    let (first, bob) = (Person::new("alice"), Person::new("bob"));
    let (phone, bobs) = (server.phone(&first, 1), server.phone(&bob, 2));
    let (chat, mut theirs) = server.chat((&first, &phone), (&bob, &bobs));
    let mine = phone.say(&chat, "m1", "давно");
    let second = first.rekeyed();
    let phone_2 = server.phone(&second, 11);
    let past = chat.past(&phone.device).unwrap();
    past.keep(&phone_2.device).unwrap();
    phone_2
        .device
        .keep_past_copy_key(&first.past_copy_key())
        .unwrap();
    let own = notes(&phone_2, &second);
    let note = phone_2.say(&own, "n1", "заметка");

    let third = second.rekeyed();
    let phone_3 = server.phone(&third, 21);
    let address = third.address();
    let phone_2 = phone_2.restarted();
    let own = Group::load(&phone_2.device, b"own").unwrap();
    let mut records = vec![(
        b"own".to_vec(),
        own.past(&phone_2.device)
            .unwrap()
            .seal(&phone_3.device, &address)
            .unwrap(),
    )];
    for id in phone_2.device.past_groups().unwrap() {
        let past = PastGroup::load(&phone_2.device, &id).unwrap();
        records.push((id, past.seal(&phone_3.device, &address).unwrap()));
    }
    let mut keys = phone_2.device.past_copy_keys().unwrap();
    keys.push(second.past_copy_key());
    let keys: Vec<_> = keys
        .iter()
        .map(|key| {
            let record = phone_3.device.seal_past_copy_key(key, &address).unwrap();
            (key.account_key_version(), record)
        })
        .collect();
    assert_eq!(
        keys.iter().map(|(version, _)| *version).collect::<Vec<_>>(),
        [1, 2]
    );
    drop((phone, phone_2, phone_3));

    // Bob never opened the chat since, and only now makes a version and writes.
    server.rotate(&bobs, &mut theirs, &[&first, &bob]);
    let late = bobs.say(&theirs, "m2", "поздно");

    let phone = server.phone(&third, 22);
    for (id, record) in &records {
        archived(&phone, &third, id, std::slice::from_ref(record))
            .keep(&phone.device)
            .unwrap();
    }
    for (version, record) in &keys {
        let records = [record.clone()];
        let key = phone
            .device
            .archived_copy_key(&third.secret(), *version, &records);
        phone
            .device
            .keep_past_copy_key(&key.unwrap().unwrap())
            .unwrap();
    }
    let phone = phone.restarted();
    let own = PastGroup::load(&phone.device, b"own").unwrap();
    assert_eq!(
        phone.read(&own, ("n1", "alice", 1), &note).unwrap(),
        "заметка"
    );
    let chat = PastGroup::load(&phone.device, b"chat").unwrap();
    assert_eq!(
        phone.read(&chat, ("m1", "alice", 1), &mine).unwrap(),
        "давно"
    );
    let keys = phone.device.past_copy_keys().unwrap();
    let copies = server.copies_of(&first);
    let chat = chat.with_copies(&keys[0], &copies).group.unwrap();
    assert_eq!(
        phone.read(&chat, ("m2", "bob", 1), &late).unwrap(),
        "поздно"
    );
}

/// A ring that was only put together from the account's copies is what those say, not what this device had in the group:
/// it does not outweigh another record.
#[test]
fn a_restored_ring_is_the_accounts_and_not_this_devices() {
    let server = Server::new();
    let alice = Person::new("alice");
    let (phone, broken) = (server.phone(&alice, 1), server.phone(&alice, 2));
    let own = notes(&phone, &alice);
    let copies = own
        .key_copies(&phone.device, &[alice.address()], 0)
        .unwrap();
    let copies: Vec<_> = copies.into_iter().map(|copy| copy.sealed).collect();
    let info = own.group_info(&phone.device).unwrap();
    let late = server.phone(&alice, 3);
    let (mut restored, _) = Group::join_external(&late.device, &info).unwrap();
    restored.sent(&late.device).unwrap();
    let found = restored.restore_ring(&late.device, &alice.secret(), &copies, 1);
    assert!(found.unwrap().whole);

    let newer = alice.rekeyed();
    let (next, second) = (server.phone(&newer, 11), server.phone(&newer, 12));
    let other = notes(&broken, &alice).past(&broken.device).unwrap();
    let record = other.seal(&second.device, &newer.address()).unwrap();
    let theirs = archived(&next, &newer, b"own", &[record]);
    let past = restored.past(&late.device).unwrap();
    assert!(past.keep(&next.device).unwrap().conflicting.is_empty());
    let kept = theirs.keep(&next.device).unwrap();
    assert_eq!(kept.conflicting, [1]);
    assert!(kept.group.unwrap().versions().is_empty());
}

/// Keys lost long ago do not stand in the way: what there is goes over, also when that is only who was in the chat.
#[test]
fn a_group_without_its_ring_is_kept_as_it_is() {
    let mut server = Server::new();
    let (alice, bob) = (Person::new("alice"), Person::new("bob"));
    let (phone, bobs) = (server.phone(&alice, 1), server.phone(&bob, 2));
    let (_, mut theirs) = server.chat((&alice, &phone), (&bob, &bobs));
    let lost = bobs.say(&theirs, "m1", "потеряно");
    let late = server.phone(&alice, 3);
    let (mut chat, out) = Group::join_external(&late.device, &server.group_info).unwrap();
    chat.sent(&late.device).unwrap();
    assert!(!chat.is_settled());

    let newer = alice.rekeyed();
    let next = server.phone(&newer, 11);
    let past = chat.past(&late.device).unwrap();
    assert!(past.versions().is_empty());
    let record = past.seal(&next.device, &newer.address()).unwrap();
    let past = archived(&next, &newer, b"chat", &[record]);
    assert_eq!(
        next.read(&past, ("m1", "bob", 1), &lost),
        Err(MlsError::Mismatch("ring version"))
    );
    theirs.process(&bobs.device, &out.commit).unwrap();
    server.rotate(&bobs, &mut theirs, &[&alice, &bob]);
    let after = bobs.say(&theirs, "m2", "после");
    let copies = server.copies_of(&alice);
    let found = past.with_copies(&alice.past_copy_key(), &copies);
    // The first version's copy is one that Alice's own earlier phone made.
    assert_eq!(found.refused, 1);
    let past = found.group.unwrap();
    assert_eq!(past.versions(), [2]);
    assert_eq!(next.read(&past, ("m2", "bob", 1), &after).unwrap(), "после");
    let kept = past.keep(&next.device).unwrap().group.unwrap();
    assert_eq!(kept, past);
}

/// Records that contradict each other name no key and no people. What this device had in the group itself stays
/// whatever they say, and what it took from the archive alone does not outweigh another record that counts as much.
#[test]
fn records_that_disagree_change_nothing_of_this_devices_own() {
    let mut server = Server::new();
    let alice = Person::new("alice");
    let (phone, broken) = (server.phone(&alice, 1), server.phone(&alice, 2));
    // The same id and account, another key: what a broken or a hostile device would archive.
    let [mine, other] = [&phone, &broken].map(|phone| notes(phone, &alice));
    let note = phone.say(&mine, "n1", "заметка");
    let newer = alice.rekeyed();
    let (next, second) = (server.phone(&newer, 11), server.phone(&newer, 12));
    let mine = mine.past(&phone.device).unwrap();
    let other = other.past(&broken.device).unwrap();
    let records = [&mine, &other].map(|past| past.seal(&second.device, &newer.address()).unwrap());

    let secret = newer.secret();
    for phone in [&next, &second] {
        let found = PastGroup::from_archive(&phone.device, &secret, b"own", &records);
        assert_eq!((found.refused, found.disputed), (0, false));
        assert_eq!(found.conflicting, [1]);
        assert!(found.group.unwrap().versions().is_empty());
    }
    mine.keep(&next.device).unwrap();
    for record in &records {
        let theirs = archived(&next, &newer, b"own", std::slice::from_ref(record));
        let kept = theirs.keep(&next.device).unwrap();
        assert!(kept.conflicting.is_empty());
        assert!(mine.is_kept_by(&kept.group.unwrap()));
    }
    let next = next.restarted();
    let kept = PastGroup::load(&next.device, b"own").unwrap();
    assert_eq!(
        next.read(&kept, ("n1", "alice", 1), &note).unwrap(),
        "заметка"
    );
    // Nor does what another of its groups says, of which it was as much a member: the first known stays, and it shows.
    let clash = other.keep(&next.device).unwrap();
    assert_eq!(clash.conflicting, [1]);
    assert!(mine.is_kept_by(&clash.group.unwrap()));
    // Without its own, this device cannot tell which one is right.
    for record in &records {
        let theirs = archived(&second, &newer, b"own", std::slice::from_ref(record));
        theirs.keep(&second.device).unwrap();
    }
    let kept = PastGroup::load(&second.device, b"own").unwrap();
    assert!(kept.versions().is_empty());

    // Chats of one id with different people: neither of them, and what is kept stays.
    let chats = ["bob", "eve"].map(|id| {
        let (peer, phone) = (Person::new(id), server.phone(&alice, 3));
        let theirs = server.phone(&peer, 4);
        let (chat, _) = server.chat((&alice, &phone), (&peer, &theirs));
        chat.past(&phone.device).unwrap()
    });
    let records = chats.each_ref().map(|past| {
        let sealed = past.seal(&next.device, &newer.address());
        sealed.unwrap()
    });
    let found = PastGroup::from_archive(&next.device, &secret, b"chat", &records);
    assert_eq!(
        (found.group, found.refused, found.disputed),
        (None, 0, true)
    );
    chats[0].keep(&next.device).unwrap();
    assert_eq!(
        chats[1].keep(&next.device),
        Err(MlsError::Mismatch("a past group with other people"))
    );
    let kept = PastGroup::load(&next.device, b"chat").unwrap();
    assert_eq!(kept, chats[0]);
}
