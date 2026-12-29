// SPDX-License-Identifier: Apache-2.0
//! Groups on virtual devices: people with several devices, a server that orders commits and keeps
//! group infos and rings, and the server trying to give itself access.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::types::SignatureScheme;
use zeyt_keys::{AccountSecret, DeviceCert, DeviceCertFields, DeviceKind};
use zeyt_mls::{Device, DeviceSigner, Group, Incoming, MlsError, Role, RosterEntry};

const GROUP: &[u8] = b"folder-accounting";

/// The server: its external-sender key, and nothing else.
struct Server(SignatureKeyPair);

impl Server {
    fn new() -> Self {
        Self(SignatureKeyPair::new(SignatureScheme::ED25519).unwrap())
    }

    fn key(&self) -> Vec<u8> {
        self.0.to_public_vec()
    }

    /// A removal proposal for the leaf at `index`, as the server sends it.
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
}

impl Person {
    fn new(id: &str) -> Self {
        Self {
            id: id.to_owned(),
            account: AccountSecret::generate().unwrap(),
        }
    }

    fn entry(&self, role: Role) -> RosterEntry {
        RosterEntry {
            account_id: self.id.clone(),
            account_key_version: 1,
            account_key: self.account.public(),
            role,
            previous_keys: Vec::new(),
            joined: 0,
        }
    }

    fn device(&self, server: &Server, number: u8) -> Device {
        device_of(&self.account, &self.id, server, number, DeviceKind::Full)
    }
}

/// A fresh database file for one device, removed when the test process ends.
fn database() -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!("zeyt-mls-tests-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(format!(
        "device-{}.db",
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

const STORAGE_KEY: [u8; 32] = [0x5a; 32];

fn device_of(
    account: &AccountSecret,
    id: &str,
    server: &Server,
    number: u8,
    kind: DeviceKind,
) -> Device {
    device_at(&database(), account, id, server, number, kind)
}

fn device_at(
    path: &std::path::Path,
    account: &AccountSecret,
    id: &str,
    server: &Server,
    number: u8,
    kind: DeviceKind,
) -> Device {
    let signer = DeviceSigner::generate().unwrap();
    let cert = DeviceCert::issue(
        account,
        DeviceCertFields {
            account_id: id.to_owned(),
            account_key_version: 1,
            device_id: [number; 16],
            signature_key: signer.public_key(),
            kind,
            created_at: 0,
        },
    )
    .unwrap();
    Device::create(path, &STORAGE_KEY, signer, cert.to_bytes(), &server.key()).unwrap()
}

/// Alice (one device) and Bob (member, two devices) share a folder.
struct World {
    server: Server,
    alice: Person,
    bob: Person,
    alice_phone: Device,
    bob_phone: Device,
    bob_mac: Device,
    groups: Vec<Group>,
}

impl World {
    fn new() -> Self {
        let server = Server::new();
        let alice = Person::new("alice");
        let bob = Person::new("bob");
        let alice_phone = alice.device(&server, 1);
        let bob_phone = bob.device(&server, 2);
        let bob_mac = bob.device(&server, 3);
        let (mut alice_group, _) =
            Group::create(&alice_phone, GROUP, alice.entry(Role::Owner)).unwrap();
        let packages = vec![
            bob_phone.key_package(false).unwrap(),
            bob_mac.key_package(false).unwrap(),
        ];
        let out = alice_group
            .add_people(&alice_phone, vec![bob.entry(Role::Member)], &packages)
            .unwrap();
        alice_group.confirm(&alice_phone).unwrap();
        let welcome = out.welcome.as_ref().unwrap();
        let ring = out.ring.as_deref();
        let bob_phone_group = Group::join_welcome(&bob_phone, welcome, ring).unwrap();
        let bob_mac_group = Group::join_welcome(&bob_mac, welcome, ring).unwrap();
        Self {
            server,
            alice,
            bob,
            alice_phone,
            bob_phone,
            bob_mac,
            groups: vec![alice_group, bob_phone_group, bob_mac_group],
        }
    }

    fn devices(&self) -> [&Device; 3] {
        [&self.alice_phone, &self.bob_phone, &self.bob_mac]
    }

    /// The server accepted `author`'s pending commit: the author merges it, the others process it.
    fn deliver(&mut self, author: usize, message: &[u8]) -> Vec<Result<Incoming, MlsError>> {
        let devices = [&self.alice_phone, &self.bob_phone, &self.bob_mac];
        self.groups
            .iter_mut()
            .enumerate()
            .map(|(i, group)| {
                if i == author {
                    group.confirm(devices[i]).map(|()| Incoming::Commit {
                        epoch: group.epoch(),
                        ring_from_author: true,
                    })
                } else {
                    group.process(devices[i], message)
                }
            })
            .collect()
    }
}

#[test]
fn a_folder_is_read_by_every_device_of_its_members() {
    let world = World::new();
    let [alice, bob_phone, bob_mac] = world.devices();
    let _ = (alice, bob_phone, bob_mac);
    let (version, sealed) = world.groups[0]
        .seal_content(&world.alice_phone, b"entry-1", b"contract.pdf")
        .unwrap();
    assert_eq!(version, 1);
    for group in &world.groups {
        assert_eq!(
            group.open_content(b"entry-1", version, &sealed).unwrap(),
            b"contract.pdf"
        );
        assert_eq!(group.epoch(), 1);
        assert_eq!(group.roster().unwrap().accounts().len(), 2);
    }
    // Bound to its entry: the same bytes do not open as another file.
    assert_eq!(
        world.groups[1].open_content(b"entry-2", version, &sealed),
        Err(MlsError::Undecryptable)
    );
    assert_eq!(world.groups[2].devices().unwrap().len(), 3);
}

#[test]
fn a_new_device_joins_by_itself_and_reads_the_archive() {
    let mut world = World::new();
    let (_, old) = world.groups[0]
        .seal_content(&world.alice_phone, b"entry-1", b"invoice")
        .unwrap();
    let bob_tablet = world.bob.device(&world.server, 4);
    let info = world.groups[0].group_info(&world.alice_phone).unwrap();
    let (mut tablet_group, out) = Group::join_external(&bob_tablet, &info).unwrap();
    assert!(out.ring.is_none());
    for (i, result) in world
        .deliver(usize::MAX, &out.commit)
        .into_iter()
        .enumerate()
    {
        assert!(
            matches!(
                result,
                Ok(Incoming::Commit {
                    ring_from_author: false,
                    ..
                })
            ),
            "device {i}: {result:?}"
        );
    }
    // No removal, so any member seals the ring for the new epoch.
    let ring = world.groups[1].seal_ring(&world.bob_phone).unwrap();
    tablet_group.install_ring(&bob_tablet, &ring).unwrap();
    assert_eq!(
        tablet_group.open_content(b"entry-1", 1, &old).unwrap(),
        b"invoice"
    );
    assert_eq!(tablet_group.epoch(), world.groups[0].epoch());
}

#[test]
fn the_server_cannot_join_as_a_device_of_a_member() {
    let mut world = World::new();
    let info = world.groups[0].group_info(&world.alice_phone).unwrap();

    // The server makes its own key and certifies a device "of Bob" with it.
    let forged_key = AccountSecret::generate().unwrap();
    let forged = device_of(&forged_key, "bob", &world.server, 9, DeviceKind::Full);
    // Its own check already fails: the group pins another key for "bob".
    assert!(matches!(
        Group::join_external(&forged, &info),
        Err(MlsError::Refused(_))
    ));

    // A device of an account outside the roster: refused by itself too.
    let mallory = Person::new("mallory");
    let outsider = mallory.device(&world.server, 8);
    assert!(matches!(
        Group::join_external(&outsider, &info),
        Err(MlsError::Refused(_))
    ));

    // Even if the server's client skipped its own check, every member refuses the commit and stays where it was.
    let forged_commit = forged_external_commit(&forged, &info);
    let epoch = world.groups[0].epoch();
    for (i, result) in world
        .deliver(usize::MAX, &forged_commit)
        .into_iter()
        .enumerate()
    {
        assert!(
            matches!(result, Err(MlsError::Refused(_))),
            "device {i}: {result:?}"
        );
    }
    assert!(world.groups.iter().all(|group| group.epoch() == epoch));
    assert!(
        world.groups[0]
            .seal_content(&world.alice_phone, b"e", b"still works")
            .is_ok()
    );
}

/// An external commit made with OpenMLS directly, without zeyt-mls's checks: what a malicious client would send.
fn forged_external_commit(device: &Device, info: &[u8]) -> Vec<u8> {
    use openmls::prelude::tls_codec::Deserialize as _;
    let MlsMessageBodyIn::GroupInfo(info) =
        MlsMessageIn::tls_deserialize_exact(info).unwrap().extract()
    else {
        panic!("group info");
    };
    let provider = OpenMlsRustCrypto::default();
    let signer = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
    // The forged leaf carries a certificate of the forged account key for "bob".
    let cert = device.cert().to_bytes().to_vec();
    let (_, bundle) = MlsGroup::external_commit_builder()
        .with_config(
            MlsGroupJoinConfig::builder()
                .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
                .use_ratchet_tree_extension(true)
                .build(),
        )
        .build_group(
            &provider,
            info,
            CredentialWithKey {
                credential: BasicCredential::new(device.cert().fields().device_id.to_vec()).into(),
                signature_key: signer.to_public_vec().into(),
            },
        )
        .unwrap()
        .leaf_node_parameters(
            LeafNodeParameters::builder()
                .with_capabilities(Capabilities::new(
                    None,
                    Some(&[zeyt_mls::CIPHERSUITE]),
                    Some(&[
                        ExtensionType::Unknown(zeyt_mls::DEVICE_CERT_EXTENSION),
                        ExtensionType::Unknown(zeyt_mls::ROSTER_EXTENSION),
                        ExtensionType::ExternalSenders,
                        ExtensionType::RequiredCapabilities,
                    ]),
                    None,
                    Some(&[CredentialType::Basic]),
                ))
                .with_extensions(
                    Extensions::single(Extension::Unknown(
                        zeyt_mls::DEVICE_CERT_EXTENSION,
                        UnknownExtension(cert),
                    ))
                    .unwrap(),
                )
                .build(),
        )
        .load_psks(openmls_traits::OpenMlsProvider::storage(&provider))
        .unwrap()
        .build(
            openmls_traits::OpenMlsProvider::rand(&provider),
            openmls_traits::OpenMlsProvider::crypto(&provider),
            &signer,
            |_| true,
        )
        .unwrap()
        .finalize(&provider)
        .unwrap();
    bundle.into_commit().tls_serialize_detached().unwrap()
}

#[test]
fn the_server_removes_a_device_and_the_ring_moves_on() {
    let mut world = World::new();
    let (_, before) = world.groups[0]
        .seal_content(&world.alice_phone, b"old", b"before")
        .unwrap();
    let mac_leaf = world.groups[0].leaf_index(&[3; 16]).unwrap().unwrap();
    let proposal = world.server.propose_remove(&world.groups[0], mac_leaf);
    for (group, device) in
        world
            .groups
            .iter_mut()
            .zip([&world.alice_phone, &world.bob_phone, &world.bob_mac])
    {
        assert_eq!(
            group.process(device, &proposal).unwrap(),
            Incoming::Proposal
        );
    }
    let out = world.groups[0].commit_pending(&world.alice_phone).unwrap();
    let results = world.deliver(0, &out.commit);
    assert!(results[0].is_ok());
    assert_eq!(
        results[1],
        Ok(Incoming::Commit {
            epoch: 2,
            ring_from_author: true
        })
    );

    // Bob's phone waits for the author's ring and cannot seal its old one for the new epoch.
    assert_eq!(
        world.groups[1].seal_content(&world.bob_phone, b"x", b"x"),
        Err(MlsError::State("waiting for the ring after a removal"))
    );
    assert!(world.groups[1].seal_ring(&world.bob_phone).is_err());
    world.groups[1]
        .install_ring(&world.bob_phone, out.ring.as_deref().unwrap())
        .unwrap();

    let (version, after) = world.groups[0]
        .seal_content(&world.alice_phone, b"new", b"after")
        .unwrap();
    assert_eq!(version, 2);
    assert_eq!(
        world.groups[1].open_content(b"new", 2, &after).unwrap(),
        b"after"
    );
    assert_eq!(
        world.groups[1].open_content(b"old", 1, &before).unwrap(),
        b"before"
    );
    // The removed Mac keeps what it had, but not the new version.
    assert!(
        world.groups[2]
            .install_ring(&world.bob_mac, out.ring.as_deref().unwrap())
            .is_err()
    );
    assert_eq!(
        world.groups[2].open_content(b"new", 2, &after),
        Err(MlsError::Mismatch("ring version"))
    );
    assert_eq!(world.groups[0].devices().unwrap().len(), 2);
}

#[test]
fn an_owner_removes_a_person_with_all_devices() {
    let mut world = World::new();
    let out = world.groups[0]
        .remove_people(&world.alice_phone, &["bob"])
        .unwrap();
    world.deliver(0, &out.commit);
    assert_eq!(world.groups[0].roster().unwrap().accounts().len(), 1);
    assert_eq!(world.groups[0].devices().unwrap().len(), 1);
    let (version, after) = world.groups[0]
        .seal_content(&world.alice_phone, b"salaries", b"secret")
        .unwrap();
    assert_eq!(version, 2);
    for (group, device) in world.groups[1..]
        .iter_mut()
        .zip([&world.bob_phone, &world.bob_mac])
    {
        assert!(
            group
                .install_ring(device, out.ring.as_deref().unwrap())
                .is_err()
        );
        assert!(group.open_content(b"salaries", 2, &after).is_err());
    }
}

#[test]
fn a_member_cannot_add_people_or_remove_others() {
    let mut world = World::new();
    let carol = Person::new("carol");
    let carol_phone = carol.device(&world.server, 5);
    let package = carol_phone.key_package(false).unwrap();
    // Bob is a member: his own app refuses both.
    assert!(matches!(
        world.groups[1].add_people(
            &world.bob_phone,
            vec![carol.entry(Role::Member)],
            std::slice::from_ref(&package)
        ),
        Err(MlsError::Refused(_))
    ));
    assert!(matches!(
        world.groups[1].add_devices(&world.bob_phone, &[package]),
        Err(MlsError::Refused(_))
    ));
    // Removing Alice's phone goes out from Bob's app, but every other device refuses it.
    let out = world.groups[1]
        .remove_devices(&world.bob_phone, &[[1; 16]])
        .unwrap();
    let alice = world.groups[0].process(&world.alice_phone, &out.commit);
    assert_eq!(
        alice,
        Err(MlsError::Refused("a member removed someone else's device"))
    );
    let mac = world.groups[2].process(&world.bob_mac, &out.commit);
    assert_eq!(
        mac,
        Err(MlsError::Refused("a member removed someone else's device"))
    );
    world.groups[1].discard(&world.bob_phone).unwrap();
    // Bob may remove his own Mac.
    let out = world.groups[1]
        .remove_devices(&world.bob_phone, &[[3; 16]])
        .unwrap();
    assert!(
        world.groups[0]
            .process(&world.alice_phone, &out.commit)
            .is_ok()
    );
}

#[test]
fn two_commits_at_once_the_server_keeps_the_first() {
    let mut world = World::new();
    let first = world.groups[0].update(&world.alice_phone).unwrap();
    let second = world.groups[1].update(&world.bob_phone).unwrap();
    // The server took Alice's: Bob drops his, takes hers, and tries again in the next epoch.
    world.groups[1].discard(&world.bob_phone).unwrap();
    world.groups[0].confirm(&world.alice_phone).unwrap();
    world.groups[1]
        .process(&world.bob_phone, &first.commit)
        .unwrap();
    world.groups[2]
        .process(&world.bob_mac, &first.commit)
        .unwrap();
    // His stale commit is refused by those who moved on.
    assert!(
        world.groups[0]
            .process(&world.alice_phone, &second.commit)
            .is_err()
    );
    let again = world.groups[1].update(&world.bob_phone).unwrap();
    let results = world.deliver(1, &again.commit);
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    assert!(world.groups.iter().all(|group| group.epoch() == 3));
}

#[test]
fn an_agent_joins_only_what_it_was_admitted_to() {
    let mut world = World::new();
    let agent = device_of(
        &world.alice.account,
        "alice",
        &world.server,
        7,
        DeviceKind::Agent(zeyt_keys::AgentMode::Local),
    );
    let package = agent.key_package(false).unwrap();
    // Not admitted yet: refused before anything is sent.
    assert!(matches!(
        world.groups[0].add_devices(&world.alice_phone, std::slice::from_ref(&package)),
        Err(MlsError::Refused("an agent the roster does not admit"))
    ));
    let out = world.groups[0]
        .admit_agents(&world.alice_phone, &[[7; 16]])
        .unwrap();
    world.deliver(0, &out.commit);
    let out = world.groups[0]
        .add_devices(&world.alice_phone, &[package])
        .unwrap();
    world.deliver(0, &out.commit);
    let agent_group =
        Group::join_welcome(&agent, out.welcome.as_ref().unwrap(), out.ring.as_deref()).unwrap();
    let (version, sealed) = world.groups[1]
        .seal_content(&world.bob_phone, b"report", b"numbers")
        .unwrap();
    assert_eq!(
        agent_group
            .open_content(b"report", version, &sealed)
            .unwrap(),
        b"numbers"
    );
    let _ = &world.bob;
}

#[test]
fn a_device_rejects_a_ring_that_lost_versions() {
    let mut world = World::new();
    let out = world.groups[0]
        .remove_people(&world.alice_phone, &["bob"])
        .unwrap();
    world.deliver(0, &out.commit);
    // Alice's ring now has versions 1 and 2. A later epoch's ring sealed by a device that knows only version 1 would
    // drop one; here the oldest ring Alice had is replayed for the current epoch: it does not even open.
    let update = world.groups[0].update(&world.alice_phone).unwrap();
    world.groups[0].confirm(&world.alice_phone).unwrap();
    assert!(
        world.groups[0]
            .install_ring(&world.alice_phone, update.ring.as_deref().unwrap())
            .is_ok()
    );
    assert!(
        world.groups[0]
            .install_ring(&world.alice_phone, out.ring.as_deref().unwrap())
            .is_err()
    );
}

#[test]
fn a_device_comes_back_after_a_restart_and_goes_on() {
    let server = Server::new();
    let alice = Person::new("alice");
    let bob = Person::new("bob");
    let alice_path = database();
    let bob_path = database();
    let (alice_group_id, sealed) = {
        let alice_phone = device_at(
            &alice_path,
            &alice.account,
            "alice",
            &server,
            1,
            DeviceKind::Full,
        );
        let bob_phone = device_at(&bob_path, &bob.account, "bob", &server, 2, DeviceKind::Full);
        let (mut group, _) = Group::create(&alice_phone, GROUP, alice.entry(Role::Owner)).unwrap();
        let out = group
            .add_people(
                &alice_phone,
                vec![bob.entry(Role::Member)],
                &[bob_phone.key_package(false).unwrap()],
            )
            .unwrap();
        group.confirm(&alice_phone).unwrap();
        Group::join_welcome(
            &bob_phone,
            out.welcome.as_ref().unwrap(),
            out.ring.as_deref(),
        )
        .unwrap();
        let (_, sealed) = group
            .seal_content(&alice_phone, b"entry", b"kept across restarts")
            .unwrap();
        (group.group_id().to_vec(), sealed)
        // Both devices and their groups are dropped here: the apps were killed.
    };
    let alice_phone = Device::open(&alice_path, &STORAGE_KEY).unwrap();
    let bob_phone = Device::open(&bob_path, &STORAGE_KEY).unwrap();
    assert_eq!(bob_phone.groups().unwrap(), vec![alice_group_id.clone()]);
    let mut alice_group = Group::load(&alice_phone, &alice_group_id).unwrap();
    let mut bob_group = Group::load(&bob_phone, &alice_group_id).unwrap();
    assert_eq!(
        bob_group.open_content(b"entry", 1, &sealed).unwrap(),
        b"kept across restarts"
    );
    // And they keep talking: a commit made after the restart is processed by the other side.
    let out = alice_group.update(&alice_phone).unwrap();
    alice_group.confirm(&alice_phone).unwrap();
    bob_group.process(&bob_phone, &out.commit).unwrap();
    let message = bob_group.send(&bob_phone, b"hello").unwrap();
    assert_eq!(
        alice_group.process(&alice_phone, &message).unwrap(),
        Incoming::Application(b"hello".to_vec())
    );
    // A pending commit survives a restart too, and can still be confirmed.
    let out = alice_group.update(&alice_phone).unwrap();
    drop(alice_group);
    drop(alice_phone);
    let alice_phone = Device::open(&alice_path, &STORAGE_KEY).unwrap();
    let mut alice_group = Group::load(&alice_phone, &alice_group_id).unwrap();
    alice_group.confirm(&alice_phone).unwrap();
    bob_group.process(&bob_phone, &out.commit).unwrap();
    assert_eq!(alice_group.epoch(), bob_group.epoch());
}

#[test]
fn the_database_is_sqlcipher_and_needs_its_key() {
    let server = Server::new();
    let alice = Person::new("alice");
    let path = database();
    {
        let phone = device_at(&path, &alice.account, "alice", &server, 1, DeviceKind::Full);
        Group::create(&phone, GROUP, alice.entry(Role::Owner)).unwrap();
    }
    assert_eq!(
        Device::open(&path, &[0x11; 32]).unwrap_err(),
        MlsError::WrongStorageKey
    );
    // Nothing readable on disk: no SQLite header, no group id, no certificate's account id.
    let mut bytes = std::fs::read(&path).unwrap();
    assert!(!bytes.starts_with(b"SQLite format 3"));
    // The write-ahead log holds recent pages: SQLCipher encrypts them too.
    let mut wal = path.clone().into_os_string();
    wal.push("-wal");
    bytes.extend(std::fs::read(wal).unwrap_or_default());
    let contains = |needle: &[u8]| bytes.windows(needle.len()).any(|window| window == needle);
    assert!(!contains(GROUP));
    assert!(!contains(b"alice"));
    assert!(Device::open(&path, &STORAGE_KEY).is_ok());
}

#[test]
fn a_refused_commit_leaves_the_database_as_it_was() {
    let mut world = World::new();
    let epoch = world.groups[0].epoch();
    let out = world.groups[1]
        .remove_devices(&world.bob_phone, &[[1; 16]])
        .unwrap();
    assert!(
        world.groups[0]
            .process(&world.alice_phone, &out.commit)
            .is_err()
    );
    // In memory and on disk alike, Alice is where she was and goes on.
    let reloaded = Group::load(&world.alice_phone, GROUP).unwrap();
    assert_eq!(reloaded.epoch(), epoch);
    assert_eq!(world.groups[0].epoch(), epoch);
    assert!(world.groups[0].update(&world.alice_phone).is_ok());
}

#[test]
fn a_refused_welcome_leaves_nothing_behind() {
    let server = Server::new();
    let other_server = Server::new();
    let alice = Person::new("alice");
    let bob = Person::new("bob");
    // A group made against another server key: Bob's app knows only Zeyt's.
    let alice_phone = alice.device(&other_server, 1);
    let bob_phone = bob.device(&server, 2);
    let (mut group, _) = Group::create(&alice_phone, GROUP, alice.entry(Role::Owner)).unwrap();
    let out = group
        .add_people(
            &alice_phone,
            vec![bob.entry(Role::Member)],
            &[bob_phone.key_package(false).unwrap()],
        )
        .unwrap();
    assert!(matches!(
        Group::join_welcome(
            &bob_phone,
            out.welcome.as_ref().unwrap(),
            out.ring.as_deref()
        ),
        Err(MlsError::Refused(_))
    ));
    assert!(bob_phone.groups().unwrap().is_empty());
    assert!(Group::load(&bob_phone, GROUP).is_err());
}

#[test]
fn a_device_is_added_by_its_last_resort_key_package() {
    let mut world = World::new();
    let bob_tablet = world.bob.device(&world.server, 4);
    // When every one-use package is used up, `accounts` hands out the last-resort one: it must pass MLS's checks.
    let package = bob_tablet.key_package(true).unwrap();
    let out = world.groups[0]
        .add_devices(&world.alice_phone, &[package])
        .unwrap();
    world.deliver(0, &out.commit);
    let tablet = Group::join_welcome(
        &bob_tablet,
        out.welcome.as_ref().unwrap(),
        out.ring.as_deref(),
    )
    .unwrap();
    assert_eq!(tablet.epoch(), world.groups[0].epoch());
}

/// A device that was added and never committed keeps its key package's lifetime in its leaf. Once that has passed,
/// the group still takes new devices, by a welcome and by themselves: an old leaf closes it to no one.
#[test]
fn a_leaf_past_its_key_packages_lifetime_closes_the_group_to_no_one() {
    let mut world = World::new();
    let bob_tablet = world.bob.device(&world.server, 4);
    // Valid when Alice adds it, as every key package is: for a few seconds, which is as long as this test waits.
    const LIFETIME: u64 = 5;
    let package = bob_tablet.key_package_expiring(LIFETIME).unwrap();
    let out = world.groups[0]
        .add_devices(&world.alice_phone, &[package])
        .unwrap();
    world.deliver(0, &out.commit);
    let mut tablet = Group::join_welcome(
        &bob_tablet,
        out.welcome.as_ref().unwrap(),
        out.ring.as_deref(),
    )
    .unwrap();
    // The tablet never commits; its leaf's lifetime passes.
    std::thread::sleep(std::time::Duration::from_secs(LIFETIME + 1));

    // A device added now joins by its welcome.
    let bob_laptop = world.bob.device(&world.server, 5);
    let package = bob_laptop.key_package(false).unwrap();
    let out = world.groups[0]
        .add_devices(&world.alice_phone, &[package])
        .unwrap();
    world.deliver(0, &out.commit);
    tablet.process(&bob_tablet, &out.commit).unwrap();
    let laptop = Group::join_welcome(
        &bob_laptop,
        out.welcome.as_ref().unwrap(),
        out.ring.as_deref(),
    )
    .unwrap();
    assert_eq!(laptop.epoch(), world.groups[0].epoch());
    assert_eq!(laptop.devices().unwrap().len(), 5);

    // And one more joins by itself.
    let bob_watch = world.bob.device(&world.server, 6);
    let info = world.groups[0].group_info(&world.alice_phone).unwrap();
    let (watch, out) = Group::join_external(&bob_watch, &info).unwrap();
    for result in world.deliver(usize::MAX, &out.commit) {
        assert!(matches!(result, Ok(Incoming::Commit { .. })), "{result:?}");
    }
    assert_eq!(watch.epoch(), world.groups[0].epoch());
    assert_eq!(watch.devices().unwrap().len(), 6);
}

/// A variable-size vector as MLS writes it (RFC 9420, 2.1.2): its length, then its bytes.
fn vector(content: &[u8]) -> Vec<u8> {
    VLBytes::new(content.to_vec())
        .tls_serialize_detached()
        .unwrap()
}

/// How a vector begins: the number of bytes that give its length, and the length.
fn vector_length(bytes: &[u8]) -> (usize, usize) {
    match bytes[0] >> 6 {
        0 => (1, usize::from(bytes[0])),
        1 => (2, usize::from(u16::from_be_bytes([bytes[0] & 0x3f, bytes[1]]))),
        _ => panic!("a vector longer than these tests make"),
    }
}

/// The device's signature as MLS makes one (RFC 9420, 5.1.2): over the label and the content.
fn sign_as(device: &Device, label: &str, content: &[u8]) -> Vec<u8> {
    let mut message = vector(format!("MLS 1.0 {label}").as_bytes());
    message.extend(vector(content));
    vector(&device.forge_signature(&message).unwrap())
}

/// A signature as a vector: 64 bytes behind the two that say so.
const SIGNATURE: usize = 2 + 64;

/// The length of the suite's HPKE public keys, X-Wing's.
const HPKE_KEY: usize = 1216;

/// What a changed client could hand out for `device`: a key package whose init key and whose leaf's encryption key are
/// cut to these lengths, signed again by the device, so that every check MLS itself makes passes. With both lengths
/// whole it is the honest package, byte for byte.
fn key_package_with_keys_of(device: &Device, init: usize, leaf: usize) -> Vec<u8> {
    let honest = device.key_package(false).unwrap();
    // The message's header, then the key package: version and suite, the init key, the leaf node (its encryption
    // key first, its signature last), no extensions, the signature.
    let (header, package) = honest.split_at(4);
    let (suite, rest) = package.split_at(4);
    let (init_key, rest) = rest.split_at(2 + HPKE_KEY);
    let (leaf_node, end) = rest.split_at(rest.len() - 1 - SIGNATURE);
    assert_eq!(end[0], 0x00, "no extensions");
    let (leaf_node, _) = leaf_node.split_at(leaf_node.len() - SIGNATURE);
    let (leaf_key, leaf_rest) = leaf_node.split_at(2 + HPKE_KEY);
    for key in [init_key, leaf_key] {
        assert_eq!(vector_length(key), (2, HPKE_KEY));
    }
    let mut leaf_node = vector(&leaf_key[2..2 + leaf]);
    leaf_node.extend_from_slice(leaf_rest);
    let signature = sign_as(device, "LeafNodeTBS", &leaf_node);
    leaf_node.extend(signature);
    let mut package = suite.to_vec();
    package.extend(vector(&init_key[2..2 + init]));
    package.extend(leaf_node);
    package.push(0x00);
    let signature = sign_as(device, "KeyPackageTBS", &package);
    package.extend(signature);
    let forged = [header, &package].concat();
    if (init, leaf) == (HPKE_KEY, HPKE_KEY) {
        assert_eq!(forged, honest);
    }
    forged
}

/// MLS checks a key package's signatures and not the length of its keys, and the provider panics on a public key
/// that is too short. A package with such an init key is refused before the welcome is encrypted to it.
#[test]
fn a_key_package_with_a_short_init_key_is_refused_before_it_is_used() {
    let mut world = World::new();
    let bob_tablet = world.bob.device(&world.server, 4);
    key_package_with_keys_of(&bob_tablet, HPKE_KEY, HPKE_KEY);
    let short = key_package_with_keys_of(&bob_tablet, 10, HPKE_KEY);
    let wrong = "a key package with an init key of the wrong length";
    assert_eq!(
        world.groups[0]
            .add_devices(&world.alice_phone, std::slice::from_ref(&short))
            .map(|_| ()),
        Err(MlsError::Refused(wrong))
    );
    // MLS's own validation passes it; the rules every device and the server keep do not.
    use openmls::prelude::tls_codec::Deserialize as _;
    let MlsMessageBodyIn::KeyPackage(package) = MlsMessageIn::tls_deserialize_exact(&short)
        .unwrap()
        .extract()
    else {
        panic!("a key package");
    };
    let package = package
        .validate(OpenMlsRustCrypto::default().crypto(), ProtocolVersion::Mls10)
        .expect("MLS takes it");
    assert_eq!(
        zeyt_mls_rules::policy::check_init_key(&package),
        Err(zeyt_mls::RuleError::Refused(wrong))
    );

    // Nothing is left behind, and the device joins with an honest package.
    let package = bob_tablet.key_package(false).unwrap();
    let out = world.groups[0]
        .add_devices(&world.alice_phone, &[package])
        .unwrap();
    let results = world.deliver(0, &out.commit);
    assert!(results.iter().all(Result::is_ok), "{results:?}");
}

/// The same of a leaf's encryption key, which the next commit of anyone else is encrypted to: nobody adds such a leaf,
/// and a commit that brings one is refused by every device.
#[test]
fn a_leaf_with_a_short_encryption_key_is_refused() {
    let mut world = World::new();
    let bob_tablet = world.bob.device(&world.server, 4);
    let short = key_package_with_keys_of(&bob_tablet, HPKE_KEY, 10);
    let wrong = MlsError::Refused("a leaf with an encryption key of the wrong length");
    assert_eq!(
        world.groups[0]
            .add_devices(&world.alice_phone, std::slice::from_ref(&short))
            .map(|_| ()),
        Err(wrong.clone())
    );
    // Bob's changed app adds it all the same: every other device refuses the commit and stays where it was.
    let out = world.groups[1]
        .forge(&world.bob_phone, None, &[short], &[])
        .unwrap();
    for (i, device) in [(0, &world.alice_phone), (2, &world.bob_mac)] {
        assert_eq!(
            world.groups[i].process(device, &out.commit),
            Err(wrong.clone()),
            "device {i}"
        );
    }
    world.groups[1].discard(&world.bob_phone).unwrap();
    let out = world.groups[0].update(&world.alice_phone).unwrap();
    let results = world.deliver(0, &out.commit);
    assert!(results.iter().all(Result::is_ok), "{results:?}");
}

/// `info` with its external key — which a device that joins by itself encrypts to — cut to `length` bytes, signed
/// again by `signer`, the member who made the group info. With the whole length it is `info`, byte for byte.
fn group_info_with_external_key_of(signer: &Device, info: &[u8], length: usize) -> Vec<u8> {
    let (header, body) = info.split_at(4);
    let skip = |at: usize| {
        let (head, length) = vector_length(&body[at..]);
        at + head + length
    };
    // The group context: version and suite, the group id, the epoch, two hashes and its extensions.
    let context = skip(skip(skip(skip(4) + 8)));
    // Then the group info's own extensions, the confirmation tag and the signer's leaf, and the signature.
    let (head, extensions) = vector_length(&body[context..]);
    let tag = context + head + extensions;
    let extensions = &body[context + head..tag];
    let mut changed = Vec::new();
    let mut at = 0;
    while at < extensions.len() {
        let (head, data) = vector_length(&extensions[at + 2..]);
        let end = at + 2 + head + data;
        let data = &extensions[at + 2 + head..end];
        changed.extend_from_slice(&extensions[at..at + 2]);
        if extensions[at..at + 2] == [0x00, 0x04] {
            // `external_pub`: one HPKE public key.
            assert_eq!(vector_length(data), (2, HPKE_KEY));
            changed.extend(vector(&vector(&data[2..2 + length])));
        } else {
            changed.extend(vector(data));
        }
        at = end;
    }
    let mut signed = body[..context].to_vec();
    signed.extend(vector(&changed));
    signed.extend_from_slice(&body[tag..body.len() - SIGNATURE]);
    let signature = sign_as(signer, "GroupInfoTBS", &signed);
    signed.extend(signature);
    let forged = [header, &signed].concat();
    if length == HPKE_KEY {
        assert_eq!(forged, info);
    }
    forged
}

/// A member's changed client leaves the server a group info whose external key is too short: a device that joins by
/// itself refuses it before it encrypts to that key, and joins by an honest one.
#[test]
fn a_group_info_with_a_short_external_key_is_refused() {
    let world = World::new();
    let info = world.groups[0].group_info(&world.alice_phone).unwrap();
    group_info_with_external_key_of(&world.alice_phone, &info, HPKE_KEY);
    let short = group_info_with_external_key_of(&world.alice_phone, &info, 10);
    let bob_tablet = world.bob.device(&world.server, 4);
    assert_eq!(
        Group::join_external(&bob_tablet, &short).map(|_| ()),
        Err(MlsError::Refused(
            "a group info with an external key of the wrong length"
        ))
    );
    assert!(bob_tablet.groups().unwrap().is_empty());
    assert!(Group::join_external(&bob_tablet, &info).is_ok());
}

/// A device that is in the group does not come in again as another leaf: not with a second certificate for the same
/// device either, which MLS — it compares signature keys, and only of what is added — would take for a new member.
#[test]
fn a_device_already_in_the_group_does_not_join_again() {
    let mut world = World::new();
    let info = world.groups[0].group_info(&world.alice_phone).unwrap();
    let epoch = world.groups[0].epoch();
    // Bob's account certifies another signature key as his phone, device 2, which is in the group.
    let twin = world.bob.device(&world.server, 2);
    let (_, out) = Group::join_external(&twin, &info).unwrap();
    for (i, result) in world
        .deliver(usize::MAX, &out.commit)
        .into_iter()
        .enumerate()
    {
        assert_eq!(
            result,
            Err(MlsError::Refused(
                "an external commit by a device already in the group"
            )),
            "device {i}"
        );
    }
    assert!(world.groups.iter().all(|group| group.epoch() == epoch));
    // A device that is not in the group still joins by itself.
    let bob_tablet = world.bob.device(&world.server, 4);
    let (_, out) = Group::join_external(&bob_tablet, &info).unwrap();
    let results = world.deliver(usize::MAX, &out.commit);
    assert!(results.iter().all(Result::is_ok), "{results:?}");
}

/// The same database is open twice: an app that made its engine anew while the one before still worked. One waits for
/// the other, and neither fails because the other wrote between what it read and what it writes.
#[test]
fn two_on_one_database_wait_for_each_other() {
    let server = Server::new();
    let alice = Person::new("alice");
    let path = database();
    let kind = DeviceKind::Full;
    let first = device_at(&path, &alice.account, &alice.id, &server, 1, kind);
    let second = Device::open(&path, &STORAGE_KEY).unwrap();
    let start = std::sync::Arc::new(std::sync::Barrier::new(2));
    let threads: Vec<_> = [(first, "one"), (second, "two")]
        .into_iter()
        .map(|(device, id)| {
            let (start, me) = (start.clone(), alice.entry(Role::Owner));
            std::thread::spawn(move || {
                let (mut group, _) = Group::create_own(&device, id.as_bytes(), me).unwrap();
                group.sent(&device).unwrap();
                start.wait();
                for round in 0..40 {
                    let made = group.rotate(&device).map(|_| ());
                    assert_eq!(made, Ok(()), "{id}, {round}");
                    let taken = group.confirm(&device);
                    assert_eq!(taken, Ok(()), "{id}, {round}");
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
}

/// A database that cannot be read now is not one with another key: the device is still there, and is tried again.
#[test]
fn a_database_that_cannot_be_read_is_not_of_another_key() {
    let server = Server::new();
    let alice = Person::new("alice");
    let path = database();
    drop(device_at(
        &path,
        &alice.account,
        &alice.id,
        &server,
        1,
        DeviceKind::Full,
    ));
    let wrong = Device::open(&path, &[1; 32]).map(|_| ());
    assert_eq!(wrong, Err(MlsError::WrongStorageKey));
    // A folder in its place: there is something, and it is no file that can be read.
    let folder = database();
    std::fs::create_dir_all(&folder).unwrap();
    let unreadable = Device::open(&folder, &STORAGE_KEY).map(|_| ());
    assert!(
        matches!(unreadable, Err(MlsError::Storage(_))),
        "{unreadable:?}"
    );
    // Another connection has it to itself for longer than this one waits.
    let holder = rusqlite::Connection::open(&path).unwrap();
    let hex: String = STORAGE_KEY.iter().map(|b| format!("{b:02x}")).collect();
    holder
        .execute_batch(&format!(
            "PRAGMA key = \"x'{hex}'\"; PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE;"
        ))
        .unwrap();
    let busy = Device::open(&path, &STORAGE_KEY).map(|_| ());
    assert!(matches!(busy, Err(MlsError::Storage(_))), "{busy:?}");
    drop(holder);
    assert!(Device::open(&path, &STORAGE_KEY).is_ok());
}

/// A device's database damaged on the disk, at any of its pages: it opens, or opening it says that it is damaged (the first
/// page, that it is not this device's). Never what a file that cannot be read now says: that one is tried again for ever.
#[test]
fn a_damaged_database_says_so() {
    let server = Server::new();
    let alice = Person::new("alice");
    let path = database();
    let device = device_at(
        &path,
        &alice.account,
        &alice.id,
        &server,
        1,
        DeviceKind::Full,
    );
    Group::create_own(&device, b"own", alice.entry(Role::Owner)).unwrap();
    drop(device);
    let whole = std::fs::read(&path).unwrap();
    let open = |bytes: &[u8]| {
        for suffix in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
        std::fs::write(&path, bytes).unwrap();
        Device::open(&path, &STORAGE_KEY).map(|_| ())
    };
    let mut damaged = 0;
    for page in 0..whole.len() / 4096 {
        let mut bytes = whole.clone();
        bytes[page * 4096 + 200..page * 4096 + 264].fill(0xaa);
        match open(&bytes) {
            Err(MlsError::WrongStorageKey) => assert_eq!(page, 0),
            Err(MlsError::Damaged(_)) => damaged += 1,
            Ok(()) => assert_ne!(page, 0),
            Err(other) => panic!("page {page}: {other:?}"),
        }
    }
    assert!(damaged > 5, "{damaged}");
    let cut = open(&whole[..whole.len() / 8192 * 4096]);
    assert!(matches!(cut, Err(MlsError::Damaged(_))), "{cut:?}");
    let emptied = open(&[]);
    assert!(matches!(emptied, Err(MlsError::Damaged(_))), "{emptied:?}");
    assert_eq!(open(&whole), Ok(()));
}

/// A phone replaces a damaged device, so a signature key that only failed to be read is not a lost one, even if the table
/// itself reads well right after.
#[test]
fn only_a_lost_signature_key_is_damage() {
    let server = Server::new();
    let alice = Person::new("alice");
    let after = |change: &str| {
        let path = database();
        drop(device_at(
            &path,
            &alice.account,
            &alice.id,
            &server,
            1,
            DeviceKind::Full,
        ));
        let hex: String = STORAGE_KEY.iter().map(|b| format!("{b:02x}")).collect();
        let file = rusqlite::Connection::open(&path).unwrap();
        file.execute_batch(&format!("PRAGMA key = \"x'{hex}'\"; {change}"))
            .unwrap();
        drop(file);
        Device::open(&path, &STORAGE_KEY).map(|_| ())
    };
    assert_eq!(after(""), Ok(()));
    let missing = after("DELETE FROM openmls_signature_keys;");
    assert!(matches!(missing, Err(MlsError::Damaged(_))), "{missing:?}");
    let broken = after("UPDATE openmls_signature_keys SET signature_key = x'00';");
    assert!(matches!(broken, Err(MlsError::Damaged(_))), "{broken:?}");
    // The version, which only the search for the key looks at, fails to be computed: the search fails, the keys are whole.
    let unread = after(
        "ALTER TABLE openmls_signature_keys RENAME TO kept;
         CREATE VIEW openmls_signature_keys AS
             SELECT public_key, signature_key, abs(-9223372036854775807 - 1) AS provider_version FROM kept;",
    );
    assert!(matches!(unread, Err(MlsError::Storage(_))), "{unread:?}");
}

/// The hybrid suite puts two X-Wing keys of 1216 bytes into every key package: one still fits the
/// 4 KB `accounts` takes, with the longest account id an account can have.
#[test]
fn a_hybrid_key_package_fits_what_accounts_takes() {
    let server = Server::new();
    let person = Person::new(&"x".repeat(64));
    let device = person.device(&server, 1);
    let package = device.key_package(true).unwrap();
    eprintln!("key package: {} bytes", package.len());
    assert!(package.len() <= 4096, "{} bytes", package.len());
}
