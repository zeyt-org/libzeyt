// SPDX-License-Identifier: Apache-2.0
//! What comes from the network, as libzeyt reads it: a file of the media storage, whatever bytes the bucket, a proxy or a
//! broken download hand the phone. `cargo fuzz` feeds it the bytes it invents; `cargo test` feeds it the Tink files and
//! their mutations, so the same check runs where libFuzzer does not. A panic here is a finding.
#![forbid(unsafe_code)]

use sha2::Digest as _;
use zeyt_keys::archive;

/// A file from the bucket (zeyt-media): the bucket, a proxy or a broken download hands the phone any bytes. With the
/// vectors' key (`crates/media/tests/tink.rs`): what opens whole opens segment by segment to the same content.
pub fn media_file(bytes: &[u8]) {
    let key_bytes: Vec<u8> = (0..32).collect();
    let key = zeyt_media::FileKey::from_bytes(&key_bytes).expect("32 bytes");
    let size = bytes.len() as u64;
    let Ok(layout) = zeyt_media::Layout::of_ciphertext(size) else {
        return;
    };
    let plain_size = layout.plain_size();
    let digest: [u8; 32] = sha2::Sha256::digest(bytes).into();
    let mut whole = Vec::new();
    let opened = zeyt_media::decrypt(&key, &digest, plain_size, size, bytes, &mut whole).is_ok();
    let header = bytes.get(..40).unwrap_or(bytes);
    let Ok(reader) = zeyt_media::Reader::new(&key, header, size, plain_size) else {
        assert!(!opened, "a file that opened whole has a header");
        return;
    };
    let mut parts = Vec::new();
    for index in 0..layout.segments() {
        let range = layout.ciphertext_range(index);
        let segment = &bytes[usize::try_from(range.start).expect("fits")
            ..usize::try_from(range.end).expect("fits")];
        match reader.open(index, segment) {
            Ok(part) => parts.extend(part),
            Err(_) => {
                assert!(!opened, "a file that opened whole opens segment by segment");
                return;
            }
        }
    }
    assert!(opened, "every segment opened, so the whole file does");
    assert_eq!(parts, whole);
}

/// What a device of the account or the server's relay hands zeyt-keys. The first byte picks
/// the reader; whatever reads back is written back to the same bytes, so a reader accepts one spelling of each value.
pub fn keys_input(bytes: &[u8]) {
    let Some((&which, rest)) = bytes.split_first() else {
        return;
    };
    match which % 13 {
        0 => {
            if let Ok(cert) = zeyt_keys::DeviceCert::parse(rest) {
                assert_eq!(cert.to_bytes(), rest, "a certificate has one spelling");
            }
        }
        1 => {
            if let Ok(revocation) = zeyt_keys::Revocation::parse(rest) {
                assert_eq!(revocation.to_bytes(), rest, "a revocation has one spelling");
            }
        }
        2 => {
            if let Ok(qr) = zeyt_keys::link::LinkQr::parse(rest) {
                assert_eq!(qr.to_bytes(), rest, "a QR has one spelling");
                let text = qr.to_text();
                assert_eq!(zeyt_keys::link::LinkQr::parse_text(&text).ok(), Some(qr));
            }
        }
        5 => {
            if let Ok(address) = zeyt_keys::copy::CopyAddress::parse(rest) {
                assert_eq!(address.to_bytes(), rest, "an address has one spelling");
            }
        }
        6 => {
            // A copy of a content key, as the server hands it.
            let _ = copy_secret().open(b"fuzz", rest);
        }
        7 => {
            // The inside of a copy, sealed to the right address: its key is public, so the server can do that.
            let account = zeyt_keys::AccountSecret::from_seed(&[0x11; 32]).expect("a key");
            let address =
                zeyt_keys::copy::CopyAddress::issue(&account, "acc", 1).expect("an address");
            let copy = address
                .seal_raw(&copy_place(), rest)
                .expect("a copy of anything");
            if let Ok(opened) = copy_secret().open(b"fuzz", &copy) {
                assert_eq!(
                    rest.get(66..),
                    Some(&[opened.cert.to_bytes(), &opened.key[..]].concat()[..]),
                    "a copy has one spelling"
                );
            }
        }
        8 => {
            // A record of the account's archive, as the server hands it.
            let own = archive_cert();
            let opened = archive::open(&copy_secret(), &own, &ARCHIVED, rest);
            assert!(opened.is_err(), "nobody signed it");
        }
        9 => {
            // The inside of one, sealed to the right address: the server can do that too, but not sign.
            let record = archive_record(rest);
            let opened = archive::open(&copy_secret(), &archive_cert(), &ARCHIVED, &record);
            assert!(opened.is_err(), "nobody signed it");
        }
        10 => {
            // The copy of the account key a passkey opens, as `accounts` hands it: only what this passkey sealed.
            if let Ok(opened) =
                zeyt_keys::recovery::open_backup_passkey(&passkey_secret(), rest, "acc")
            {
                assert_eq!(opened.account_id, "acc", "a copy opens for its account");
            }
        }
        11 => {
            // The other device's message of the code exchange, from the relay.
            let (exchange, _) = zeyt_keys::link::CodeExchange::start(
                LINK_CODE,
                b"fuzz",
                zeyt_keys::link::CodeSide::Approver,
            )
            .expect("an exchange");
            let _ = exchange.finish(rest);
        }
        12 => {
            // A scanned safety number: only the other person's QR of this very pair matches.
            let (mine, theirs) = safety_numbers();
            if let Ok(matches) = mine.matches_qr(rest) {
                assert_eq!(matches, rest == theirs.qr(), "one QR matches");
            }
        }
        3 => {
            if zeyt_keys::link::LinkRequest::parse(rest).is_ok() {
                assert_eq!(
                    zeyt_keys::link::LinkRequest::respelled(rest).ok().as_deref(),
                    Some(rest),
                    "a request has one spelling"
                );
            }
        }
        _ => {
            // A grant from the relay for a device waiting to be linked: nothing but the right sealed grant opens.
            let offer = zeyt_keys::link::LinkOffer::new(zeyt_keys::link::LinkRequest {
                device_id: [1; 16],
                signature_key: [2; 32],
                kind: zeyt_keys::DeviceKind::Full,
            })
            .expect("an offer");
            assert!(
                offer.accept(rest, "acc").is_err(),
                "random bytes are no grant"
            );
        }
    }
}

const ARCHIVED: archive::Archived<'static> = archive::Archived::Group(b"fuzz");
const LINK_CODE: &str = "12345678";

fn passkey_secret() -> zeyt_keys::recovery::PasskeySecret {
    zeyt_keys::recovery::PasskeySecret::from_bytes(&[0x33; 32]).expect("32 bytes")
}

/// The safety number of two accounts, as each of them has it.
fn safety_numbers() -> (zeyt_keys::SafetyNumber, zeyt_keys::SafetyNumber) {
    use zeyt_keys::{AccountSecret, SafetyNumber};
    let mine = AccountSecret::from_seed(&[0x11; 32]).expect("a key");
    let theirs = AccountSecret::from_seed(&[0x12; 32]).expect("a key");
    let (mine, theirs) = (mine.public(), theirs.public());
    (
        SafetyNumber::new("acc", &mine, "other", &theirs).expect("a safety number"),
        SafetyNumber::new("other", &theirs, "acc", &mine).expect("a safety number"),
    )
}

/// Real bytes for the readers [`keys_input`] picks with 10, 11 and 12: a passkey's copy of the account key, the new
/// device's message of the code exchange, the other person's safety number QR.
pub fn keys_code_seeds() -> Vec<Vec<u8>> {
    let picked = |which: u8, bytes: &[u8]| [&[which][..], bytes].concat();
    let contents = zeyt_keys::recovery::BackupContents {
        account_id: "acc".to_owned(),
        account_key_version: 1,
        account: zeyt_keys::AccountSecret::from_seed(&[0x11; 32]).expect("a key"),
        verified: Vec::new(),
    };
    let copy =
        zeyt_keys::recovery::seal_backup_passkey(&passkey_secret(), &contents).expect("a copy");
    let (_, message) = zeyt_keys::link::CodeExchange::start(
        LINK_CODE,
        b"fuzz",
        zeyt_keys::link::CodeSide::NewDevice,
    )
    .expect("an exchange");
    let (_, theirs) = safety_numbers();
    vec![
        picked(10, &copy),
        picked(11, &message),
        picked(12, theirs.qr()),
    ]
}

/// A device of the account whose archive [`keys_input`] reads. No one has its signature key.
pub fn archive_cert() -> zeyt_keys::DeviceCert {
    let account = zeyt_keys::AccountSecret::from_seed(&[0x11; 32]).expect("a key");
    zeyt_keys::DeviceCert::issue(
        &account,
        zeyt_keys::DeviceCertFields {
            account_id: "acc".to_owned(),
            account_key_version: 1,
            device_id: [7; 16],
            signature_key: [9; 32],
            kind: zeyt_keys::DeviceKind::Full,
            created_at: 1,
        },
    )
    .expect("a certificate")
}

/// `inside` as a record [`keys_input`] reads.
pub fn archive_record(inside: &[u8]) -> Vec<u8> {
    let account = zeyt_keys::AccountSecret::from_seed(&[0x11; 32]).expect("a key");
    let address = zeyt_keys::copy::CopyAddress::issue(&account, "acc", 1).expect("an address");
    archive::seal_raw(&address, &ARCHIVED, inside).expect("a record")
}

fn copy_secret() -> zeyt_keys::copy::CopySecret {
    let account = zeyt_keys::AccountSecret::from_seed(&[0x11; 32]).expect("a key");
    zeyt_keys::copy::CopySecret::of(&account, "acc", 1).expect("a copy key")
}

/// Where the copies [`keys_input`] reads belong.
pub fn copy_place() -> zeyt_keys::copy::CopyPlace<'static> {
    zeyt_keys::copy::CopyPlace {
        group_id: b"fuzz",
        ring_version: 1,
        created_epoch: 0,
    }
}

/// A device in a group, made once: what the network can hand a member.
struct Member {
    device: zeyt_mls::Device,
    group: zeyt_mls::Group,
    /// The account's own group: the one that holds records.
    own: zeyt_mls::Group,
    stranger: zeyt_mls::Device,
    /// A device that joined the account's own group by itself and has no ring: it restores one from copies.
    late: (zeyt_mls::Device, zeyt_mls::Group),
}

fn member() -> &'static std::sync::Mutex<Member> {
    use zeyt_keys::{AccountSecret, DeviceCert, DeviceCertFields, DeviceKind};
    static MEMBER: std::sync::OnceLock<std::sync::Mutex<Member>> = std::sync::OnceLock::new();
    MEMBER.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("zeyt-fuzz-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a temporary directory");
        let account = AccountSecret::from_seed(&[0x11; 32]).expect("a key");
        let make = |number: u8| {
            let signer = zeyt_mls::DeviceSigner::generate().expect("a signer");
            let cert = DeviceCert::issue(
                &account,
                DeviceCertFields {
                    account_id: "acc".to_owned(),
                    account_key_version: 1,
                    device_id: [number; 16],
                    signature_key: signer.public_key(),
                    kind: DeviceKind::Full,
                    created_at: 0,
                },
            )
            .expect("a certificate");
            zeyt_mls::Device::create(
                &dir.join(format!("{number}.db")),
                &[0x5a; 32],
                signer,
                cert.to_bytes(),
                &[0x42; 32],
            )
            .expect("a device")
        };
        let device = make(1);
        let owner = zeyt_mls::RosterEntry {
            account_id: "acc".to_owned(),
            account_key_version: 1,
            account_key: account.public(),
            role: zeyt_mls::Role::Owner,
            previous_keys: Vec::new(),
            joined: 0,
        };
        let (group, _) = zeyt_mls::Group::create(&device, b"fuzz", owner.clone()).expect("a group");
        let (mut own, _) =
            zeyt_mls::Group::create_own(&device, b"fuzz-own", owner).expect("a group");
        // Two versions, and the fuzzer gets copies of the second alone: the ring never becomes whole.
        own.rotate(&device).expect("a new version");
        own.confirm(&device).expect("confirmed");
        let late = make(3);
        let info = own.group_info(&device).expect("group info");
        let (late_group, _) = zeyt_mls::Group::join_external(&late, &info).expect("joined");
        std::sync::Mutex::new(Member {
            device,
            group,
            own,
            stranger: make(2),
            late: (late, late_group),
        })
    })
}

/// Whatever the server relays to a member: the first byte picks what it claims to be. Nothing panics, a roster has one
/// spelling, and a group a device refuses to join is not left on it.
pub fn mls_input(bytes: &[u8]) {
    let Some((&which, rest)) = bytes.split_first() else {
        return;
    };
    let mut member = member()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Member {
        device,
        group,
        stranger,
        late: (late, late_group),
        ..
    } = &mut *member;
    match which % 10 {
        0 => {
            if let Ok(roster) = zeyt_mls::Roster::parse(rest) {
                assert_eq!(roster.to_bytes(), rest, "a roster has one spelling");
            }
        }
        1 => {
            let _ = group.process(device, rest);
            // A commit left pending by nothing: the group stays usable.
            assert!(group.epoch() < u64::MAX);
        }
        2 => {
            let before = stranger.groups().expect("the stranger's groups");
            if zeyt_mls::Group::join_welcome(stranger, rest, None).is_err() {
                assert_eq!(
                    stranger.groups().expect("the stranger's groups"),
                    before,
                    "a refused welcome leaves nothing"
                );
            }
        }
        3 => {
            let before = stranger.groups().expect("the stranger's groups");
            if zeyt_mls::Group::join_external(stranger, rest).is_err() {
                assert_eq!(
                    stranger.groups().expect("the stranger's groups"),
                    before,
                    "a refused join leaves nothing"
                );
            }
        }
        4 => {
            let _ = group.install_ring(device, rest);
        }
        8 | 9 => {
            // What a record of the archive keeps, opened and signed: only a device of the account gets this far.
            let local = which % 10 == 9;
            if let Ok(again) = zeyt_mls::PastGroup::respelled(rest, local) {
                assert_eq!(again, rest, "a past group has one spelling");
            }
        }
        6 => {
            let restored = late_group
                .restore_ring(late, &copy_secret(), &[rest.to_vec()], 0)
                .expect("copies are refused one by one");
            assert!(!restored.whole, "the first version is nowhere");
            assert!(late_group.seal_ring(late).is_err(), "nothing to hand on");
        }
        7 => {
            let newest = rest
                .get(..4)
                .map_or(1, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
            let _ = zeyt_keys::copy::header(rest);
            if let Ok(restored) = late_group.restore_ring(late, &copy_secret(), &[], newest) {
                assert!(!restored.whole, "the first version is nowhere");
            }
        }
        _ => {
            let version = rest
                .get(..4)
                .map_or(1, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
            let _ = group.open_content(b"entry", version, rest.get(4..).unwrap_or_default());
        }
    }
}

/// Real bytes of each kind [`mls_input`] reads, behind the byte that picks the reader: seeds for its mutations.
pub fn mls_seeds() -> Vec<Vec<u8>> {
    let mut member = member()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Member {
        device,
        group,
        own,
        stranger,
        ..
    } = &mut *member;
    let account = zeyt_keys::AccountSecret::from_seed(&[0x11; 32]).expect("a key");
    let address = zeyt_keys::copy::CopyAddress::issue(&account, "acc", 1).expect("an address");
    let copies = own.key_copies(device, &[address], 1).expect("a copy");
    // So that a past group has one of each thing it can have.
    let revocation = zeyt_keys::Revocation::issue(&account, "acc", 1, [0x77; 16], 5);
    let revocation = revocation.expect("a revocation");
    device
        .note_revoked(revocation.to_bytes())
        .expect("a revocation of the account's own key");
    // As the app does once it has read a group's log: nothing is sealed before.
    for group in [&mut *group, &mut *own] {
        let known = group.catching_up(device);
        group
            .caught_up(device, known)
            .expect("read since the revocation");
    }
    let past = own.past(device).expect("a past group");
    let picked = |which: u8, bytes: &[u8]| [&[which][..], bytes].concat();
    let roster = group.roster().expect("a roster").to_bytes();
    let info = group.group_info(device).expect("group info");
    let ring = group.seal_ring(device).expect("a ring");
    let (version, sealed) = group
        .seal_content(device, b"entry", b"content")
        .expect("content");
    let message = group.send(device, b"hello").expect("a message");
    // A welcome for the stranger into a group of its own, so the member's group stays as it is.
    let owner = group.roster().expect("a roster").accounts()[0].clone();
    let (mut other, _) = zeyt_mls::Group::create(device, b"seed", owner).expect("a group");
    let package = stranger.key_package(false).expect("a key package");
    let out = other.add_devices(device, &[package]).expect("an add");
    other.discard(device).expect("discarded");
    vec![
        picked(0, &roster),
        picked(1, &message),
        picked(1, &out.commit),
        picked(2, out.welcome.as_deref().expect("a welcome")),
        picked(3, &info),
        picked(4, &ring),
        picked(5, &[&version.to_be_bytes()[..], &sealed].concat()),
        picked(6, &copies[0].sealed),
        picked(7, &2u32.to_be_bytes()),
        picked(8, &past.spelled(false).expect("a record's content")),
        picked(9, &past.spelled(true).expect("a stored one")),
    ]
}

const RECORD_KEY: [u8; 32] = [0x11; 32];

fn record_place(entry_id: &[u8]) -> zeyt_content::Place<'_> {
    zeyt_content::Place {
        kind: zeyt_content::Kind::Message,
        group_id: b"fuzz-own",
        conversation_id: 1,
        entry_id,
    }
}

/// A chat's sealed record and what is inside it, from the server or from the other person,
/// who holds the ring and can seal anything: the first byte picks the reader. Nothing panics, padding has one
/// spelling, and bytes that are not a signed record never come out as one.
pub fn content_input(bytes: &[u8]) {
    use prost::Message as _;
    let Some((&which, rest)) = bytes.split_first() else {
        return;
    };
    match which % 5 {
        0 => {
            // A block as the server hands it, against a real device and its ring.
            let member = member()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = member.own.open_record(
                &member.device,
                zeyt_mls::RecordKind::Message,
                1,
                b"entry",
                "acc",
                0,
                rest,
            );
        }
        1 => {
            if let Ok(content) = zeyt_content::unpad(rest) {
                let padded = zeyt_content::pad(content).expect("it was padded");
                assert_eq!(&padded[..], rest, "a padded content has one spelling");
            }
        }
        2 => {
            // The inside of a block, sealed with the right key by someone who holds the ring.
            let place = record_place(b"entry");
            let secret = zeyt_content::Secret::Ring(&RECORD_KEY);
            let Ok(block) = zeyt_content::seal_raw(&place, 1, secret, rest) else {
                return;
            };
            if let Ok(opened) = zeyt_content::open(&place, secret, &block) {
                // What opens was signed by the device its certificate names, for exactly this place.
                zeyt_content::check_disclosed(
                    &place,
                    opened.ring_version,
                    &opened.content,
                    &opened.signature,
                    opened.cert.to_bytes(),
                )
                .expect("an opened record is a signed one");
            }
        }
        3 => {
            if let Ok(content) = zeyt_content::schema::ZeytContent::decode(rest) {
                let _ = content.encode_to_vec();
            }
        }
        _ => {
            let (signature, content) = rest.split_at(rest.len().min(64));
            let _ = zeyt_content::check_disclosed(
                &record_place(b"entry"),
                1,
                content,
                signature,
                content,
            );
        }
    }
}

/// Real bytes of each kind [`content_input`] reads, behind the byte that picks the reader.
pub fn content_seeds() -> Vec<Vec<u8>> {
    use prost::Message as _;
    let member = member()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let content = zeyt_content::schema::ZeytContent {
        sent_at: 1_780_000_000_000,
        text: "Привет".to_owned(),
        reply: Some(zeyt_content::schema::Reply {
            message_id: 7,
            preview: Some("да".to_owned()),
            ..Default::default()
        }),
        ..Default::default()
    }
    .encode_to_vec();
    let (_, block) = member
        .own
        .seal_record(
            &member.device,
            zeyt_mls::RecordKind::Message,
            1,
            b"entry",
            &content,
        )
        .expect("a record");
    let opened = member
        .own
        .open_record(
            &member.device,
            zeyt_mls::RecordKind::Message,
            1,
            b"entry",
            "acc",
            0,
            &block,
        )
        .expect("it opens");
    let padded = zeyt_content::pad(&content).expect("padded");
    let inside = [
        &opened.signature[..],
        &(opened.cert.len() as u16).to_be_bytes(),
        &opened.cert,
        &padded,
    ]
    .concat();
    let picked = |which: u8, bytes: &[u8]| [&[which][..], bytes].concat();
    vec![
        picked(0, &block),
        picked(1, &padded),
        picked(2, &inside),
        picked(3, &content),
        picked(4, &[&opened.signature[..], &content].concat()),
    ]
}

/// What the storage server hands a device (zeyt-drive): device records, copies of the person's
/// key, its history, nodes, metadata and blocks. Fixed keys stand for the device; nothing the server invents opens, and
/// nothing panics. The first byte picks the reader.
pub fn drive_input(bytes: &[u8]) {
    use zeyt_drive::node::{Kind, NodeSeal, Parent};
    use zeyt_drive::{DeviceKeys, DeviceRecord, Key, Manifest, Metadata, PersonKey};
    let Some((&which, rest)) = bytes.split_first() else {
        return;
    };
    let account = zeyt_keys::AccountSecret::from_seed(&[9; 32]).expect("an account key");
    let device = DeviceKeys::from_seed(&[5; 32]).expect("device keys");
    let person = PersonKey::from_seed(&Key::from_bytes(&[6; 32]).expect("a key")).expect("a person key");
    let published = person.publish(&device, "acc", 1).expect("a generation");
    let key = Key::from_bytes(&[3; 32]).expect("a key");
    match which % 6 {
        0 => {
            if let Ok(record) = DeviceRecord::verify(rest, "acc", &account.public()) {
                assert_eq!(record.to_bytes(), rest, "a record has one spelling");
            }
        }
        1 => {
            assert!(PersonKey::open_for_device(rest, &device, "acc", &published, "device:05").is_err(), "an invented copy opens");
        }
        2 => {
            assert!(person.open_history(rest, "acc", 2, std::slice::from_ref(&published)).is_err(), "an invented history opens");
        }
        3 => {
            assert!(Metadata::open(rest, &key, &[7; 16]).is_err(), "invented metadata opens");
        }
        4 => {
            let Some((split, rest)) = rest.split_first() else { return };
            let (name, node_key) = rest.split_at(usize::from(*split).min(rest.len()));
            let seal = NodeSeal { name: name.to_vec(), name_hash: [0; 32], node_key: node_key.to_vec(), signature: [0; 64], generations: None };
            let parent = Parent::Folder { id: [1; 16], key: &key, generation: 1 };
            assert!(seal.open(&device.public(), parent, None, [2; 16], Kind::Folder).is_err(), "an unsigned node opens");
        }
        _ => {
            let content = zeyt_drive::ContentKey::generate().expect("a content key");
            assert!(content.open_part(&[7; 16], 0, rest).is_err(), "an invented block opens");
            assert!(content.open_parts(&[7; 16], rest).is_err(), "an invented list of parts opens");
            let _ = Manifest { blocks: vec![] };
        }
    }
}

fn split_at_most(bytes: &[u8], at: usize) -> (&[u8], &[u8]) {
    bytes.split_at(at.min(bytes.len()))
}

/// A record of a Zeyt Docs stream as the server hands it: any bytes, behind the byte that picks the
/// reader. What reads has one spelling; what opens under the vectors' keys was sealed by them; nothing panics.
pub fn doc_input(bytes: &[u8]) {
    use zeyt_doc::binding::Binding;
    use zeyt_doc::check::Mark;
    use zeyt_doc::comment::{Comment, CommentHeader};
    use zeyt_doc::epoch::{Epoch, EpochKey};
    use zeyt_doc::presence::{Presence, PresenceHeader};
    use zeyt_doc::snapshot::{Manifest, SnapshotState};
    use zeyt_doc::update::{Update, UpdateHeader};
    let Some((&which, rest)) = bytes.split_first() else {
        return;
    };
    let place = zeyt_doc::Place { volume: [0x11; 16], doc_id: [0x22; 16] };
    let keys = EpochKey::from_bytes(&[2; 32]).expect("a key").derive(&place, 1).expect("keys");
    let volume_key = zeyt_doc::Key::from_bytes(&[1; 32]).expect("a key");
    match which % 12 {
        0 => {
            if let Ok(binding) = Binding::from_bytes(rest) {
                assert_eq!(binding.to_bytes().expect("writes back"), rest, "a binding has one spelling");
            }
        }
        1 => {
            if let Ok(epoch) = Epoch::from_bytes(rest) {
                assert_eq!(epoch.to_bytes().expect("writes back"), rest, "an epoch has one spelling");
                let _ = epoch.open_key(&volume_key);
            }
        }
        2 => {
            if let Ok(header) = UpdateHeader::from_bytes(rest) {
                assert_eq!(header.to_bytes().expect("writes back").as_slice(), rest, "a header has one spelling");
            }
        }
        3 => {
            let Some((&account, rest)) = rest.split_first() else { return };
            let (header, body) = split_at_most(rest, 134 + usize::from(account));
            if let Ok(update) = Update::from_parts(header, body, &[0; 64]) {
                let _ = update.open(&keys);
            }
        }
        4 => {
            if let Ok(manifest) = Manifest::from_bytes(rest) {
                assert_eq!(manifest.to_bytes().expect("writes back"), rest, "a manifest has one spelling");
                let _ = manifest.open_key(&keys);
            }
        }
        5 => {
            if let Ok(header) = CommentHeader::from_bytes(rest) {
                assert_eq!(header.to_bytes().expect("writes back").as_slice(), rest, "a header has one spelling");
            }
            let Some((&account, rest)) = rest.split_first() else { return };
            let (header, body) = split_at_most(rest, 122 + usize::from(account));
            if let Ok(comment) = Comment::from_parts(header, body, &[0; 64]) {
                let _ = comment.open(&keys);
            }
        }
        6 => {
            if let Ok(header) = PresenceHeader::from_bytes(rest) {
                assert_eq!(header.to_bytes().expect("writes back").as_slice(), rest, "a header has one spelling");
            }
            let Some((&account, rest)) = rest.split_first() else { return };
            let (header, body) = split_at_most(rest, 98 + usize::from(account));
            if let Ok(presence) = Presence::from_parts(header, body, &[0; 64]) {
                let _ = presence.open(&keys);
            }
        }
        7 => {
            if let Ok(state) = SnapshotState::from_bytes(rest) {
                assert_eq!(state.to_bytes(), rest, "a state has one spelling");
            }
        }
        8 => {
            if let Ok(doc_id) = zeyt_doc::attribute::parse_value(rest) {
                assert_eq!(zeyt_doc::attribute::value(&doc_id).as_slice(), rest, "a value has one spelling");
            }
        }
        9 => {
            if let Ok(mark) = Mark::from_bytes(rest) {
                let written = mark.to_bytes().expect("writes back");
                if rest.first() == written.first() {
                    assert_eq!(written, rest, "a mark has one spelling");
                } else {
                    assert_eq!(Mark::from_bytes(&written).expect("reads back"), mark, "an older mark upgrades cleanly");
                }
            }
        }
        _ => {
            let Some((&kind, plain)) = rest.split_first() else { return };
            if zeyt_doc::fuzzing::read_plain(kind, plain) {
                assert_eq!(zeyt_doc::fuzzing::respell(kind, plain).as_deref(), Some(plain), "a plaintext has one spelling");
            }
        }
    }
}

/// A call's MLS group (zeyt-calls): two members, a device waiting for its welcome, and the
/// calls service, made anew for every input.
struct Call {
    stand_in: zeyt_calls::mls::StandIn,
    anna: zeyt_calls::mls::CallGroup,
    boris: zeyt_calls::mls::CallGroup,
    vera: zeyt_calls::mls::CallGroup,
    state: zeyt_calls::mls::server::Group,
    welcome: Vec<u8>,
    tree: Vec<u8>,
}

fn call() -> Call {
    use zeyt_calls::mls::{Admission, CallGroup, StandIn, server};
    let stand_in = StandIn::from_seed(&[0x42; 32]).expect("a key");
    let make =
        |identity: &str| CallGroup::new("c1", 0, identity, &stand_in.public()).expect("a device");
    let (mut anna, mut boris, vera) = (make("101:a"), make("102:b"), make("103:c"));
    let info = anna.create().expect("a group");
    let public: [u8; 32] = stand_in.public().try_into().expect("an Ed25519 key");
    let (mut state, _) = server::Group::create("c1", 0, &info, &public).expect("the service's group");
    // The service's record of what it proposed; the stand-in signs the same for the devices.
    let key = server::ServerKey::from_seed(&[0x42; 32]).expect("a key");
    let propose = |state: &mut server::Group, group: &CallGroup, device: &CallGroup| {
        let key_package = device.key_package().expect("a key package");
        let identity = server::key_package_identity(&key_package).expect("it verifies");
        state
            .propose_add(&key_package, &identity, &key)
            .expect("the service signs it");
        stand_in.propose_add(group, &key_package).expect("an add")
    };
    let add = propose(&mut state, &anna, &boris);
    let commit = anna
        .commit(0, &[add], &Admission::Room)
        .expect("a commit")
        .expect("an add to commit");
    state
        .verify_commit(&commit.commit)
        .expect("the service takes it");
    anna.apply(0, &commit.commit, &Admission::Room)
        .expect("applied");
    boris
        .join(
            commit.welcome.as_ref().expect("a welcome"),
            &state.ratchet_tree().expect("a tree"),
        )
        .expect("joined");
    // Vera waits for her welcome: the commit that adds her is taken and applied by both members.
    let add = propose(&mut state, &anna, &vera);
    let commit = anna
        .commit(1, &[add], &Admission::Room)
        .expect("a commit")
        .expect("an add to commit");
    state
        .verify_commit(&commit.commit)
        .expect("the service takes it");
    anna.apply(1, &commit.commit, &Admission::Room)
        .expect("applied");
    boris
        .apply(1, &commit.commit, &Admission::Room)
        .expect("applied");
    let tree = state.ratchet_tree().expect("a tree");
    Call {
        stand_in,
        anna,
        boris,
        vera,
        state,
        welcome: commit.welcome.expect("a welcome"),
        tree,
    }
}

/// What reaches a device or the calls service in a call: commits, proposals, welcomes and trees, rosters, group info,
/// key packages, the service's kept state. Whatever is refused leaves the group in its epoch, and a refused welcome or
/// tree does not cost a device its key package.
pub fn call_input(bytes: &[u8]) {
    use zeyt_calls::mls::{Admission, server};
    let Some((&which, rest)) = bytes.split_first() else {
        return;
    };
    let mut call = call();
    let epoch = call.anna.epoch();
    match which % 8 {
        0 => {
            if call.anna.apply(epoch, rest, &Admission::Room).is_err() {
                assert_eq!(call.anna.epoch(), epoch, "a refused commit changes nothing");
            }
        }
        1 => {
            let _ = call.anna.commit(epoch, &[rest.to_vec()], &Admission::Room);
            assert_eq!(call.anna.epoch(), epoch, "a commit waits for the service");
        }
        2 | 3 => {
            let joined = if which % 8 == 2 {
                call.vera.join(rest, &call.tree)
            } else {
                call.vera.join(&call.welcome, rest)
            };
            if joined.is_err() {
                assert!(call.vera.members().is_empty());
                call.vera
                    .join(&call.welcome, &call.tree)
                    .expect("the key package is still there");
                assert_eq!(call.vera.emoji(), call.anna.emoji());
            }
        }
        4 => {
            let _ = call.boris.open_roster(rest);
        }
        5 => {
            let public: [u8; 32] = call.stand_in.public().try_into().expect("an Ed25519 key");
            let _ = server::Group::create("c1", 0, rest, &public);
            let _ = server::key_package_identity(rest);
        }
        6 => {
            if call.state.verify_commit(rest).is_err() {
                assert_eq!(
                    call.state.epoch(),
                    epoch,
                    "a refused commit changes nothing"
                );
            }
        }
        _ => {
            if let Ok(state) = server::Group::load(rest) {
                let _ = state.ratchet_tree();
            }
        }
    }
}

/// Real messages of a call, behind the byte that picks their reader.
pub fn call_seeds() -> Vec<Vec<u8>> {
    use zeyt_calls::mls::{Admission, CallGroup, server};
    let mut call = call();
    let picked = |which: u8, bytes: &[u8]| [&[which][..], bytes].concat();
    let removal = call
        .stand_in
        .propose_remove(&call.anna, "102:b")
        .expect("a removal");
    let commit = call
        .anna
        .commit(2, std::slice::from_ref(&removal), &Admission::Room)
        .expect("a commit")
        .expect("a removal to commit");
    call.anna.discard();
    let roster = call
        .anna
        .seal_roster(3, &["101".to_owned(), "102".to_owned()])
        .expect("a roster");
    let mut other = CallGroup::new("c1", 0, "104:d", &call.stand_in.public()).expect("a device");
    let info = other.create().expect("a group");
    let key_package = other.key_package().expect("a key package");
    let _ = server::key_package_identity(&key_package).expect("it verifies");
    vec![
        picked(0, &commit.commit),
        picked(1, &removal),
        picked(2, &call.welcome),
        picked(3, &call.tree),
        picked(4, &roster),
        picked(5, &info),
        picked(5, &key_package),
        picked(6, &commit.commit),
        picked(7, &call.state.to_bytes().expect("the state")),
    ]
}

/// Under libFuzzer every panic ends the run: its hook aborts before the unwind. The importers read a foreign file on a
/// thread of their own and answer a panic of the parser there with «the file is damaged»; that is how they are meant
/// to work, so a panic on those threads is left to them. What still ends the run is what ends the app: a stack
/// overflow, a failed allocation, a reader that never returns.
fn leave_import_panics_to_the_import() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let earlier = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |panic| {
            let importing = std::thread::current()
                .name()
                .is_some_and(|name| name.starts_with("zeyt-") && name.ends_with("-import"));
            if !importing {
                earlier(panic);
            }
        }));
    });
}

/// A text document from outside (zeyt-doc-model): the `.docx`, `.md` or `.txt` someone sends, handed to the import as
/// the apps hand it (drive/crates/docs: `doc_docx_import`, `doc_markdown_import`, `doc_text_import`); the import
/// bounds the file's size itself, and a `.docx` goes through the archive's check (`ooxml::precheck`) first. The first
/// byte picks the reader. Nothing panics or runs past the import's time, and what imports opens as a document.
pub fn doc_file(bytes: &[u8]) {
    use zeyt_doc_model::docx::{self, DocxError};
    use zeyt_doc_model::markdown::{import_markdown, import_text};
    let Some((&which, rest)) = bytes.split_first() else {
        return;
    };
    leave_import_panics_to_the_import();
    let imported = match which % 3 {
        0 => docx::import(rest.to_vec(), 1),
        1 => import_markdown(rest.to_vec(), 1),
        _ => import_text(rest.to_vec(), 1),
    };
    match imported {
        Ok(imported) => {
            zeyt_doc_model::DocModel::open(&imported.state, 1).expect("an imported document opens");
        }
        // The reader is left running, and after two of them every import is refused at once: nothing would be read.
        Err(DocxError::TimedOut) => panic!("an import ran past its time"),
        Err(_) => {}
    }
}

/// Real files of each kind [`doc_file`] reads, behind the byte that picks the reader.
pub fn doc_file_seeds() -> Vec<Vec<u8>> {
    let picked = |which: u8, bytes: &[u8]| [&[which][..], bytes].concat();
    let markdown = "# Заголовок\n\nТекст с **жирным**, _курсивом_ и [ссылкой](https://zeyt.org).\n\n\
                    - один\n- два\n  1. вложенный\n\n> цитата\n\n| a | b |\n| - | - |\n| 1 | 2 |\n\n```\nкод\n```\n";
    vec![
        picked(
            0,
            include_bytes!("../../crates/doc-model/fixtures/sample.docx"),
        ),
        picked(1, markdown.as_bytes()),
        picked(2, "Первая строка\nВторая\n\tс табуляцией\n".as_bytes()),
        // «Привет» in Windows-1251: a text file that is not UTF-8.
        picked(2, &[0xCF, 0xF0, 0xE8, 0xE2, 0xE5, 0xF2, b'\n']),
    ]
}

/// A table from outside (zeyt-sheet-model): the `.xlsx` or `.csv` someone sends, handed to the import as the apps hand
/// it (drive/crates/docs: `sheet_xlsx_import`, `sheet_csv_import`); the import bounds the file's size itself. The
/// first byte picks the reader and how a `.csv` is read. Nothing panics or runs past the import's time, and what
/// imports opens as a book whose cells show, formulas of the file evaluated.
pub fn sheet_file(bytes: &[u8]) {
    use zeyt_sheet_model::csv::{CsvDecimal, CsvEncoding, CsvOptions, CsvSeparator, csv_import};
    use zeyt_sheet_model::{SheetBook, XlsxError, xlsx_import};
    let Some((&which, rest)) = bytes.split_first() else {
        return;
    };
    leave_import_panics_to_the_import();
    let csv = |separator, encoding, decimal| {
        let options = CsvOptions {
            separator,
            encoding,
            decimal,
        };
        csv_import(rest.to_vec(), 1, options, "Лист 1".to_owned())
    };
    let imported = match which % 4 {
        0 => xlsx_import(rest.to_vec(), 1),
        1 => csv(CsvSeparator::Auto, CsvEncoding::Auto, CsvDecimal::Comma),
        2 => csv(
            CsvSeparator::Semicolon,
            CsvEncoding::Utf8,
            CsvDecimal::Comma,
        ),
        _ => csv(
            CsvSeparator::Comma,
            CsvEncoding::Windows1251,
            CsvDecimal::Point,
        ),
    };
    match imported {
        Ok(imported) => {
            let book = SheetBook::open(&imported.state, 1).expect("an imported book opens");
            for sheet in book.sheets() {
                let _ = book.window(&sheet.id, 0, 64, 0, 16);
            }
        }
        // As in `doc_file`.
        Err(XlsxError::TimedOut) => panic!("an import ran past its time"),
        Err(_) => {}
    }
}

/// Real files of each kind [`sheet_file`] reads, behind the byte that picks the reader.
pub fn sheet_file_seeds() -> Vec<Vec<u8>> {
    let picked = |which: u8, bytes: &[u8]| [&[which][..], bytes].concat();
    let book = zeyt_sheet_model::SheetBook::create(1, "Бюджет", 20, 6).expect("a book");
    let sheet = book.sheets()[0].id.clone();
    let rows = [
        ("Аренда", "50000"),
        ("Еда", "30000.5"),
        ("Итого", "=SUM(B1:B2)"),
    ];
    for (row, (name, sum)) in (0u32..).zip(rows) {
        book.set_input(&sheet, row, 0, name).expect("a cell");
        book.set_input(&sheet, row, 1, sum).expect("a cell");
    }
    let xlsx = book.xlsx_export().expect("a file").bytes;
    let csv = "Статья;Сумма\nАренда;1 234,5\nЕда;\"10,5\"\nИтого;=SUM(B2:B3)\n";
    vec![
        picked(0, &xlsx),
        picked(1, csv.as_bytes()),
        picked(2, csv.as_bytes()),
        picked(3, b"name,sum\nrent,1234.5\ntotal,=SUM(B2:B2)\n"),
    ]
}

/// What a file or a co-author puts in a cell, as the book hands it to the formula engine (zeyt-sheet-calc,
/// `IdBook::set`): references by ids, and no longer than the book lets an input be (`MAX_INPUT` of zeyt-sheet-model).
/// The book is made anew for every input. An input is refused or evaluated; a book lost to a panic of the engine is a
/// finding.
pub fn sheet_formula(bytes: &[u8]) {
    use zeyt_sheet_calc::ids::{CellId, IdBook, SheetSpec};
    let Ok(input) = std::str::from_utf8(bytes) else {
        return;
    };
    if input.chars().count() > zeyt_sheet_model::MAX_INPUT {
        return;
    }
    let ids = |prefix: &str, count: usize| (0..count).map(|i| format!("{prefix}{i}")).collect();
    let spec = SheetSpec {
        id: "s".to_owned(),
        name: "S".to_owned(),
        rows: ids("r", 8),
        columns: ids("c", 4),
        ..SheetSpec::default()
    };
    let cell = |row: &str, column: &str| CellId::new("s", row, column);
    let cells = vec![
        (cell("r0", "c0"), "21".to_owned()),
        (cell("r1", "c0"), "2".to_owned()),
        (cell("r2", "c0"), "текст".to_owned()),
    ];
    let mut book = IdBook::open(vec![spec], cells).expect("a book");
    let edited = cell("r3", "c1");
    if book.set(&[(edited.clone(), input)]).is_ok() {
        let _ = book.value(&edited);
    }
    assert!(!book.lost(), "the engine panicked");
}

/// Inputs of each kind [`sheet_formula`] reads: formulas by ids and in A1, a number, text, an error, and one the
/// engine's guard refuses.
pub fn sheet_formula_seeds() -> Vec<Vec<u8>> {
    [
        "=SUM({r0|c0}:{r1|c0})*2",
        "=IF({r0|c0}>20,\"да\",\"нет\")&\" \"&{r2|c0}",
        "+{r0|c0}*2",
        "=COUNTIF(A1:A8,\">0\")",
        "=1/0",
        "-5",
        "текст",
        "=WEBSERVICE(\"https://x\")",
    ]
    .iter()
    .map(|input| input.as_bytes().to_vec())
    .collect()
}
