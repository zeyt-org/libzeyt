// SPDX-License-Identifier: Apache-2.0
//! The fuzz target on the files Tink Java encrypted (crates/media/tests/tink) and on their mutations, on any compiler.
//! No match for libFuzzer, which follows coverage, but it runs everywhere libzeyt is built.

use std::path::Path;

/// How many mutations of each seed.
const ROUNDS: usize = 2_000;

struct Random(u64);

impl Random {
    fn next(&mut self) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 32).expect("32 bits fit")
    }
}

fn mutate(seed: &[u8], random: &mut Random) -> Vec<u8> {
    let mut bytes = seed.to_vec();
    for _ in 0..=random.next() % 4 {
        if bytes.is_empty() {
            bytes.push(0);
        }
        let place = random.next() % bytes.len();
        let value = u8::try_from(random.next() & 0xff).expect("masked");
        match random.next() % 5 {
            0 => bytes[place] = value,
            1 => bytes[place] ^= 1 << (value % 8),
            2 => bytes.insert(place, value),
            3 => {
                bytes.remove(place);
            }
            // Longer lengths and nesting than the frame has: where a parser trusts a prefix.
            _ => bytes[place] = 0xff,
        }
    }
    bytes
}

fn through(target: fn(&[u8]), seeds: &[Vec<u8>]) {
    through_rounds(target, seeds, ROUNDS);
}

fn through_rounds(target: fn(&[u8]), seeds: &[Vec<u8>], rounds: usize) {
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    for seed in seeds {
        target(seed);
        for _ in 0..rounds {
            target(&mutate(seed, &mut random));
        }
    }
}

/// Files Tink Java encrypted (crates/media/tests/tink) and their mutations.
#[test]
fn tink_files_and_their_mutations() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../crates/media/tests/tink");
    let mut seeds: Vec<Vec<u8>> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .filter_map(|entry| std::fs::read(entry.ok()?.path()).ok())
        .collect();
    seeds.sort();
    assert_eq!(seeds.len(), 6, "the six Tink files");
    through(zeyt_fuzz::media_file, &seeds);
}

/// Signed certificates, revocations, QR codes, requests, copy addresses, key copies and archive records, each behind
/// the byte that picks its reader, and their mutations.
#[test]
fn keys_and_their_mutations() {
    use zeyt_keys::copy::CopyAddress;
    use zeyt_keys::link::{LinkOffer, LinkRequest};
    use zeyt_keys::{AccountSecret, DeviceCert, DeviceCertFields, DeviceKind, Revocation};

    let account = AccountSecret::from_seed(&[0x11; 32]).expect("a key");
    let cert = DeviceCert::issue(
        &account,
        DeviceCertFields {
            account_id: "acc".to_owned(),
            account_key_version: 1,
            device_id: [7; 16],
            signature_key: [9; 32],
            kind: DeviceKind::Full,
            created_at: 1,
        },
    )
    .expect("a certificate");
    let revocation = Revocation::issue(&account, "acc", 1, [7; 16], 2).expect("a revocation");
    let offer = LinkOffer::new(LinkRequest {
        device_id: [1; 16],
        signature_key: [2; 32],
        kind: DeviceKind::Web,
    })
    .expect("an offer");
    let address = CopyAddress::issue(&account, "acc", 1).expect("an address");
    let long = u16::try_from(cert.to_bytes().len()).expect("a short certificate");
    let inside = [&[5; 64][..], &long.to_be_bytes(), cert.to_bytes(), &[6; 32]].concat();
    let copy = address
        .seal_raw(&zeyt_fuzz::copy_place(), &inside)
        .expect("a copy");
    let own = zeyt_fuzz::archive_cert();
    let long = u16::try_from(own.to_bytes().len()).expect("a short certificate");
    let archived = [
        &[5; 64][..],
        &long.to_be_bytes(),
        own.to_bytes(),
        b"content",
    ]
    .concat();
    let picked = |which: u8, bytes: &[u8]| [&[which][..], bytes].concat();
    let seeds = vec![
        picked(0, cert.to_bytes()),
        picked(1, revocation.to_bytes()),
        picked(2, &offer.qr().to_bytes()),
        picked(3, offer.request_bytes()),
        picked(4, &[0; 80]),
        picked(5, address.to_bytes()),
        picked(6, &copy),
        picked(7, &inside),
        picked(8, &zeyt_fuzz::archive_record(&archived)),
        picked(9, &archived),
    ];
    let seeds = [seeds, zeyt_fuzz::keys_code_seeds()].concat();
    through(zeyt_fuzz::keys_input, &seeds);
}

/// A sealed record, its inside as a member of the chat could forge it, padded content and a `ZeytContent`, and their
/// mutations.
#[test]
fn records_and_their_mutations() {
    through_rounds(zeyt_fuzz::content_input, &zeyt_fuzz::content_seeds(), 1000);
}

/// Real MLS messages, a welcome, group info, a ring, a roster and sealed content, and their mutations, against a member
/// device on a real database: fewer rounds, since each one is a transaction on disk.
#[test]
fn mls_bytes_and_their_mutations() {
    through_rounds(zeyt_fuzz::mls_input, &zeyt_fuzz::mls_seeds(), 300);
}

/// A device record and copies of the person's key as the storage server stores them, and their mutations.
#[test]
fn drive_inputs_and_their_mutations() {
    use zeyt_drive::{DeviceKeys, DeviceRecord, Key, PersonKey};
    let account = zeyt_keys::AccountSecret::from_seed(&[9; 32]).expect("an account key");
    let device = DeviceKeys::from_seed(&[5; 32]).expect("device keys");
    let record = DeviceRecord::issue(&account, "acc", [5; 16], device.public()).expect("a record");
    let person = PersonKey::from_seed(&Key::from_bytes(&[6; 32]).expect("a key")).expect("a person key");
    let copy = person.seal_for_device("acc", 1, "device:06", &device.public()).expect("a copy");
    let picked = |which: u8, bytes: &[u8]| [&[which][..], bytes].concat();
    let seeds = vec![picked(0, record.to_bytes()), picked(1, &copy), picked(2, &copy), picked(3, &[0; 60]), picked(4, &[10; 120]), picked(5, &[0; 80])];
    through(zeyt_fuzz::drive_input, &seeds);
}

/// Every record of a Zeyt Docs stream, each behind the byte that picks its reader, and their mutations.
#[test]
fn doc_records_and_their_mutations() {
    use zeyt_doc::binding::{Binding, DocKind};
    use zeyt_doc::check::Mark;
    use zeyt_doc::comment::{Comment, CommentContent, CommentHeader, Event};
    use zeyt_doc::epoch::{Epoch, EpochKey};
    use zeyt_doc::presence::{Presence, PresenceContent, PresenceHeader};
    use zeyt_doc::snapshot::{Head, Manifest, SnapshotKey, SnapshotState};
    use zeyt_doc::update::{Update, UpdateContent, UpdateHeader};
    use zeyt_doc::{DeviceKeys, EngineId, Key, Place};

    let place = Place { volume: [0x11; 16], doc_id: [0x22; 16] };
    let author = zeyt_doc::Author { account: "anna".into(), device: [0x44; 16] };
    let device = DeviceKeys::from_seed(&[5; 32]).expect("device keys");
    let k_e = EpochKey::from_bytes(&[2; 32]).expect("a key");
    let keys = k_e.derive(&place, 1).expect("keys");
    let volume_key = Key::from_bytes(&[1; 32]).expect("a key");
    let binding = Binding { place, node: [0x33; 16], kind: DocKind::Sheet, author: author.clone(), b: 0, prev: [0; 32] };
    let epoch = Epoch::seal(&volume_key, place, 1, 1, author.clone(), &k_e).expect("an epoch");
    let h = epoch.hash().expect("a hash");
    let header = UpdateHeader { place, epoch: h, author: author.clone(), peer: 7, n: 0, len: 3, prev: [0; 32] };
    let update = Update::seal(&device, &keys, header, &UpdateContent { engine: EngineId::Loro, changes: b"changes".to_vec() })
        .expect("an edit");
    let manifest = Manifest {
        place,
        epoch: h,
        author: author.clone(),
        snapshot: [0x55; 16],
        prev: [0; 32],
        covered: 5,
        blob: [0x66; 16],
        heads: vec![Head { peer: 7, next: 3, hash: [8; 32] }, Head { peer: 9, next: 1, hash: [9; 32] }],
        sealed_key: Manifest::seal_key(&keys, &place, &h, &[0x55; 16], &SnapshotKey::from_bytes(&[3; 32]).expect("a key"))
            .expect("a sealed key"),
    };
    let comment = Comment::seal(
        &device,
        &keys,
        CommentHeader { place, epoch: h, author: author.clone(), n: 0, prev: [0; 32] },
        &CommentContent { carried: None, thread: [0x77; 16], event: Event::Create, target: [0; 32], text: "текст".into(), mentions: vec!["a".into(), "b".into()] },
    )
    .expect("a comment");
    let presence = Presence::seal(
        &device,
        &keys,
        PresenceHeader { place, epoch: h, author: author.clone(), session: 1, counter: 2 },
        &PresenceContent { applied: 5, heads: [1; 32], selection: b"cursor".to_vec() },
    )
    .expect("a presence record");
    let mark = Mark {
        applied: 9,
        bindings: 1,
        epoch: 1,
        snapshot_covered: 5,
        snapshot: [3; 32],
        peers: vec![(manifest.heads[0], Some(author.clone())), (manifest.heads[1], None)],
        frozen: vec![7],
        comments: vec![(author.clone(), 3, [4; 32])],
        comments_frozen: vec![author.clone()],
        cuts: vec![(author, 4)],
        epochs: vec![(1, 2)],
    };
    // Plaintexts as they are inside: format, fields, canonical padding.
    let mut update_plain = vec![1, 1, 0, 1, 0, 0, 0, 3, b'a', b'b', b'c'];
    update_plain.resize(256, 0);
    let mut comment_plain = [&[1u8][..], &[0x77; 16], &[2], &[0; 32], &[0, 2, b'o', b'k'], &[0, 0, 0, 1, 1, b'a']].concat();
    comment_plain.resize(256, 0);
    let mut presence_plain = [&[1u8][..], &[0; 8], &[1; 32], &[0, 3, 1, 2, 3]].concat();
    presence_plain.resize(256, 0);

    let picked = |which: u8, parts: &[&[u8]]| [&[which][..], &parts.concat()].concat();
    let seeds = vec![
        picked(0, &[&binding.to_bytes().expect("bytes")]),
        picked(1, &[&epoch.to_bytes().expect("bytes")]),
        picked(2, &[&update.header.to_bytes().expect("bytes")]),
        picked(3, &[&[4], &update.header.to_bytes().expect("bytes"), &update.body]),
        picked(4, &[&manifest.to_bytes().expect("bytes")]),
        picked(5, &[&[4], &comment.header.to_bytes().expect("bytes"), &comment.body]),
        picked(6, &[&[4], &presence.header.to_bytes().expect("bytes"), &presence.body]),
        picked(7, &[&SnapshotState { engine: EngineId::Yrs, state: b"state".to_vec() }.to_bytes()]),
        picked(8, &[&zeyt_doc::attribute::value(&[0x22; 16])]),
        picked(9, &[&mark.to_bytes().expect("bytes")]),
        picked(10, &[&[0], &update_plain]),
        picked(10, &[&[1], &comment_plain]),
        picked(10, &[&[2], &presence_plain]),
    ];
    for (index, which) in [(10, 0u8), (11, 1), (12, 2)] {
        assert!(zeyt_doc::fuzzing::read_plain(which, &seeds[index][2..]), "seed plaintext {which} reads");
    }
    through(zeyt_fuzz::doc_input, &seeds);
}
