// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used)]

use ring::signature::{Ed25519KeyPair, KeyPair as _};
use zeyt_keys::{AccountSecret, DeviceCertFields, DeviceKind};

use super::*;

const GROUP: &[u8] = b"chat-generation-1";
const ENTRY: &[u8] = b"0b8f3c0e-6f0a-4c56-9d1e-2f7a5c1d9e10";
const RING: [u8; 32] = [0x11; 32];

struct Author {
    account: AccountSecret,
    device: Ed25519KeyPair,
    cert: DeviceCert,
}

fn author(id: &str, seed: u8) -> Author {
    let account = AccountSecret::from_seed(&[seed; 32]).unwrap();
    let device = Ed25519KeyPair::from_seed_unchecked(&[seed + 1; 32]).unwrap();
    let cert = DeviceCert::issue(
        &account,
        DeviceCertFields {
            account_id: id.to_owned(),
            account_key_version: 1,
            device_id: [seed; 16],
            signature_key: device.public_key().as_ref().try_into().unwrap(),
            kind: DeviceKind::Full,
            created_at: 1_795_000_000,
        },
    )
    .unwrap();
    Author {
        account,
        device,
        cert,
    }
}

impl Author {
    fn sign(&self) -> impl FnOnce(&[u8]) -> Result<[u8; SIGNATURE_BYTES]> + '_ {
        |message| Ok(self.device.sign(message).as_ref().try_into().unwrap())
    }

    fn seal(&self, place: &Place<'_>, content: &[u8]) -> Vec<u8> {
        seal(
            place,
            3,
            Secret::Ring(&RING),
            &self.cert,
            content,
            self.sign(),
        )
        .unwrap()
    }
}

fn place(kind: Kind) -> Place<'static> {
    Place {
        kind,
        group_id: GROUP,
        conversation_id: 7_001,
        entry_id: ENTRY,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn a_record_opens_in_its_place_and_names_its_author() {
    let alice = author("alice", 1);
    for kind in [Kind::Message, Kind::Notice, Kind::Reaction, Kind::Draft, Kind::Profile, Kind::Contact] {
        let block = alice.seal(&place(kind), b"hello");
        assert_eq!(ring_version_of(&block).unwrap(), 3);
        let opened = open(&place(kind), Secret::Ring(&RING), &block).unwrap();
        assert_eq!(opened.content, b"hello");
        assert_eq!(opened.ring_version, 3);
        assert_eq!(opened.cert, alice.cert);
        let key = alice.account.public();
        opened
            .check_author("alice", |pinned| *pinned == key, None, 1_800_000_000)
            .unwrap();
    }
}

#[test]
fn padding_takes_the_smallest_step_and_reads_strictly() {
    for (length, step) in [
        (0, 256),
        (252, 256),
        (253, 1024),
        (1020, 1024),
        (1021, 4096),
        (4093, 16 * 1024),
        (16 * 1024 - 3, 64 * 1024),
        (CONTENT_MOST, 64 * 1024),
    ] {
        let content = vec![0xa5; length];
        let padded = pad(&content).unwrap();
        assert_eq!(padded.len(), step, "{length}");
        assert_eq!(unpad(&padded).unwrap(), &content[..]);
    }
    assert!(pad(&vec![0; CONTENT_MOST + 1]).is_err());

    let mut padded = pad(b"hi").unwrap().to_vec();
    // A filler that is not zeros.
    padded[200] = 1;
    assert!(unpad(&padded).is_err());
    // A size that is not a step.
    assert!(unpad(&pad(b"hi").unwrap()[..255]).is_err());
    // A length past the end.
    let mut long = pad(b"hi").unwrap().to_vec();
    long[..4].copy_from_slice(&300u32.to_be_bytes());
    assert!(unpad(&long).is_err());
    // A bigger step than the content needs: a second spelling of the same content.
    let mut wide = vec![0u8; 1024];
    wide[..4].copy_from_slice(&2u32.to_be_bytes());
    wide[4..6].copy_from_slice(b"hi");
    assert!(unpad(&wide).is_err());
    assert!(unpad(&[]).is_err());
}

#[test]
fn every_short_message_is_one_size() {
    let alice = author("alice", 1);
    let yes = alice.seal(&place(Kind::Message), "да".as_bytes());
    let sticker = alice.seal(&place(Kind::Message), &[7u8; 200]);
    assert_eq!(yes.len(), sticker.len());
}

#[test]
fn a_block_does_not_open_anywhere_else() {
    let alice = author("alice", 1);
    let at = place(Kind::Message);
    let block = alice.seal(&at, b"hello");
    let elsewhere = [
        Place {
            kind: Kind::Reaction,
            ..at
        },
        Place {
            kind: Kind::Notice,
            ..at
        },
        Place {
            kind: Kind::Draft,
            ..at
        },
        Place {
            group_id: b"chat-generation-2",
            ..at
        },
        Place {
            conversation_id: 7_002,
            ..at
        },
        Place {
            entry_id: b"another-message",
            ..at
        },
    ];
    for other in elsewhere {
        assert_eq!(
            open(&other, Secret::Ring(&RING), &block),
            Err(ContentError::Undecryptable),
            "{other:?}"
        );
    }
    assert_eq!(
        open(&at, Secret::Ring(&[0x12; 32]), &block),
        Err(ContentError::Undecryptable)
    );
    // The ring version is bound too: a block cannot be relabelled as sealed by another version.
    let mut relabelled = block.clone();
    relabelled[4] ^= 1;
    assert_eq!(
        open(&at, Secret::Ring(&RING), &relabelled),
        Err(ContentError::Undecryptable)
    );
}

#[test]
fn a_changed_block_does_not_open() {
    let alice = author("alice", 1);
    let at = place(Kind::Message);
    let block = alice.seal(&at, b"hello");
    for index in [5, 17, 80, 200, block.len() - 1] {
        let mut changed = block.clone();
        changed[index] ^= 0x80;
        assert_eq!(
            open(&at, Secret::Ring(&RING), &changed),
            Err(ContentError::Undecryptable),
            "{index}"
        );
    }
    let mut version = block.clone();
    version[0] = 2;
    assert!(matches!(
        open(&at, Secret::Ring(&RING), &version),
        Err(ContentError::Malformed(_))
    ));
    assert!(matches!(
        open(&at, Secret::Ring(&RING), &block[..100]),
        Err(ContentError::Malformed(_))
    ));
    assert!(open(&at, Secret::Ring(&RING), &[]).is_err());
}

#[test]
fn a_notice_key_opens_notices_and_nothing_else() {
    let alice = author("alice", 1);
    let root = notice_root(&RING).unwrap();
    let notice = alice.seal(&place(Kind::Notice), b"notice");
    let opened = open(&place(Kind::Notice), Secret::NoticeRoot(&root), &notice).unwrap();
    assert_eq!(opened.content, b"notice");

    let message = alice.seal(&place(Kind::Message), b"message");
    assert!(matches!(
        open(&place(Kind::Message), Secret::NoticeRoot(&root), &message),
        Err(ContentError::Invalid(_))
    ));
    // Nor by pretending the message is a notice, nor by using the notice key as a ring key.
    assert_eq!(
        open(&place(Kind::Notice), Secret::NoticeRoot(&root), &message),
        Err(ContentError::Undecryptable)
    );
    assert_eq!(
        open(&place(Kind::Message), Secret::Ring(&root), &message),
        Err(ContentError::Undecryptable)
    );
    assert!(
        seal(
            &place(Kind::Message),
            3,
            Secret::NoticeRoot(&root),
            &alice.cert,
            b"x",
            alice.sign()
        )
        .is_err()
    );
}

/// A block as someone who has the ring key but not the author's device would make it.
fn forged(place: &Place<'_>, signer: &Author, cert: &[u8], content: &[u8]) -> Vec<u8> {
    let padded = pad(content).unwrap();
    let bound = bound(place, 3).unwrap();
    let signature: [u8; SIGNATURE_BYTES] = signer
        .device
        .sign(&signed(&bound, &padded))
        .as_ref()
        .try_into()
        .unwrap();
    assemble(
        place,
        3,
        Secret::Ring(&RING),
        &bound,
        &signature,
        cert,
        &padded,
        [9; 12],
    )
    .unwrap()
}

#[test]
fn whoever_holds_the_ring_cannot_write_as_someone_else() {
    let alice = author("alice", 1);
    let bob = author("bob", 5);
    let at = place(Kind::Message);
    let alice_key = alice.account.public();

    // Bob signs with his own device and attaches Alice's certificate: the signature is not that device's.
    let block = forged(&at, &bob, alice.cert.to_bytes(), b"I owe Bob");
    assert!(matches!(
        open(&at, Secret::Ring(&RING), &block),
        Err(ContentError::Unverified(_))
    ));

    // Bob signs as himself: the block opens, but its author is Bob, not Alice.
    let block = forged(&at, &bob, bob.cert.to_bytes(), b"I owe Bob");
    let opened = open(&at, Secret::Ring(&RING), &block).unwrap();
    assert!(matches!(
        opened.check_author("alice", |pinned| *pinned == alice_key, None, 0),
        Err(ContentError::Unverified(_))
    ));

    // Bob makes an account key of his own, certifies a device as «alice» with it: not the key the roster pins.
    let fake = author("alice", 9);
    let block = forged(&at, &fake, fake.cert.to_bytes(), b"I owe Bob");
    let opened = open(&at, Secret::Ring(&RING), &block).unwrap();
    assert!(matches!(
        opened.check_author("alice", |pinned| *pinned == alice_key, None, 0),
        Err(ContentError::Unverified(_))
    ));

    // A certificate that is not one at all.
    let block = forged(&at, &bob, b"not a certificate", b"I owe Bob");
    assert!(matches!(
        open(&at, Secret::Ring(&RING), &block),
        Err(ContentError::Unverified(_))
    ));

    // And sealing refuses a signer that is not the certificate's device.
    assert!(seal(&at, 3, Secret::Ring(&RING), &alice.cert, b"x", bob.sign()).is_err());
}

#[test]
fn a_revoked_device_signs_nothing_new() {
    let alice = author("alice", 1);
    let key = alice.account.public();
    let block = alice.seal(&place(Kind::Message), b"hello");
    let opened = open(&place(Kind::Message), Secret::Ring(&RING), &block).unwrap();
    let pinned = |pinned: &AccountPublic| *pinned == key;
    // Recorded before the revocation: still the author's.
    opened
        .check_author("alice", pinned, Some(2_000), 1_999)
        .unwrap();
    assert!(
        opened
            .check_author("alice", pinned, Some(2_000), 2_000)
            .is_err()
    );
    assert!(
        opened
            .check_author("alice", pinned, Some(2_000), 2_500)
            .is_err()
    );
    // An unknown timestamp (0) never bypasses revocation.
    assert!(
        opened
            .check_author("alice", pinned, Some(2_000), 0)
            .is_err()
    );
    // Oversized blocks are rejected before allocating or decrypting.
    let mut huge = vec![0u8; BLOCK_MOST + 1];
    huge[0] = FORMAT;
    assert!(matches!(
        ring_version_of(&huge),
        Err(ContentError::Malformed(_))
    ));
}

#[test]
fn a_report_discloses_what_was_signed() {
    let alice = author("alice", 1);
    let at = place(Kind::Message);
    let block = alice.seal(&at, b"something to report");
    let opened = open(&at, Secret::Ring(&RING), &block).unwrap();
    let cert = check_disclosed(
        &at,
        opened.ring_version,
        &opened.content,
        &opened.signature,
        opened.cert.to_bytes(),
    )
    .unwrap();
    assert_eq!(cert.fields().account_id, "alice");
    // Other words, another message or another chat are not what was signed.
    let other = Place {
        entry_id: b"another",
        ..at
    };
    for (place, content) in [(at, &b"something else"[..]), (other, &opened.content[..])] {
        assert!(
            check_disclosed(
                &place,
                3,
                content,
                &opened.signature,
                opened.cert.to_bytes()
            )
            .is_err()
        );
    }
    assert!(
        check_disclosed(
            &at,
            4,
            &opened.content,
            &opened.signature,
            opened.cert.to_bytes()
        )
        .is_err()
    );
}

#[test]
fn places_are_checked() {
    let alice = author("alice", 1);
    let at = place(Kind::Message);
    let long = [0u8; ENTRY_ID_MOST + 1];
    for bad in [
        Place {
            group_id: b"",
            ..at
        },
        Place {
            group_id: &[0; GROUP_ID_MOST + 1],
            ..at
        },
        Place {
            entry_id: b"",
            ..at
        },
        Place {
            entry_id: &long,
            ..at
        },
    ] {
        assert!(
            seal(
                &bad,
                1,
                Secret::Ring(&RING),
                &alice.cert,
                b"x",
                alice.sign()
            )
            .is_err()
        );
    }
}

/// The vector the Swift and Kotlin tests open too (ZeytCrypto): fixed keys and nonce.
pub(crate) const VECTOR_CONTENT: &[u8] =
    b"\x08\x80\x90\x92\x82\xe7\x33\x1a\x0c\xd0\x9f\xd1\x80\xd0\xb8\xd0\xb2\xd0\xb5\xd1\x82";
const VECTOR_BLOCK_SHA256: &str = include_str!("../tests/vector.sha256");

fn vector() -> Vec<u8> {
    let alice = author("alice", 1);
    seal_with(
        &place(Kind::Message),
        3,
        Secret::Ring(&RING),
        &alice.cert,
        VECTOR_CONTENT,
        alice.sign(),
        [0x42; 12],
    )
    .unwrap()
}

#[test]
fn the_vector_is_stable() {
    let block = vector();
    if std::env::var_os("ZEYT_WRITE_VECTORS").is_some() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
        std::fs::write(dir.join("vector.hex"), hex(&block)).unwrap();
        std::fs::write(
            dir.join("vector.sha256"),
            hex(digest(&SHA256, &block).as_ref()),
        )
        .unwrap();
    }
    assert_eq!(
        hex(digest(&SHA256, &block).as_ref()),
        VECTOR_BLOCK_SHA256.trim()
    );
    let stored = unhex(include_str!("../tests/vector.hex").trim());
    assert_eq!(stored, block);
    let opened = open(&place(Kind::Message), Secret::Ring(&RING), &stored).unwrap();
    assert_eq!(opened.content, VECTOR_CONTENT);
    assert_eq!(opened.cert.fields().account_id, "alice");
}

/// The notice vector: what the iOS notification extension opens with a notice key alone.
pub(crate) const NOTICE_CONTENT: &[u8] =
    b"\x08\x80\x90\x92\x82\xe7\x33\xa2\x01\x0c\xd0\x9f\xd1\x80\xd0\xb8\xd0\xb2\xd0\xb5\xd1\x82";
const NOTICE_ROOT: &str = include_str!("../tests/notice-root.hex");

#[test]
fn the_notice_vector_is_stable() {
    let alice = author("alice", 1);
    let block = seal_with(
        &place(Kind::Notice),
        3,
        Secret::Ring(&RING),
        &alice.cert,
        NOTICE_CONTENT,
        alice.sign(),
        [0x43; 12],
    )
    .unwrap();
    let root = notice_root(&RING).unwrap();
    if std::env::var_os("ZEYT_WRITE_VECTORS").is_some() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
        std::fs::write(dir.join("notice.hex"), hex(&block)).unwrap();
        std::fs::write(dir.join("notice-root.hex"), hex(root.as_ref())).unwrap();
    }
    assert_eq!(hex(root.as_ref()), NOTICE_ROOT.trim());
    let stored = unhex(include_str!("../tests/notice.hex").trim());
    assert_eq!(stored, block);
    let opened = open(&place(Kind::Notice), Secret::NoticeRoot(&root), &stored).unwrap();
    assert_eq!(opened.content, NOTICE_CONTENT);
}

#[cfg(feature = "schema")]
#[test]
fn the_vector_is_a_message() {
    use prost::Message as _;
    let content = schema::ZeytContent::decode(VECTOR_CONTENT).unwrap();
    assert_eq!(content.text, "Привет");
    assert_eq!(content.sent_at, 1_780_000_000_000);
    let notice = schema::ZeytContent::decode(NOTICE_CONTENT).unwrap();
    assert_eq!(notice.notice.as_deref(), Some("Привет"));
}

/// A message sent through a bot's inline results: the vector's text with
/// `via_bot` (field 24) beside it, as an app writes it.
#[cfg(feature = "schema")]
const VIA_BOT_CONTENT: &[u8] =
    b"\x08\x80\x90\x92\x82\xe7\x33\x1a\x0c\xd0\x9f\xd1\x80\xd0\xb8\xd0\xb2\xd0\xb5\xd1\x82\
\xc2\x01\x0f\x08\x81\xa0\x94\xa5\x8d\x1d\x12\x06gifbot";

#[cfg(feature = "schema")]
#[test]
fn via_bot_comes_back_and_an_app_before_it_reads_the_rest() {
    use prost::Message as _;
    // This schema: the field reads, and writing it again gives the same bytes.
    let content = schema::ZeytContent::decode(VIA_BOT_CONTENT).unwrap();
    assert_eq!(content.text, "Привет");
    assert_eq!(
        content.via_bot,
        Some(schema::ViaBot {
            bot_id: 1_000_000_000_001,
            username: "gifbot".into()
        })
    );
    assert_eq!(content.encode_to_vec(), VIA_BOT_CONTENT);
    let written = schema::ZeytContent {
        sent_at: 1_780_000_000_000,
        text: "Привет".into(),
        via_bot: Some(schema::ViaBot {
            bot_id: 1_000_000_000_001,
            username: "gifbot".into(),
        }),
        ..Default::default()
    };
    assert_eq!(written.encode_to_vec(), VIA_BOT_CONTENT);

    // An app from before the field: its schema stops at field 23. It reads the message as it is and leaves `via_bot`
    // alone; the «Обновите приложение» notice is only for a record with no field it knows (content.proto, at the top).
    #[derive(Clone, PartialEq, prost::Message)]
    struct Before {
        #[prost(uint64, tag = "1")]
        sent_at: u64,
        #[prost(string, tag = "3")]
        text: String,
        #[prost(message, optional, tag = "23")]
        profile: Option<schema::GroupProfile>,
    }
    let before = Before::decode(VIA_BOT_CONTENT).unwrap();
    assert_eq!(
        (before.sent_at, before.text.as_str()),
        (1_780_000_000_000, "Привет")
    );
    let only_via_bot = schema::ZeytContent {
        via_bot: content.via_bot.clone(),
        ..Default::default()
    }
    .encode_to_vec();
    assert_eq!(
        Before::decode(only_via_bot.as_slice()).unwrap(),
        Before::default(),
        "nothing it knows: the notice"
    );

    // Sealed and opened like any record: the field changes nothing in how a block is made.
    let alice = author("alice", 1);
    let block = alice.seal(&place(Kind::Message), VIA_BOT_CONTENT);
    let opened = open(&place(Kind::Message), Secret::Ring(&RING), &block).unwrap();
    assert_eq!(opened.content, VIA_BOT_CONTENT);
}

#[test]
fn revoked_author_cannot_hide_post_revocation_sent_at_behind_other_fields() {
    let alice = author("alice", 1);
    let key = alice.account.public();
    // Revoked at 1_780_000_000; server backdates `recorded_at`, while signed `sent_at` is 1_790_000_000_000 ms.
    // 1) Field 3 (`text = "hi"`) placed before field 1 (`sent_at = 1_790_000_000_000`):
    let reordered = b"\x1a\x02hi\x08\x80\xa8\xd6\x88\x85\x34";
    let opened_reordered = open(
        &place(Kind::Message),
        Secret::Ring(&RING),
        &alice.seal(&place(Kind::Message), reordered),
    )
    .unwrap();
    assert!(
        opened_reordered
            .check_author(
                "alice",
                |pinned| *pinned == key,
                Some(1_780_000_000),
                1_770_000_000,
            )
            .is_err()
    );

    // 2) Prefixing `sent_at = 0` (`0x08 0x00`) before the real `sent_at` (protobuf last-write-wins):
    let duplicate = b"\x08\x00\x1a\x02hi\x08\x80\xa8\xd6\x88\x85\x34";
    let opened_duplicate = open(
        &place(Kind::Message),
        Secret::Ring(&RING),
        &alice.seal(&place(Kind::Message), duplicate),
    )
    .unwrap();
    assert!(
        opened_duplicate
            .check_author(
                "alice",
                |pinned| *pinned == key,
                Some(1_780_000_000),
                1_770_000_000,
            )
            .is_err()
    );
}

proptest::proptest! {
    #[test]
    fn bytes_from_the_network_never_panic(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..2048)) {
        let _ = open(&place(Kind::Message), Secret::Ring(&RING), &bytes);
        let _ = ring_version_of(&bytes);
        let _ = unpad(&bytes);
        let _ = check_disclosed(&place(Kind::Message), 1, &bytes, &bytes, &bytes);
    }

    #[test]
    fn any_content_comes_back(content in proptest::collection::vec(proptest::num::u8::ANY, 0..6000)) {
        let alice = author("alice", 1);
        let block = alice.seal(&place(Kind::Draft), &content);
        let opened = open(&place(Kind::Draft), Secret::Ring(&RING), &block).unwrap();
        proptest::prop_assert_eq!(opened.content, content);
    }
}
