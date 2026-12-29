// SPDX-License-Identifier: Apache-2.0
//! each record is refused if any byte changes, a byte is added or removed, the format, kind, engine or
//! event is another, or a bound is passed; the encoder refuses what it cannot write whole.

use super::vectors::{PEER, PLACE, THREAD, author, made};
use crate::binding::{Binding, DocKind};
use crate::comment::{self, Comment, CommentContent, CommentHeader, Event};
use crate::epoch::{Epoch, EpochKeys};
use crate::presence::{self, Presence, PresenceContent, PresenceHeader};
use crate::snapshot::{HEADS_MOST, Head, Manifest, SnapshotState};
use crate::update::{Update, UpdateContent, UpdateHeader};
use crate::{DevicePublic, DocError, EngineId, Key, crypto};

/// Every way to break `bytes` by one byte: each changed, each removed, one added at each place.
fn broken(bytes: &[u8]) -> impl Iterator<Item = Vec<u8>> + '_ {
    let changed = (0..bytes.len()).map(move |i| {
        let mut b = bytes.to_vec();
        b[i] ^= 0x01;
        b
    });
    let removed = (0..bytes.len()).map(move |i| {
        let mut b = bytes.to_vec();
        b.remove(i);
        b
    });
    let added = (0..=bytes.len()).map(move |i| {
        let mut b = bytes.to_vec();
        b.insert(i, 0);
        b
    });
    changed.chain(removed).chain(added)
}

fn read_update(public: &DevicePublic, keys: &EpochKeys, header: &[u8], body: &[u8], signature: &[u8]) -> Result<(), DocError> {
    let update = Update::from_parts(header, body, signature)?;
    update.verify(public)?;
    update.open(keys).map(|_| ())
}

fn read_comment(public: &DevicePublic, keys: &EpochKeys, header: &[u8], body: &[u8], signature: &[u8]) -> Result<(), DocError> {
    let comment = Comment::from_parts(header, body, signature)?;
    comment.verify(public)?;
    comment.open(keys).map(|_| ())
}

fn read_presence(public: &DevicePublic, keys: &EpochKeys, header: &[u8], body: &[u8], signature: &[u8]) -> Result<(), DocError> {
    let presence = Presence::from_parts(header, body, signature)?;
    presence.verify(public)?;
    presence.open(keys).map(|_| ())
}

#[test]
fn any_byte_changed_added_or_removed_is_refused() {
    let m = made();
    let public = m.device.public();

    let binding = m.binding.to_bytes().unwrap();
    let signature = m.binding.sign(&m.device).unwrap();
    for bytes in broken(&binding) {
        assert!(Binding::from_bytes(&bytes).and_then(|b| b.verify(&public, &signature)).is_err());
    }
    for sig in broken(&signature) {
        assert!(m.binding.verify(&public, &sig).is_err());
    }

    let epoch = m.epoch.to_bytes().unwrap();
    let signature = m.epoch.sign(&m.device).unwrap();
    for bytes in broken(&epoch) {
        assert!(Epoch::from_bytes(&bytes).and_then(|e| e.verify(&public, &signature)).is_err());
    }
    // Even unsigned, a changed epoch does not open k_e: its fields but the device are the key's aad (the device is
    // bound by the signature).
    for bytes in broken(&epoch) {
        if let Ok(e) = Epoch::from_bytes(&bytes)
            && (e.place, e.epoch, e.generation, &e.sealed_key) != (m.epoch.place, m.epoch.epoch, m.epoch.generation, &m.epoch.sealed_key)
        {
            assert!(e.open_key(&m.volume_key).is_err());
        }
    }

    let manifest = m.manifest.to_bytes().unwrap();
    let signature = m.manifest.sign(&m.device).unwrap();
    for bytes in broken(&manifest) {
        assert!(Manifest::from_bytes(&bytes).and_then(|x| x.verify(&public, &signature)).is_err());
    }

    let u = &m.update;
    let header = u.header.to_bytes().unwrap();
    for bytes in broken(&header) {
        assert!(read_update(&public, &m.keys, &bytes, &u.body, &u.signature).is_err());
    }
    for bytes in broken(&u.body) {
        assert!(read_update(&public, &m.keys, &header, &bytes, &u.signature).is_err());
    }
    for bytes in broken(&u.signature) {
        assert!(read_update(&public, &m.keys, &header, &u.body, &bytes).is_err());
    }

    let c = &m.comment;
    let header = c.header.to_bytes().unwrap();
    for bytes in broken(&header) {
        assert!(read_comment(&public, &m.keys, &bytes, &c.body, &c.signature).is_err());
    }
    for bytes in broken(&c.body) {
        assert!(read_comment(&public, &m.keys, &header, &bytes, &c.signature).is_err());
    }

    let p = &m.presence;
    let header = p.header.to_bytes().unwrap();
    for bytes in broken(&header) {
        assert!(read_presence(&public, &m.keys, &bytes, &p.body, &p.signature).is_err());
    }
    for bytes in broken(&p.body) {
        assert!(read_presence(&public, &m.keys, &header, &bytes, &p.signature).is_err());
    }
}

/// A body sealed properly around a plaintext the format does not allow: what only a broken or hostile writer makes.
fn sealed_plain(key: &Key, aad: &[u8], plain: &[u8]) -> Vec<u8> {
    crypto::seal_with(key, None, aad, plain).unwrap()
}

fn update_plain(format: u8, kind: u8, engine: u16, changes: &[u8]) -> Vec<u8> {
    let mut plain = vec![format, kind];
    plain.extend_from_slice(&engine.to_be_bytes());
    plain.extend_from_slice(&u32::try_from(changes.len()).unwrap().to_be_bytes());
    plain.extend_from_slice(changes);
    plain
}

#[test]
fn another_format_kind_engine_or_padding_is_refused() {
    let m = made();
    let header = m.update.header.to_bytes().unwrap();
    let open = |plain: Vec<u8>| {
        let body = sealed_plain(&m.keys.updates, &header, &plain);
        Update { header: m.update.header.clone(), body, signature: [0; 64] }.open(&m.keys)
    };
    let pad = |mut plain: Vec<u8>| {
        plain.resize(plain.len().div_ceil(256) * 256, 0);
        plain
    };
    assert!(open(pad(update_plain(1, 1, 1, b"ok"))).is_ok());
    assert_eq!(open(pad(update_plain(2, 1, 1, b"ok"))), Err(DocError::Newer("format")), "a newer app's, not damage");
    assert_eq!(open(pad(update_plain(1, 2, 1, b"ok"))), Err(DocError::Malformed("update content")));
    assert_eq!(open(pad(update_plain(1, 1, 3, b"ok"))), Err(DocError::Newer("engine")));
    assert_eq!(open(pad(update_plain(0, 1, 1, b"ok"))), Err(DocError::Malformed("update content")));
    assert!(open(pad(update_plain(1, 1, 2, b"ok"))).is_ok(), "yrs is a known engine");
    // Padding: canonical only — no extra block of zeros, no non-zero byte, a multiple of 256.
    let mut extra = pad(update_plain(1, 1, 1, b"ok"));
    extra.extend_from_slice(&[0; 256]);
    assert!(open(extra).is_err());
    let mut dirty = pad(update_plain(1, 1, 1, b"ok"));
    dirty[255] = 1;
    assert!(open(dirty).is_err());
    assert!(open(update_plain(1, 1, 1, b"ok")).is_err(), "unpadded");
    // Content that fills the blocks exactly takes no padding.
    let exact = update_plain(1, 1, 1, &[7; 256 - 8]);
    assert_eq!(exact.len(), 256);
    assert!(open(exact).is_ok());
    // A length prefix past the end.
    let mut long = pad(update_plain(1, 1, 1, b"ok"));
    long[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(open(long).is_err());

    // Comments: an unknown event, text where the event has none, a target where it has none, unsorted mentions, NUL.
    let c_header = m.comment.header.to_bytes().unwrap();
    let open_comment = |content: &CommentContent| {
        let body = sealed_plain(&m.keys.comments, &c_header, &comment_plain_unchecked(content));
        Comment { header: m.comment.header.clone(), body, signature: [0; 64] }.open(&m.keys)
    };
    let good = CommentContent { carried: None, thread: THREAD, event: Event::Reply, target: [0; 32], text: "да".into(), mentions: vec![] };
    assert!(open_comment(&good).is_ok());
    let mut plain = comment_plain_unchecked(&good);
    plain[17] = 15;
    let body = sealed_plain(&m.keys.comments, &c_header, &plain);
    assert_eq!(
        Comment { header: m.comment.header.clone(), body, signature: [0; 64] }.open(&m.keys),
        Err(DocError::Newer("comment event")),
        "an event of a newer app"
    );
    for bad in [
        CommentContent { event: Event::Resolve, ..good.clone() },
        CommentContent { text: String::new(), ..good.clone() },
        CommentContent { target: [1; 32], ..good.clone() },
        CommentContent { event: Event::Edit, ..good.clone() },
        CommentContent { mentions: vec!["boris".into(), "anna".into()], ..good.clone() },
        CommentContent { mentions: vec!["anna".into(), "anna".into()], ..good.clone() },
        CommentContent { text: "a\0b".into(), ..good.clone() },
    ] {
        assert!(open_comment(&bad).is_err(), "{bad:?}");
        assert_eq!(bad.to_plain().err(), Some(DocError::Invalid("comment")), "the encoder refuses too: {bad:?}");
    }

    // Versions: event 10 names, 11 takes the name off; the target is H(manifest), the thread the
    // snapshot's id; a name of 1–128 characters on one line, no mentions.
    let name = CommentContent { carried: None, thread: THREAD, event: Event::NameVersion, target: [7; 32], text: "Версия 1".into(), mentions: vec![] };
    let unname = CommentContent { event: Event::UnnameVersion, text: String::new(), ..name.clone() };
    let longest = CommentContent { text: "я".repeat(128), ..name.clone() };
    for good in [&name, &unname, &longest] {
        assert!(open_comment(good).is_ok(), "{good:?}");
    }
    for bad in [
        CommentContent { text: "я".repeat(129), ..name.clone() },
        CommentContent { text: String::new(), ..name.clone() },
        CommentContent { text: "две\nстроки".into(), ..name.clone() },
        CommentContent { text: "две\u{2028}строки".into(), ..name.clone() },
        CommentContent { text: "\r".into(), ..name.clone() },
        CommentContent { target: [0; 32], ..name.clone() },
        CommentContent { thread: [0; 16], ..name.clone() },
        CommentContent { mentions: vec!["anna".into()], ..name.clone() },
        CommentContent { text: "имя".into(), ..unname.clone() },
        CommentContent { target: [0; 32], ..unname.clone() },
    ] {
        assert!(open_comment(&bad).is_err(), "{bad:?}");
        assert_eq!(bad.to_plain().err(), Some(DocError::Invalid("comment")), "the encoder refuses too: {bad:?}");
    }
}

/// The comment plaintext without the encoder's checks, padded.
fn comment_plain_unchecked(content: &CommentContent) -> Vec<u8> {
    let mut plain = vec![1];
    plain.extend_from_slice(&content.thread);
    plain.push(content.event.number());
    plain.extend_from_slice(&content.target);
    plain.extend_from_slice(&u16::try_from(content.text.len()).unwrap().to_be_bytes());
    plain.extend_from_slice(content.text.as_bytes());
    plain.extend_from_slice(&u32::try_from(content.mentions.len()).unwrap().to_be_bytes());
    for mention in &content.mentions {
        plain.push(u8::try_from(mention.len()).unwrap());
        plain.extend_from_slice(mention.as_bytes());
    }
    plain.resize(plain.len().div_ceil(256) * 256, 0);
    plain
}

#[test]
fn headers_and_manifests_keep_their_rules() {
    let m = made();
    let header = m.update.header;
    // len ≥ 1; n + len within 2^63 − 1; prev zeros at n = 0.
    assert!(UpdateHeader { len: 0, ..header.clone() }.to_bytes().is_err());
    assert!(UpdateHeader { n: crate::COUNTER_MOST, len: 1, prev: [1; 32], ..header.clone() }.to_bytes().is_err());
    assert!(UpdateHeader { n: crate::COUNTER_MOST - 1, len: 1, prev: [1; 32], ..header.clone() }.to_bytes().is_ok());
    assert!(UpdateHeader { prev: [1; 32], ..header.clone() }.to_bytes().is_err());
    let mut bytes = header.to_bytes().unwrap();
    bytes[0] = 2;
    assert!(UpdateHeader::from_bytes(&bytes).is_err());

    // Bodies: 28 + 256·k only.
    let h = header.to_bytes().unwrap();
    assert!(Update::from_parts(&h, &m.update.body[..m.update.body.len() - 1], &m.update.signature).is_err());
    assert!(Update::from_parts(&h, &[0; 28], &m.update.signature).is_err());
    assert!(Update::from_parts(&h, &vec![0; 28 + 256 * 1024 + 256], &m.update.signature).is_err());
    assert!(Update::from_parts(&h, &vec![0; 28 + 256 * 1024], &m.update.signature).is_ok());

    // Comment and presence counters stay below 2^63 − 1.
    let c = CommentHeader { place: PLACE, epoch: [0; 32], author: author(), n: crate::COUNTER_MOST, prev: [1; 32] };
    assert!(c.to_bytes().is_err());
    assert!(CommentHeader { n: crate::COUNTER_MOST - 1, ..c.clone() }.to_bytes().is_ok());
    let p = PresenceHeader { place: PLACE, epoch: [0; 32], author: author(), session: u64::MAX, counter: crate::COUNTER_MOST };
    assert!(p.to_bytes().is_err());
    assert!(PresenceHeader { counter: 0, ..p.clone() }.to_bytes().is_ok());

    // Bindings: kind is "doc" or "sheet"; b ≤ 2^31 − 1; 105 and 107 bytes.
    let b = m.binding.clone();
    assert_eq!(b.to_bytes().unwrap().len(), 106 + 3);
    assert_eq!(Binding { kind: DocKind::Sheet, ..b.clone() }.to_bytes().unwrap().len(), 108 + 3);
    // The account: 1–64 bytes, never `org:…`; the encoder refuses and the reader too.
    for account in ["", "org:zeyt", &"a".repeat(65)] {
        let bad = Binding { author: crate::Author { account: account.into(), device: [1; 16] }, ..b.clone() };
        assert_eq!(bad.to_bytes(), Err(DocError::Invalid("account")), "{account:?}");
    }
    assert!(Binding { author: crate::Author { account: "a".repeat(64), device: [1; 16] }, ..b.clone() }.to_bytes().is_ok());
    let mut org = b.to_bytes().unwrap();
    org[54..57].copy_from_slice(b"org");
    org.insert(57, b':');
    org[53] = 4;
    assert_eq!(Binding::from_bytes(&org), Err(DocError::Malformed("binding")));
    assert!(Binding { b: 1 << 31, prev: [1; 32], ..b.clone() }.to_bytes().is_err());
    let mut bytes = b.to_bytes().unwrap();
    bytes[50..53].copy_from_slice(b"dog");
    assert_eq!(Binding::from_bytes(&bytes), Err(DocError::Malformed("kind")));

    // Manifests: heads by peer ascending, no repeats, next ≥ 1, at most 16 384, the whole at most 1 MiB.
    let manifest = m.manifest.clone();
    let head = |peer, next| Head { peer, next, hash: [peer as u8; 32] };
    assert!(Manifest { heads: vec![head(2, 1), head(1, 1)], ..manifest.clone() }.to_bytes().is_err());
    assert!(Manifest { heads: vec![head(1, 1), head(1, 2)], ..manifest.clone() }.to_bytes().is_err());
    assert!(Manifest { heads: vec![head(1, 0)], ..manifest.clone() }.to_bytes().is_err());
    let many: Vec<Head> = (0..HEADS_MOST as u64).map(|p| head(p, 1)).collect();
    let full = Manifest { heads: many.clone(), ..manifest.clone() };
    let bytes = full.to_bytes().unwrap();
    assert_eq!(Manifest::from_bytes(&bytes).unwrap(), full);
    let mut more = many;
    more.push(head(HEADS_MOST as u64, 1));
    assert!(Manifest { heads: more, ..manifest.clone() }.to_bytes().is_err());
    // A count that the bytes cannot hold is refused before anything is allocated.
    let mut bytes = manifest.to_bytes().unwrap();
    let at = 1 + 16 + 16 + 32 + (1 + 3) + 16 + 16 + 32 + 8 + 16;
    bytes[at..at + 4].copy_from_slice(&16_000u32.to_be_bytes());
    assert!(Manifest::from_bytes(&bytes).is_err());

    // The snapshot's plaintext: format, kind and engine.
    assert!(SnapshotState::from_bytes(&[1, 1, 0, 1, 9, 9]).is_ok());
    assert!(SnapshotState::from_bytes(&[2, 1, 0, 1]).is_err());
    assert!(SnapshotState::from_bytes(&[1, 2, 0, 1]).is_err());
    assert!(SnapshotState::from_bytes(&[1, 1, 0, 3]).is_err());
    assert!(SnapshotState::from_bytes(&[1, 1, 0]).is_err());
    // A newer app's bytes are told apart from damage: a later format, engine or comment event.
    assert_eq!(SnapshotState::from_bytes(&[2, 1, 0, 1]), Err(DocError::Newer("format")));
    assert_eq!(SnapshotState::from_bytes(&[1, 1, 0, 3]), Err(DocError::Newer("engine")));
    assert_eq!(SnapshotState::from_bytes(&[0, 1, 0, 1]).unwrap_err(), DocError::Malformed("snapshot state"));
    assert_eq!(Event::from_number(15), Err(DocError::Newer("comment event")));
    assert!(matches!(Event::from_number(0), Err(DocError::Malformed(_))));
    let newer = crate::check::Refusal::from(DocError::Newer("format"));
    assert_eq!(newer.notice(), crate::check::Notice::UpdateApp);
}

#[test]
fn the_encoder_refuses_rather_than_cuts() {
    let m = made();
    let too_long = UpdateContent { engine: EngineId::Loro, changes: vec![0; 256 * 1024] };
    assert_eq!(too_long.to_plain().err(), Some(DocError::Invalid("changes")));
    let fits = UpdateContent { engine: EngineId::Loro, changes: vec![0; 256 * 1024 - 8] };
    assert_eq!(fits.to_plain().unwrap().len(), 256 * 1024);
    let header = UpdateHeader { place: PLACE, epoch: [0; 32], author: author(), peer: PEER, n: 0, len: 1, prev: [0; 32] };
    let update = Update::seal(&m.device, &m.keys, header, &fits).unwrap();
    assert_eq!(update.body.len(), crate::update::BODY_MOST);

    let comment = |text: String, mentions: Vec<String>| CommentContent { carried: None, thread: THREAD, event: Event::Reply, target: [0; 32], text, mentions };
    assert!(comment("ы".repeat(comment::TEXT_MOST / 2), vec![]).to_plain().is_ok());
    assert!(comment("a".repeat(comment::TEXT_MOST + 1), vec![]).to_plain().is_err());
    assert!(comment("a".into(), vec!["a".repeat(65)]).to_plain().is_err());
    let fifty: Vec<String> = (0..50).map(|i| format!("{i:02}")).collect();
    assert!(comment("a".into(), fifty.clone()).to_plain().is_ok());
    let mut fifty_one = fifty;
    fifty_one.push("99x".into());
    assert!(comment("a".into(), fifty_one).to_plain().is_err());

    let presence = |selection: Vec<u8>| PresenceContent { applied: 0, heads: [0; 32], selection };
    assert!(presence(vec![0; presence::SELECTION_MOST]).to_plain().is_ok());
    assert!(presence(vec![0; presence::SELECTION_MOST + 1]).to_plain().is_err());

    let epoch = Epoch { sealed_key: vec![1; 9000], ..m.epoch.clone() };
    assert!(epoch.to_bytes().is_err());
    assert!(Epoch { sealed_key: vec![], ..m.epoch.clone() }.to_bytes().is_err());
}

#[test]
fn keys_are_not_interchangeable() {
    let m = made();
    // The volume key of another generation, or another epoch's keys, open nothing.
    assert!(m.epoch.open_key(&Key::from_bytes(&[7; 32]).unwrap()).is_err());
    let other = crate::epoch::EpochKey::from_bytes(&[2; 32]).unwrap().derive(&PLACE, 2).unwrap();
    assert!(m.update.open(&other).is_err());
    assert!(m.comment.open(&other).is_err());
    assert!(m.presence.open(&other).is_err());
    assert!(m.manifest.open_key(&other).is_err());
    // An update's body is not a comment's: the keys and the aad differ.
    let as_comment = Comment { header: m.comment.header.clone(), body: m.update.body.clone(), signature: m.update.signature };
    assert!(as_comment.open(&m.keys).is_err());
    // A signature under one label does not pass for another.
    let public = m.device.public();
    let signature = m.binding.sign(&m.device).unwrap();
    assert!(crypto::verify(&public, crate::labels::EPOCH, &[&m.binding.to_bytes().unwrap()], &signature).is_err());
    // The device key signs only `zeyt-doc-` labels for this crate.
    assert!(m.device.sign_external("zeyt-drive-node-v1", b"x").is_err());
}

/// A record sealed without its signature and signed elsewhere (the storage extension) is the record signed here: the
/// same label and bytes, the same hash, and it checks.
#[test]
fn a_record_signed_elsewhere_is_the_same_record() {
    let m = made();
    let device = &m.device;
    let public = device.public();
    let signed_elsewhere = |to: crate::ToSign| device.sign_external(to.label, &to.message()).unwrap();
    // An edit.
    let changes = crate::update::UpdateContent { engine: crate::EngineId::Loro, changes: b"changes".to_vec() };
    let mut edit = crate::update::Update::seal_unsigned(&m.keys, m.update.header.clone(), &changes).unwrap();
    assert_eq!(edit.signature, [0; 64]);
    let hash = edit.hash().unwrap();
    edit.signature = signed_elsewhere(edit.to_sign().unwrap());
    assert_eq!(edit.hash().unwrap(), hash, "the signature does not change the hash");
    edit.verify(&public).unwrap();
    // A comment and a presence.
    let event = CommentContent { carried: None, thread: THREAD, event: Event::Reply, target: [0; 32], text: "да".into(), mentions: vec![] };
    let mut comment = crate::comment::Comment::seal_unsigned(&m.keys, m.comment.header.clone(), &event).unwrap();
    comment.signature = signed_elsewhere(comment.to_sign().unwrap());
    comment.verify(&public).unwrap();
    // The header apart, as the signer reads it: exactly a header, which its parser takes.
    let to = edit.to_sign().unwrap();
    assert_eq!(crate::update::UpdateHeader::from_bytes(&to.header).unwrap(), edit.header);
    assert_eq!(to.body, edit.body);
    // A binding: signed whole (the record as the header, no body); the same bytes signed here and elsewhere.
    let binding = &m.binding;
    let to = binding.to_sign().unwrap();
    assert_eq!((to.label, to.body.len()), (crate::labels::BIND, 0));
    assert_eq!(crate::binding::Binding::from_bytes(&to.header).unwrap(), *binding);
    assert_eq!(signed_elsewhere(to), binding.sign(device).unwrap());
}
