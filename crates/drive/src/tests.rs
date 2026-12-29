// SPDX-License-Identifier: Apache-2.0
//! The whole path a file takes, and what a server that changes bytes, swaps fields or replays copies runs into.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use proptest::prelude::*;
use zeyt_keys::recovery::RecoveryCode;
use zeyt_keys::{AccountPublic, AccountSecret};

use crate::device::{DeviceKeys, DeviceRecord};
use crate::file::{ContentKey, FileSeal, Metadata};
use crate::node::{Kind, NodeSeal, Parent, check_name, name_hash};
use crate::person::{CodeKey, PersonKey};
use crate::{DriveError, Key};

const ACCOUNT: &str = "acc-1";
const CHEAP: (u32, u32, u8) = (8 * 1024, 1, 1);
const REVISION: [u8; 16] = [7; 16];

struct Person {
    account: AccountSecret,
    phone: DeviceKeys,
    phone_record: DeviceRecord,
    key: PersonKey,
}

fn person() -> Person {
    let account = AccountSecret::generate().unwrap();
    let phone = DeviceKeys::generate().unwrap();
    let phone_record = DeviceRecord::issue(&account, ACCOUNT, [1; 16], phone.public()).unwrap();
    Person { account, phone, phone_record, key: PersonKey::generate().unwrap() }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn device_records_belong_to_their_account() {
    let p = person();
    let public: AccountPublic = p.account.public();
    let read = DeviceRecord::verify(p.phone_record.to_bytes(), ACCOUNT, &public).unwrap();
    assert_eq!(read.public(), p.phone.public());
    assert_eq!(read.author(), "01".repeat(16));
    // Another account's key, another account id, a changed byte.
    let other = AccountSecret::generate().unwrap().public();
    assert_eq!(DeviceRecord::verify(p.phone_record.to_bytes(), ACCOUNT, &other), Err(DriveError::BadSignature));
    assert_eq!(DeviceRecord::verify(p.phone_record.to_bytes(), "acc-2", &public), Err(DriveError::Mismatch("account")));
    let mut changed = p.phone_record.to_bytes().to_vec();
    changed[20] ^= 1;
    assert!(DeviceRecord::verify(&changed, ACCOUNT, &public).is_err());
}

#[test]
fn person_copies_open_only_for_their_device_and_generation() {
    let p = person();
    let published = p.key.publish(&p.phone, ACCOUNT, 1).unwrap();
    published.verify(ACCOUNT, &p.phone.public()).unwrap();
    let laptop = DeviceKeys::generate().unwrap();
    assert_eq!(published.verify(ACCOUNT, &laptop.public()), Err(DriveError::BadSignature));

    let copy = p.key.seal_for_device(ACCOUNT, 1, "device:01", &laptop.public()).unwrap();
    let opened = PersonKey::open_for_device(&copy, &laptop, ACCOUNT, &published, "device:01").unwrap();
    assert_eq!(opened.public_key(), p.key.public_key());
    // Another device, another recipient name, another generation.
    assert!(PersonKey::open_for_device(&copy, &p.phone, ACCOUNT, &published, "device:01").is_err());
    assert!(PersonKey::open_for_device(&copy, &laptop, ACCOUNT, &published, "device:02").is_err());
    let mut second = published.clone();
    second.generation = 2;
    assert!(PersonKey::open_for_device(&copy, &laptop, ACCOUNT, &second, "device:01").is_err());
    // A copy of some other key, presented as this generation.
    let stranger = PersonKey::generate().unwrap().seal_for_device(ACCOUNT, 1, "device:01", &laptop.public()).unwrap();
    assert_eq!(PersonKey::open_for_device(&stranger, &laptop, ACCOUNT, &published, "device:01").unwrap_err(), DriveError::Mismatch("person key"));
}

#[test]
fn the_recovery_code_opens_its_copy() {
    let p = person();
    let published = p.key.publish(&p.phone, ACCOUNT, 1).unwrap();
    let code = RecoveryCode::generate().unwrap();
    let sealed = p.key.seal_for_code(ACCOUNT, 1, &CodeKey::new(&code, CHEAP).unwrap()).unwrap();
    let opened = PersonKey::open_with_code(&sealed, &RecoveryCode::parse(&code.to_text()).unwrap(), ACCOUNT, &published).unwrap();
    assert_eq!(opened.public_key(), p.key.public_key());
    let wrong = RecoveryCode::generate().unwrap();
    assert!(PersonKey::open_with_code(&sealed, &wrong, ACCOUNT, &published).is_err());
    // A server cannot make the phone spend gigabytes on Argon2.
    let mut greedy = sealed.clone();
    greedy[1..5].copy_from_slice(&(1024u32 * 1024).to_be_bytes());
    assert_eq!(PersonKey::open_with_code(&greedy, &code, ACCOUNT, &published).unwrap_err(), DriveError::Invalid("code parameters"));
}

/// A device that never saw the code seals a later generation for it with the code's signed lock; the code opens it.
#[test]
fn the_code_lock_seals_a_later_generation() {
    let p = person();
    let code = RecoveryCode::generate().unwrap();
    let key = CodeKey::new(&code, CHEAP).unwrap();
    let lock = key.lock();
    let signature = lock.sign(&p.phone, ACCOUNT).unwrap();
    let carried = crate::CodeLock::from_bytes(&lock.to_bytes()).unwrap();
    assert_eq!(carried, lock);
    carried.verify(ACCOUNT, &p.phone.public(), &signature).unwrap();
    // Another account, another device or a lock the server made up is not believed.
    assert!(carried.verify("other", &p.phone.public(), &signature).is_err());
    let laptop = DeviceKeys::generate().unwrap();
    assert!(carried.verify(ACCOUNT, &laptop.public(), &signature).is_err());
    let forged = CodeKey::new(&RecoveryCode::generate().unwrap(), CHEAP).unwrap().lock();
    assert!(forged.verify(ACCOUNT, &p.phone.public(), &signature).is_err());

    let next = PersonKey::generate().unwrap();
    let published = next.publish(&laptop, ACCOUNT, 2).unwrap();
    let sealed = next.seal_for_lock(ACCOUNT, 2, &carried).unwrap();
    let opened = PersonKey::open_with_code(&sealed, &code, ACCOUNT, &published).unwrap();
    assert_eq!(opened.public_key(), next.public_key());
    assert!(PersonKey::open_with_code(&sealed, &RecoveryCode::generate().unwrap(), ACCOUNT, &published).is_err());
    // A lock asking for too much memory is refused before anything is sealed with it.
    let mut greedy = lock.to_bytes();
    greedy[1..5].copy_from_slice(&(1024u32 * 1024).to_be_bytes());
    assert_eq!(crate::CodeLock::from_bytes(&greedy).unwrap_err(), DriveError::Invalid("code parameters"));
}

#[test]
fn a_removal_is_signed_by_the_remover() {
    let p = person();
    let removal = crate::DeviceRemoval::issue(&p.phone, ACCOUNT, "0123abcd", 1_800_000_000).unwrap();
    removal.verify(ACCOUNT, &p.phone.public()).unwrap();
    assert!(removal.verify("other", &p.phone.public()).is_err());
    let mut changed = removal.clone();
    changed.removed = "ffff".into();
    assert!(changed.verify(ACCOUNT, &p.phone.public()).is_err());
    assert!(removal.verify(ACCOUNT, &DeviceKeys::generate().unwrap().public()).is_err());
}

#[test]
fn a_new_generation_opens_the_earlier_ones() {
    let p = person();
    let first = p.key.publish(&p.phone, ACCOUNT, 1).unwrap();
    let next = PersonKey::generate().unwrap();
    let second = next.publish(&p.phone, ACCOUNT, 2).unwrap();
    let history = next.seal_history(ACCOUNT, 2, &[(1, p.key.clone())]).unwrap();
    let earlier = next.open_history(&history, ACCOUNT, 2, &[first.clone(), second.clone()]).unwrap();
    assert_eq!(earlier.len(), 1);
    assert_eq!(earlier[0].1.public_key(), p.key.public_key());
    // The history of generation 2 does not pass for generation 3's, and lists only what was published.
    assert!(next.open_history(&history, ACCOUNT, 3, std::slice::from_ref(&first)).is_err());
    assert_eq!(next.open_history(&history, ACCOUNT, 2, &[second]).unwrap_err(), DriveError::Mismatch("history"));
    assert!(next.seal_history(ACCOUNT, 2, &[(2, p.key.clone())]).is_err());
}

#[test]
fn a_file_goes_through_the_tree_and_back() {
    let p = person();
    let root_key = Key::generate().unwrap();
    let root_parent = Parent::Root { account: ACCOUNT, generation: 1 };
    let root = NodeSeal::create(&p.phone, root_parent, Some(&p.key), [0; 16], Kind::Folder, "root", &root_key, 1, &[]).unwrap();
    let opened_root = root.open(&p.phone.public(), root_parent, Some(&p.key), [0; 16], Kind::Folder).unwrap();
    assert_eq!(opened_root.key.as_bytes(), root_key.as_bytes());

    let (docs_id, file_id) = ([2; 16], [3; 16]);
    let docs_key = Key::generate().unwrap();
    let under_root = Parent::Folder { id: [0; 16], key: &root_key, generation: 1 };
    let docs = NodeSeal::create(&p.phone, under_root, None, docs_id, Kind::Folder, "Документы", &docs_key, 1, &[]).unwrap();
    assert_eq!(docs.open(&p.phone.public(), under_root, None, docs_id, Kind::Folder).unwrap().name, "Документы");

    let file_key = Key::generate().unwrap();
    let under_docs = Parent::Folder { id: docs_id, key: &docs_key, generation: 1 };
    let file = NodeSeal::create(&p.phone, under_docs, None, file_id, Kind::File, "отчёт.pdf", &file_key, 1, &[]).unwrap();

    // A version: two parts, their tags, the sealed list of parts and the signed file seal, as a device sends them.
    let content = ContentKey::generate().unwrap();
    let data: Vec<u8> = (0..(crate::BLOCK_BYTES + 1000)).map(|i| (i % 251) as u8).collect();
    let digests: Vec<[u8; 32]> = data.chunks(crate::BLOCK_BYTES).map(|c| crate::sha256(&[c])).collect();
    let blocks: Vec<_> = data.chunks(crate::BLOCK_BYTES).enumerate().map(|(i, c)| content.seal_block(&REVISION, i as u32, c).unwrap()).collect();
    let tags: Vec<_> = digests.iter().enumerate().map(|(i, d)| content.seal_tag(&REVISION, i as u32, d).unwrap()).collect();
    let parts = content.seal_parts(&REVISION, data.len() as u64, &digests).unwrap();
    let metadata = Metadata { size: data.len() as u64, modified: 1_764_000_000, sha256: crate::sha256(&[&data]) };
    let seal = FileSeal::create(&p.phone, &file_key, &file_id, &REVISION, &content, &metadata).unwrap();

    // Another device reads it back.
    let opened = file.open(&p.phone_record.public(), under_docs, None, file_id, Kind::File).unwrap();
    assert_eq!(opened.name, "отчёт.pdf");
    let (content, read) = seal.open(&p.phone_record.public(), &opened.key, &file_id, &REVISION).unwrap();
    assert_eq!(read, metadata);
    assert_eq!(content.open_parts(&REVISION, &parts).unwrap(), (data.len() as u64, digests.clone()));
    assert_eq!(content.open_tag(&REVISION, 1, &tags[1]).unwrap(), digests[1]);
    let mut back = Vec::new();
    for (i, b) in blocks.iter().enumerate() {
        back.extend(content.open_part(&REVISION, i as u32, &b.ciphertext).unwrap());
    }
    assert_eq!(back, data);

    // Swapped parts, a part of another blob, a tag in another place, the seal of another item or blob.
    assert!(content.open_part(&REVISION, 0, &blocks[1].ciphertext).is_err());
    assert!(content.open_part(&[8; 16], 0, &blocks[0].ciphertext).is_err());
    assert!(content.open_tag(&REVISION, 0, &tags[1]).is_err());
    assert_eq!(seal.open(&p.phone.public(), &opened.key, &[9; 16], &REVISION).unwrap_err(), DriveError::BadSignature);
    assert_eq!(seal.open(&p.phone.public(), &opened.key, &file_id, &[8; 16]).unwrap_err(), DriveError::BadSignature);
    let stranger = DeviceKeys::generate().unwrap();
    assert_eq!(seal.open(&stranger.public(), &opened.key, &file_id, &REVISION).unwrap_err(), DriveError::BadSignature);
}

/// A key replaced after a device was removed (Keybase's lazy rotation): the new generation opens what was
/// sealed under the old one through its history; the removed device, which knew the old key only, opens nothing sealed
/// under the new one. A history of another node or generation, or none, does not pass.
#[test]
fn a_replaced_key_opens_the_old_and_hides_the_new() {
    let p = person();
    let root_key = Key::generate().unwrap();
    let under_root = Parent::Folder { id: [0; 16], key: &root_key, generation: 1 };
    let (old, new) = (Key::generate().unwrap(), Key::generate().unwrap());
    let docs_id = [2; 16];
    let first = NodeSeal::create(&p.phone, under_root, None, docs_id, Kind::Folder, "Документы", &old, 1, &[]).unwrap();
    let child_old = NodeSeal::create(&p.phone, Parent::Folder { id: docs_id, key: &old, generation: 1 }, None, [3; 16], Kind::File, "до.txt", &Key::generate().unwrap(), 1, &[]).unwrap();

    // The second generation, sealed under the parent's own second generation.
    let root_two = Key::generate().unwrap();
    let under_root_two = Parent::Folder { id: [0; 16], key: &root_two, generation: 2 };
    let second = NodeSeal::create(&p.phone, under_root_two, None, docs_id, Kind::Folder, "Документы", &new, 2, &[(1, old.clone())]).unwrap();
    assert_eq!((second.generation(), second.parent_generation()), (2, 2));
    let opened = second.open(&p.phone.public(), under_root_two, None, docs_id, Kind::Folder).unwrap();
    assert_eq!((opened.generation, opened.earlier.len()), (2, 1));
    assert_eq!(opened.earlier[0].1.as_bytes(), old.as_bytes());
    let child_new = NodeSeal::create(&p.phone, Parent::Folder { id: docs_id, key: &new, generation: 2 }, None, [4; 16], Kind::File, "после.txt", &Key::generate().unwrap(), 1, &[]).unwrap();

    // Whoever holds the new generation opens both children; the old key opens only the old child.
    let by_generation = |g: u32| if g == 2 { &opened.key } else { &opened.earlier[0].1 };
    for (seal, item, name) in [(&child_old, [3; 16], "до.txt"), (&child_new, [4; 16], "после.txt")] {
        let g = seal.parent_generation();
        let parent = Parent::Folder { id: docs_id, key: by_generation(g), generation: g };
        assert_eq!(seal.open(&p.phone.public(), parent, None, item, Kind::File).unwrap().name, name);
    }
    let removed_knows = Parent::Folder { id: docs_id, key: &old, generation: 2 };
    assert!(child_new.open(&p.phone.public(), removed_knows, None, [4; 16], Kind::File).is_err());
    let removed_says_one = Parent::Folder { id: docs_id, key: &old, generation: 1 };
    assert_eq!(child_new.open(&p.phone.public(), removed_says_one, None, [4; 16], Kind::File).unwrap_err(), DriveError::Mismatch("generation"));
    // Nor does the old parent key open the new node key.
    assert!(second.open(&p.phone.public(), Parent::Folder { id: [0; 16], key: &root_key, generation: 2 }, None, docs_id, Kind::Folder).is_err());
    assert!(first.open(&p.phone.public(), under_root, None, docs_id, Kind::Folder).is_ok());

    // A history taken from another node, dropped, or of a gap does not pass.
    let other = NodeSeal::create(&p.phone, under_root_two, None, [5; 16], Kind::Folder, "x", &new, 2, &[(1, old.clone())]).unwrap();
    let mut swapped = second.clone();
    swapped.generations.as_mut().unwrap().history = other.generations.unwrap().history;
    assert_eq!(swapped.open(&p.phone.public(), under_root_two, None, docs_id, Kind::Folder).unwrap_err(), DriveError::BadSignature);
    assert!(NodeSeal::create(&p.phone, under_root_two, None, docs_id, Kind::Folder, "x", &new, 3, &[(1, old.clone())]).is_err());
    assert!(NodeSeal::create(&p.phone, under_root_two, None, docs_id, Kind::Folder, "x", &new, 2, &[]).is_err());
}

/// What was sealed before generations (format 1) still opens, as the first generation under the first.
#[test]
fn a_seal_of_format_one_still_opens() {
    let p = person();
    let root_key = Key::generate().unwrap();
    let under_root = Parent::Folder { id: [0; 16], key: &root_key, generation: 1 };
    let key = Key::generate().unwrap();
    let mut seal = NodeSeal::create(&p.phone, under_root, None, [1; 16], Kind::Folder, "a", &key, 1, &[]).unwrap();
    seal.generations = None;
    seal.signature = p.phone.sign(super::node::NODE_LABEL_FOR_TESTS, &super::node::signed_body_for_tests(Kind::Folder, &[1; 16], &[0; 16], &seal));
    let opened = seal.open(&p.phone.public(), under_root, None, [1; 16], Kind::Folder).unwrap();
    assert_eq!((opened.name.as_str(), opened.generation, opened.earlier.len()), ("a", 1, 0));
    assert!(seal.open(&p.phone.public(), Parent::Folder { id: [0; 16], key: &root_key, generation: 2 }, None, [1; 16], Kind::Folder).is_err());
}

#[test]
fn attributes_open_only_under_their_name() {
    let node = Key::generate().unwrap();
    let (hash, sealed) = crate::file::seal_attribute(&node, &[1; 16], "com.apple.metadata:_kMDItemUserTags", b"red").unwrap();
    assert_eq!(crate::file::open_attribute(&node, &[1; 16], &hash, &sealed).unwrap(), ("com.apple.metadata:_kMDItemUserTags".into(), b"red".to_vec()));
    let other = crate::file::attribute_hash(&node, "other").unwrap();
    assert!(crate::file::open_attribute(&node, &[1; 16], &other, &sealed).is_err());
    assert!(crate::file::open_attribute(&node, &[2; 16], &hash, &sealed).is_err());
}

#[test]
fn a_server_that_swaps_fields_is_caught() {
    let p = person();
    let root_key = Key::generate().unwrap();
    let under_root = Parent::Folder { id: [0; 16], key: &root_key, generation: 1 };
    let a = NodeSeal::create(&p.phone, under_root, None, [1; 16], Kind::Folder, "a", &Key::generate().unwrap(), 1, &[]).unwrap();
    let b = NodeSeal::create(&p.phone, under_root, None, [2; 16], Kind::Folder, "b", &Key::generate().unwrap(), 1, &[]).unwrap();
    // Name or key of one node presented with the other's signature, or under the other's id.
    let mut swapped = a.clone();
    swapped.name = b.name.clone();
    assert_eq!(swapped.open(&p.phone.public(), under_root, None, [1; 16], Kind::Folder).unwrap_err(), DriveError::BadSignature);
    let mut swapped = a.clone();
    swapped.node_key = b.node_key.clone();
    assert_eq!(swapped.open(&p.phone.public(), under_root, None, [1; 16], Kind::Folder).unwrap_err(), DriveError::BadSignature);
    assert_eq!(a.open(&p.phone.public(), under_root, None, [2; 16], Kind::Folder).unwrap_err(), DriveError::BadSignature);
    // Shown under another parent, as another kind, or by a device that did not write it.
    let elsewhere = Parent::Folder { id: [9; 16], key: &root_key, generation: 1 };
    assert_eq!(a.open(&p.phone.public(), elsewhere, None, [1; 16], Kind::Folder).unwrap_err(), DriveError::BadSignature);
    assert_eq!(a.open(&p.phone.public(), under_root, None, [1; 16], Kind::File).unwrap_err(), DriveError::BadSignature);
    let stranger = DeviceKeys::generate().unwrap();
    assert_eq!(a.open(&stranger.public(), under_root, None, [1; 16], Kind::Folder).unwrap_err(), DriveError::BadSignature);
}

#[test]
fn names_are_unique_regardless_of_case_and_form() {
    let key = Key::from_bytes(&[3; 32]).unwrap();
    assert_eq!(name_hash(&key, "Report.PDF").unwrap(), name_hash(&key, "report.pdf").unwrap());
    // «й» composed and decomposed (macOS keeps names decomposed).
    assert_eq!(name_hash(&key, "\u{439}").unwrap(), name_hash(&key, "\u{438}\u{306}").unwrap());
    assert_ne!(name_hash(&key, "a").unwrap(), name_hash(&key, "b").unwrap());
    assert_ne!(name_hash(&key, "a").unwrap(), name_hash(&Key::from_bytes(&[4; 32]).unwrap(), "a").unwrap());
    for bad in ["", ".", "..", "a/b", "a\0b", &"x".repeat(256)] {
        assert!(check_name(bad).is_err(), "{bad:?}");
    }
}

/// Values pinned once and recomputed by an independent implementation, `vectors.py` (pure Python: RFC 5869, 8032,
/// 7748, 9180). Swift, Kotlin or a future version must give the same.
/// Reused blocks: the same bytes of the same node and generation get the same id and key, so a
/// later version finds them; different bytes never share a key; another node or generation shares nothing.
#[test]
fn reused_blocks_share_only_the_same_content_of_the_same_node() {
    use crate::file::ReuseKey;
    let node = Key::from_bytes(&[3; 32]).unwrap();
    let reuse = ReuseKey::of(&node).unwrap();
    let (a, b) = (vec![1u8; 1000], vec![2u8; 1000]);
    let (id_a, sealed_a) = reuse.seal_block(&a).unwrap();
    let (again, sealed_again) = reuse.seal_block(&a).unwrap();
    assert_eq!(id_a, again, "the same block, the same id");
    assert_ne!(sealed_a.ciphertext, sealed_again.ciphertext, "a random nonce each time");
    assert_eq!(reuse.open_block(&id_a, &sealed_again.ciphertext).unwrap(), a, "either copy reads");
    let (id_b, sealed_b) = reuse.seal_block(&b).unwrap();
    assert_ne!(id_a, id_b, "two different blocks, two ids and so two keys");
    // A block under another id's key does not open; nor one given another id.
    assert!(reuse.open_block(&id_b, &sealed_a.ciphertext).is_err());
    assert!(reuse.open_block(&id_a, &sealed_b.ciphertext).is_err());
    // Another node, or a new generation of the node key: other ids, and the blocks do not open.
    let other = ReuseKey::of(&Key::from_bytes(&[4; 32]).unwrap()).unwrap();
    assert_ne!(other.block_id(&crate::sha256(&[&a])).unwrap(), id_a);
    assert!(other.open_block(&id_a, &sealed_a.ciphertext).is_err());
    // Bytes that do not give the id are refused even under its key (a server cannot rename one block as another).
    let forged = crate::seal(&ReuseKey::of(&node).unwrap().block_key(&id_b).unwrap(), &id_b, &a).unwrap();
    assert!(reuse.open_block(&id_b, &forged).is_err());
}

/// Many blocks, all different: no two get one key.
#[test]
fn different_blocks_never_get_one_key() {
    use crate::file::ReuseKey;
    let reuse = ReuseKey::of(&Key::from_bytes(&[7; 32]).unwrap()).unwrap();
    let mut ids = std::collections::BTreeSet::new();
    for n in 0..2000u32 {
        let block: Vec<u8> = n.to_le_bytes().iter().copied().cycle().take(64).collect();
        assert!(ids.insert(reuse.block_id(&crate::sha256(&[&block])).unwrap()), "block {n}");
    }
}

/// A server that gives one block's ciphertext for another id: it opens under neither key, and bytes sealed under the id's
/// key that do not give the id (a writer with the reuse key forging a block) are refused as a mismatch, not as damage.
#[test]
fn a_swapped_ciphertext_under_another_id_does_not_read() {
    use crate::file::ReuseKey;
    let reuse = ReuseKey::of(&Key::from_bytes(&[3; 32]).unwrap()).unwrap();
    let (id_a, a) = reuse.seal_block(b"the first block").unwrap();
    let (id_b, _) = reuse.seal_block(b"the second block").unwrap();
    assert!(matches!(reuse.open_block(&id_b, &a.ciphertext), Err(DriveError::Sealed(_))));
    let forged = crate::seal(&reuse.block_key(&id_b).unwrap(), &id_b, b"the first block").unwrap();
    assert!(matches!(reuse.open_block(&id_b, &forged), Err(DriveError::Mismatch("block id"))));
    assert_eq!(reuse.open_block(&id_a, &a.ciphertext).unwrap(), b"the first block");
}

/// After a member is removed the node key gets a new generation: its reuse key and every id are new, so
/// whoever had the earlier generation recognises nothing of the versions written after.
#[test]
fn a_new_generation_of_the_node_key_gives_new_ids() {
    use crate::file::ReuseKey;
    let (first, second) = (Key::generate().unwrap(), Key::generate().unwrap());
    let (old, new) = (ReuseKey::of(&first).unwrap(), ReuseKey::of(&second).unwrap());
    assert_ne!(old, new, "another reuse key");
    let digest = crate::sha256(&[b"the same block"]);
    assert_ne!(old.block_id(&digest).unwrap(), new.block_id(&digest).unwrap(), "another id for the same bytes");
    let (id, sealed) = new.seal_block(b"the same block").unwrap();
    assert!(old.open_block(&id, &sealed.ciphertext).is_err());
}

/// In a share the file's reuse key comes from the share's seal key and the file's id: another file or another
/// generation of the share key, other ids.
#[test]
fn a_shared_file_has_its_own_reuse_key() {
    use crate::file::ReuseKey;
    let (seal, next) = (Key::generate().unwrap(), Key::generate().unwrap());
    let file = ReuseKey::of_shared(&seal, &[1; 16]).unwrap();
    assert_eq!(file, ReuseKey::of_shared(&seal, &[1; 16]).unwrap());
    assert_ne!(file, ReuseKey::of_shared(&seal, &[2; 16]).unwrap());
    assert_ne!(file, ReuseKey::of_shared(&next, &[1; 16]).unwrap());
    assert_ne!(file, ReuseKey::of(&seal).unwrap());
}

#[test]
fn reused_parts_say_their_generation() {
    let content = ContentKey::generate().unwrap();
    let digests = vec![[5u8; 32], [6u8; 32]];
    let reuse = crate::file::ReuseKey::of(&Key::from_bytes(&[3; 32]).unwrap()).unwrap();
    let sealed = content.seal_reused_parts(&REVISION, 3, &reuse, 9_000_000, &digests).unwrap();
    let parts = content.open_any_parts(&REVISION, &sealed).unwrap();
    assert_eq!((parts.size, parts.parts.clone(), parts.reuse), (9_000_000, digests.clone(), Some((3, reuse.clone()))));
    // The first format opens as before, without a generation.
    let old = content.seal_parts(&REVISION, 9_000_000, &digests).unwrap();
    assert_eq!(content.open_any_parts(&REVISION, &old).unwrap().reuse, None);
    assert!(content.open_any_parts(&[8; 16], &sealed).is_err());
    assert!(content.seal_reused_parts(&REVISION, 0, &reuse, 1, &digests).is_err());
}

#[test]
fn known_answers() {
    let key = Key::from_bytes(&[3; 32]).unwrap();
    assert_eq!(hex(&name_hash(&key, "Документы").unwrap()), KNOWN_NAME_HASH);
    let device = DeviceKeys::from_seed(&[5; 32]).unwrap();
    assert_eq!(hex(&device.public().signing), KNOWN_DEVICE_SIGNING);
    assert_eq!(hex(&device.public().hpke), KNOWN_DEVICE_HPKE);
    let person = PersonKey::from_seed(&Key::from_bytes(&[6; 32]).unwrap()).unwrap();
    assert_eq!(hex(person.public_key()), KNOWN_PERSON);
    assert_eq!(hex(key.derive(b"zeyt-drive-node-history-v1", b"").unwrap().as_bytes()), KNOWN_NODE_HISTORY);
    let reuse = crate::file::ReuseKey::of(&key).unwrap();
    assert_eq!(hex(&reuse.block_id(&[9; 32]).unwrap()), KNOWN_REUSE_ID);
    assert_eq!(hex(reuse.block_key(&[9; 32]).unwrap().as_bytes()), KNOWN_REUSE_BLOCK_KEY);
}

const KNOWN_NAME_HASH: &str = "c88ac74a2c8fed5d35943a17650da141c9b0f7cdef0c30558610117c302cb005";
const KNOWN_DEVICE_SIGNING: &str = "8a86000094aceedebebcac7fad8c3f16b9f57b891d2d39f462b4d770f1174397";
const KNOWN_DEVICE_HPKE: &str = "be418064837775dee8ab3c5e90f9c0cd0fe517132ce490d2127fbd0ef57c7762";
const KNOWN_NODE_HISTORY: &str = "0d6479afaeac45db0a1b0b83a815d493a08ae82353d4a8b567aef363d1a6fdba";
const KNOWN_REUSE_ID: &str = "1053032f14c2829511e308a75153bc85c4e1f33960ecbc59a99cd90fe9abdf82";
const KNOWN_REUSE_BLOCK_KEY: &str = "11920d975ffdaf4e68f3f8eaae757e6182557d951f94e555d3f3cc01a5e3f86d";
const KNOWN_PERSON: &str = "35cefec25f46cc3847509b777fc1b7bcb91ee98866b22194e1d3f68530532032";

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn any_valid_name_round_trips(name in "[^/\\\\\\x00-\\x1f\\x7f-\\x9f]{1,60}") {
        prop_assume!(check_name(&name).is_ok());
        let p = person();
        let parent_key = Key::generate().unwrap();
        let parent = Parent::Folder { id: [1; 16], key: &parent_key, generation: 1 };
        let seal = NodeSeal::create(&p.phone, parent, None, [4; 16], Kind::Folder, &name, &Key::generate().unwrap(), 1, &[]).unwrap();
        prop_assert_eq!(seal.open(&p.phone.public(), parent, None, [4; 16], Kind::Folder).unwrap().name, name);
    }

    #[test]
    fn opening_garbage_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let p = person();
        let published = p.key.publish(&p.phone, ACCOUNT, 1).unwrap();
        let _ = PersonKey::open_for_device(&bytes, &p.phone, ACCOUNT, &published, "device:01");
        let _ = DeviceRecord::verify(&bytes, ACCOUNT, &p.account.public());
        let _ = Metadata::open(&bytes, &Key::from_bytes(&[1; 32]).unwrap(), &REVISION);
        let share = crate::share::ShareKey::from_seed(&Key::from_bytes(&[2; 32]).unwrap()).unwrap();
        let shared = share.publish(&p.phone, &[9; 16], 1).unwrap();
        let _ = crate::share::ShareKey::open_for_member(&bytes, &[9; 16], ACCOUNT, 1, &p.key, &shared);
        let _ = share.open_history(&bytes, &[9; 16], 2, &[shared]);
    }
}

/// A device's own state at rest: only its key and the same purpose open it.
#[test]
fn local_state_opens_with_its_key_and_purpose_only() {
    let (key, other) = ([1u8; 32], [2u8; 32]);
    let sealed = crate::seal_local(&key, "keys.json", b"node keys").unwrap();
    assert_eq!(crate::open_local(&key, "keys.json", &sealed).unwrap().as_slice(), b"node keys");
    assert!(crate::open_local(&other, "keys.json", &sealed).is_err());
    assert!(crate::open_local(&key, "provider.db", &sealed).is_err());
    let mut changed = sealed.clone();
    changed[20] ^= 1;
    assert!(crate::open_local(&key, "keys.json", &changed).is_err());
}

/// Anna shares a folder with Boris, both read it, Anna removes Boris and changes the key — nothing sealed
/// with the new generation opens with what Boris kept, while the old stays readable to Anna through the history.
#[test]
fn a_removed_member_opens_nothing_sealed_after_him() {
    use crate::share::ShareKey;
    let (anna, boris, vera) = (person(), person(), person());
    let share = [9u8; 16];
    let root = [0u8; 16];

    // Generation 1, published by Anna's phone, a copy for Boris's person key.
    let first = ShareKey::generate().unwrap();
    let published1 = first.publish(&anna.phone, &share, 1).unwrap();
    published1.verify(&share, &anna.phone.public()).unwrap();
    assert_eq!(published1.verify(&[8; 16], &anna.phone.public()), Err(DriveError::BadSignature), "bound to its share");
    let copy = first.seal_for_member(&share, 1, "boris", 1, boris.key.public_key()).unwrap();
    let opened = ShareKey::open_for_member(&copy, &share, "boris", 1, &boris.key, &published1).unwrap();
    assert_eq!(opened.seed().as_bytes(), first.seed().as_bytes());
    // A copy is Boris's alone: not for another account, person generation, share, or person key.
    assert!(ShareKey::open_for_member(&copy, &share, "vera", 1, &boris.key, &published1).is_err());
    assert!(ShareKey::open_for_member(&copy, &share, "boris", 2, &boris.key, &published1).is_err());
    assert!(ShareKey::open_for_member(&copy, &[8; 16], "boris", 1, &boris.key, &published1).is_err());
    assert!(ShareKey::open_for_member(&copy, &share, "boris", 1, &vera.key, &published1).is_err());
    // A server that hands a copy of another key under this generation is caught by the published public key.
    let other = ShareKey::generate().unwrap();
    let forged = other.seal_for_member(&share, 1, "boris", 1, boris.key.public_key()).unwrap();
    assert_eq!(ShareKey::open_for_member(&forged, &share, "boris", 1, &boris.key, &published1).unwrap_err(), DriveError::Mismatch("share key"));

    // Inside the share everything is sealed straight with the generation's seal key.
    let (seal1, names) = (first.seal_key(&share).unwrap(), first.names_key(&share).unwrap());
    assert_ne!(seal1.as_bytes(), first.seal_key(&[8; 16]).unwrap().as_bytes(), "another share, another key");
    let at_root = |seal, generation| Parent::Share { id: root, seal, generation, names: &names };
    let (folder, file, blob) = ([1u8; 16], [2u8; 16], [3u8; 16]);
    let folder_seal = NodeSeal::create(&anna.phone, at_root(&seal1, 1), None, folder, Kind::Folder, "Проект", &Key::generate().unwrap(), 1, &[]).unwrap();
    let in_folder = |seal, generation| Parent::Share { id: folder, seal, generation, names: &names };
    let file_seal = NodeSeal::create(&anna.phone, in_folder(&seal1, 1), None, file, Kind::File, "План.pages", &Key::generate().unwrap(), 1, &[]).unwrap();
    let content = ContentKey::generate().unwrap();
    let metadata = Metadata { size: 10, modified: 1_764_000_000, sha256: [4; 32] };
    let version1 = FileSeal::create(&anna.phone, &seal1, &file, &blob, &content, &metadata).unwrap();
    // Boris reads it all with his copy.
    let boris_seal1 = opened.seal_key(&share).unwrap();
    let boris_at = |seal, generation| Parent::Share { id: folder, seal, generation, names: &names };
    assert_eq!(folder_seal.open(&anna.phone.public(), Parent::Share { id: root, seal: &boris_seal1, generation: 1, names: &names }, None, folder, Kind::Folder).unwrap().name, "Проект");
    assert_eq!(file_seal.open(&anna.phone.public(), boris_at(&boris_seal1, 1), None, file, Kind::File).unwrap().name, "План.pages");
    assert_eq!(version1.open(&anna.phone.public(), &boris_seal1, &file, &blob).unwrap().1, metadata);

    // Boris is removed; the key changes. Generation 2 is sealed for Anna only and carries generation 1.
    let second = ShareKey::generate().unwrap();
    let published2 = second.publish(&anna.phone, &share, 2).unwrap();
    let history = second.seal_history(&share, 2, &[(1, first.clone())]).unwrap();
    let seal2 = second.seal_key(&share).unwrap();
    let blob2 = [5u8; 16];
    let content2 = ContentKey::generate().unwrap();
    let version2 = FileSeal::create(&anna.phone, &seal2, &file, &blob2, &content2, &metadata).unwrap();
    let renamed = NodeSeal::create(&anna.phone, in_folder(&seal2, 2), None, file, Kind::File, "План, итог.pages", &Key::generate().unwrap(), 1, &[]).unwrap();
    let added = NodeSeal::create(&anna.phone, in_folder(&seal2, 2), None, [6; 16], Kind::File, "Новое.txt", &Key::generate().unwrap(), 1, &[]).unwrap();
    // What Boris kept opens none of it: not the new version, not the new name, not the new file.
    assert_eq!(version2.open(&anna.phone.public(), &boris_seal1, &file, &blob2).unwrap_err(), DriveError::Sealed("content key"));
    assert!(renamed.open(&anna.phone.public(), boris_at(&boris_seal1, 2), None, file, Kind::File).is_err());
    assert!(added.open(&anna.phone.public(), boris_at(&boris_seal1, 2), None, [6; 16], Kind::File).is_err());
    assert!(ShareKey::open_history(&opened, &history, &share, 2, &[published1.clone(), published2.clone()]).is_err());
    // Anna reads the new and, through the history, the old.
    assert_eq!(version2.open(&anna.phone.public(), &seal2, &file, &blob2).unwrap().1, metadata);
    let earlier = second.open_history(&history, &share, 2, &[published1.clone(), published2]).unwrap();
    assert_eq!(earlier[0].0, 1);
    assert_eq!(version1.open(&anna.phone.public(), &earlier[0].1.seal_key(&share).unwrap(), &file, &blob).unwrap().1, metadata);
    // Names hash the same in every generation, so the server keeps them unique across a change of key.
    let same_name = NodeSeal::create(&anna.phone, in_folder(&seal2, 2), None, [7; 16], Kind::File, "план.PAGES", &Key::generate().unwrap(), 1, &[]).unwrap();
    assert_eq!(same_name.name_hash, file_seal.name_hash);
    // A seal of one generation is not opened as another's by a member who has both (the key is the binding).
    assert!(added.open(&anna.phone.public(), in_folder(&seal1, 2), None, [6; 16], Kind::File).is_err());
    assert_eq!(added.parent_generation(), 2, "the share key's generation is signed with the seal");
}

#[test]
fn share_known_answers() {
    let share = crate::share::ShareKey::from_seed(&Key::from_bytes(&[8; 32]).unwrap()).unwrap();
    assert_eq!(hex(share.public_key()), KNOWN_SHARE);
    assert_eq!(hex(share.seal_key(&[9; 16]).unwrap().as_bytes()), KNOWN_SHARE_SEAL);
    assert_eq!(hex(share.names_key(&[9; 16]).unwrap().as_bytes()), KNOWN_SHARE_NAMES);
}

const KNOWN_SHARE: &str = "d475922949058deb7fba7ad03299db5023449f2602ac834543e2138130091726";
const KNOWN_SHARE_SEAL: &str = "ea4fe98f0f761a3c51fa1cdb8d20e6a028fe08f4897031e7cf4eecb747eaae03";
const KNOWN_SHARE_NAMES: &str = "f938465e77ea73c40c9d3ef667227582ac7d5b6d7f30b6b0a3f0487d044d7df0";

/// A cut in a share is the remover's word, bound to the share, the account, the device and the place.
#[test]
fn a_share_cut_is_bound_to_its_share_account_and_place() {
    use crate::share::ShareCut;
    let p = person();
    let cut = ShareCut::issue(&p.phone, &[9; 16], ACCOUNT, "beef", 1, 42).unwrap();
    cut.verify(&[9; 16], ACCOUNT, &p.phone.public()).unwrap();
    assert!(cut.verify(&[8; 16], ACCOUNT, &p.phone.public()).is_err(), "another share");
    assert!(cut.verify(&[9; 16], "acc-2", &p.phone.public()).is_err(), "another account");
    let mut later = cut.clone();
    later.seq = 50;
    assert!(later.verify(&[9; 16], ACCOUNT, &p.phone.public()).is_err(), "another place");
    let other = person();
    assert!(cut.verify(&[9; 16], ACCOUNT, &other.phone.public()).is_err(), "another remover");
}

/// Zeyt Docs signs with the device's storage key only under `zeyt-doc-` labels: nothing it signs passes for a record
/// of the storage (a device record, a removal, a node, a file seal), and nothing of the storage's checks through it.
#[test]
fn external_signatures_take_doc_labels_only() {
    let device = DeviceKeys::generate().unwrap();
    let public = device.public();
    // The storage's own labels, any other prefix, and look-alikes are refused both ways.
    for label in [
        "zeyt-drive-device-v1",
        "zeyt-drive-removal-v1",
        "zeyt-drive-node-v1",
        "zeyt-drive-file-v1",
        "zeyt-drive-manifest-v1",
        "zeyt-drive-share-v1",
        "zeyt-drive-",
        "zeyt-keys-cert-v1",
        "zeyt-doc",
        "zeyt-docs-update-v1",
        "Zeyt-doc-update-v1",
        " zeyt-doc-update-v1",
        "",
    ] {
        assert_eq!(device.sign_external(label, b"body"), Err(DriveError::Invalid("label")), "{label:?} signs");
        let own = device.sign(label, b"body");
        assert_eq!(public.verify_external(label, b"body", &own), Err(DriveError::Invalid("label")), "{label:?} checks");
    }
    // A storage signature does not pass the external check, nor the other way round.
    let removal = device.sign("zeyt-drive-removal-v1", b"body");
    assert!(public.verify_external("zeyt-doc-update-v1", b"body", &removal).is_err());
    let doc = device.sign_external("zeyt-doc-update-v1", b"body").unwrap();
    assert!(public.verify("zeyt-drive-removal-v1", b"body", &doc).is_err());
    // The whole label with its separator, as `crate::signed`: label | 0 | body, so no label and body split another way.
    use ring::signature::{ED25519, UnparsedPublicKey};
    UnparsedPublicKey::new(&ED25519, &public.signing).verify(b"zeyt-doc-update-v1\0body", &doc).unwrap();
    assert!(public.verify_external("zeyt-doc-update-v1", b"body", &doc).is_ok());
    assert!(public.verify_external("zeyt-doc-update-v", b"1\0body", &doc).is_err());
    assert!(public.verify_external("zeyt-doc-update-v1\0bo", b"dy", &doc).is_err());
    assert!(public.verify_external("zeyt-doc-update-v1", b"body!", &doc).is_err());
}

#[test]
fn check_name_rejects_backslash_controls_and_bidi() {
    for bad in ["a\\b", "foo\nbar", "foo\rbar", "foo\tbar", "doc\u{202E}fdp.exe", "\u{2066}hi"] {
        assert_eq!(check_name(bad), Err(DriveError::Invalid("name")), "{bad:?}");
    }
    assert!(check_name("Отчёт 2026 (v1).docx").is_ok());
}

#[test]
fn open_history_requires_complete_unique_range() {
    let p = person();
    let g1 = p.key.publish(&p.phone, ACCOUNT, 1).unwrap();
    let k2 = PersonKey::generate().unwrap();
    let g2 = k2.publish(&p.phone, ACCOUNT, 2).unwrap();
    let k3 = PersonKey::generate().unwrap();
    // Missing generation 2 in generation 3's history must be refused.
    let incomplete = k3.seal_history(ACCOUNT, 3, &[(1, p.key.clone())]).unwrap();
    assert_eq!(
        k3.open_history(&incomplete, ACCOUNT, 3, &[g1.clone(), g2.clone()]).unwrap_err(),
        DriveError::Mismatch("history")
    );
    // Duplicate generation 1 in generation 3's history must be refused.
    let dup = k3.seal_history(ACCOUNT, 3, &[(1, p.key.clone()), (1, p.key.clone())]).unwrap();
    assert_eq!(
        k3.open_history(&dup, ACCOUNT, 3, &[g1.clone(), g2]).unwrap_err(),
        DriveError::Mismatch("history")
    );
    // A generation its author set to the last number, with one earlier: refused at once, without first listing the
    // four billion numbers below it (16 GiB).
    let far = k3.seal_history(ACCOUNT, u32::MAX, &[(1, p.key.clone())]).unwrap();
    assert_eq!(k3.open_history(&far, ACCOUNT, u32::MAX, &[g1]).unwrap_err(), DriveError::Mismatch("history"));
}

#[test]
fn a_history_lists_each_earlier_generation_once() {
    use crate::wire::exactly_below;
    assert!(exactly_below(&[], 1) && exactly_below(&[1, 2], 3));
    assert!(!exactly_below(&[], 2) && !exactly_below(&[1, 1], 3) && !exactly_below(&[2, 3], 3) && !exactly_below(&[1], u32::MAX));
    assert!(!exactly_below(&[1], 0));
}

/// A share's history may leave out a generation no member opens (point 7: its copies were sealed wrong,
/// and a manager's device made the next one from the last it opens). Unlike the person key's: there the range is whole.
/// What the history does hold is still checked: each number once, below the generation, the key published for it.
#[test]
fn a_share_history_may_leave_out_a_generation_sealed_wrong() {
    use crate::share::ShareKey;
    let p = person();
    let share = [8u8; 16];
    let (k1, k2, k3) = (ShareKey::generate().unwrap(), ShareKey::generate().unwrap(), ShareKey::generate().unwrap());
    let published = [k1.publish(&p.phone, &share, 1).unwrap(), k2.publish(&p.phone, &share, 2).unwrap(), k3.publish(&p.phone, &share, 3).unwrap()];
    // Generation 2 opened for nobody: the repair's generation 3 carries generation 1 only, and it opens.
    let repaired = k3.seal_history(&share, 3, &[(1, k1.clone())]).unwrap();
    let earlier = k3.open_history(&repaired, &share, 3, &published).unwrap();
    assert_eq!(earlier.iter().map(|(n, _)| *n).collect::<Vec<_>>(), [1]);
    // A number twice, a key that is not the one published, another generation's history: refused.
    let twice = k3.seal_history(&share, 3, &[(1, k1.clone()), (1, k1.clone())]).unwrap();
    assert_eq!(k3.open_history(&twice, &share, 3, &published).unwrap_err(), DriveError::Mismatch("history"));
    let wrong = k3.seal_history(&share, 3, &[(1, k2.clone())]).unwrap();
    assert_eq!(k3.open_history(&wrong, &share, 3, &published).unwrap_err(), DriveError::Mismatch("share key"));
    let k4 = ShareKey::generate().unwrap();
    let of_four = k4.seal_history(&share, 4, &[(1, k1.clone()), (3, k3.clone())]).unwrap();
    assert!(k4.open_history(&of_four, &share, 3, &published).is_err(), "bound to its generation");
    assert_eq!(k4.open_history(&of_four, &share, 4, &published).unwrap().len(), 2);
    // The person key keeps the whole range: there is no repair that leaves one out.
    let (pk2, pk3) = (crate::person::PersonKey::generate().unwrap(), crate::person::PersonKey::generate().unwrap());
    let pg = [p.key.publish(&p.phone, ACCOUNT, 1).unwrap(), pk2.publish(&p.phone, ACCOUNT, 2).unwrap()];
    let gap = pk3.seal_history(ACCOUNT, 3, &[(1, p.key.clone())]).unwrap();
    assert_eq!(pk3.open_history(&gap, ACCOUNT, 3, &pg).unwrap_err(), DriveError::Mismatch("history"));
}

/// A generation is its author's word: a history under a huge one is refused by comparing the numbers it holds, never by
/// listing 1, 2, … up to it first — at 2³² that list alone is 16 GiB.
#[test]
fn a_history_under_a_huge_generation_is_refused_without_listing_every_number() {
    const HUGE: u32 = u32::MAX;
    let p = person();
    // The person's key.
    let first = p.key.publish(&p.phone, ACCOUNT, 1).unwrap();
    let last = PersonKey::generate().unwrap();
    let history = last.seal_history(ACCOUNT, HUGE, &[(1, p.key.clone())]).unwrap();
    assert_eq!(last.open_history(&history, ACCOUNT, HUGE, &[first]).unwrap_err(), DriveError::Mismatch("history"));
    // A share's key: its history may leave generations out (the repair of one sealed wrong, the design notes, point 7), so
    // this one opens — by the numbers it holds, with nothing listed up to the generation.
    let share = [9u8; 16];
    let (shared, later) = (crate::share::ShareKey::generate().unwrap(), crate::share::ShareKey::generate().unwrap());
    let published = shared.publish(&p.phone, &share, 1).unwrap();
    let history = later.seal_history(&share, HUGE, &[(1, shared)]).unwrap();
    assert_eq!(later.open_history(&history, &share, HUGE, &[published]).unwrap().len(), 1);
    // A node's key: the seal is made by hand, signed and with a history that opens, as `NodeSeal::create` makes none
    // of the kind.
    let root_key = Key::generate().unwrap();
    let under_root = Parent::Folder { id: [0; 16], key: &root_key, generation: 1 };
    let (item, key) = ([2u8; 16], Key::generate().unwrap());
    assert_eq!(
        NodeSeal::create(&p.phone, under_root, None, item, Kind::Folder, "a", &key, HUGE, &[(1, key.clone())]).unwrap_err(),
        DriveError::Invalid("history")
    );
    let mut seal = NodeSeal::create(&p.phone, under_root, None, item, Kind::Folder, "a", &key, 1, &[]).unwrap();
    let aad = [&[2u8][..], &item, &HUGE.to_be_bytes()].concat();
    let history = crate::seal(&key.derive(b"zeyt-drive-node-history-v1", b"").unwrap(), &aad, &[]).unwrap();
    seal.generations = Some(crate::node::Generations { node: HUGE, parent: 1, history: Some(history) });
    seal.signature = p.phone.sign(super::node::NODE_LABEL_FOR_TESTS, &super::node::signed_body_for_tests(Kind::Folder, &item, &[0; 16], &seal));
    assert_eq!(seal.open(&p.phone.public(), under_root, None, item, Kind::Folder).unwrap_err(), DriveError::Mismatch("history"));
}

/// What the fuzzer seals reaches the readers behind AES-GCM and the signatures: bytes that are no structure are refused
/// by the reader, not by the opening, and bytes that are one are read.
#[cfg(feature = "fuzzing")]
#[test]
fn what_the_fuzzer_seals_reaches_the_readers() {
    use crate::file::{fuzz_attribute, fuzz_metadata, fuzz_parts};
    let p = person();
    let (key, id) = (Key::generate().unwrap(), [7u8; 16]);
    // A parts list, metadata, an attribute.
    let content = ContentKey::generate().unwrap();
    assert_eq!(content.open_parts(&id, &fuzz_parts(&content, &id, &[9]).unwrap()).unwrap_err(), DriveError::Malformed("parts"));
    assert_eq!(content.open_any_parts(&id, &fuzz_parts(&content, &id, &[2, 0, 0, 0, 0]).unwrap()).unwrap_err(), DriveError::Malformed("parts"));
    let none = [&[1u8][..], &[0; 12]].concat();
    assert_eq!(content.open_parts(&id, &fuzz_parts(&content, &id, &none).unwrap()).unwrap(), (0, vec![]));
    assert_eq!(Metadata::open(&fuzz_metadata(&key, &id, &[1]).unwrap(), &key, &id).unwrap_err(), DriveError::Malformed("metadata"));
    let hash = crate::file::attribute_hash(&key, "a").unwrap();
    let sealed = fuzz_attribute(&key, &id, &hash, &[1, b'a', b'v']).unwrap();
    assert_eq!(crate::file::open_attribute(&key, &id, &hash, &sealed).unwrap(), ("a".to_owned(), b"v".to_vec()));
    // The histories of a person's, a share's and a node's key.
    let first = p.key.publish(&p.phone, ACCOUNT, 1).unwrap();
    assert_eq!(p.key.open_history(&p.key.fuzz_history(ACCOUNT, 2, &[0; 35]).unwrap(), ACCOUNT, 2, std::slice::from_ref(&first)).unwrap_err(), DriveError::Malformed("history"));
    assert_eq!(p.key.open_history(&p.key.fuzz_history(ACCOUNT, 2, &[0; 36]).unwrap(), ACCOUNT, 2, &[first]).unwrap_err(), DriveError::Mismatch("history"));
    let share = crate::share::ShareKey::generate().unwrap();
    let published = share.publish(&p.phone, &id, 1).unwrap();
    assert_eq!(share.open_history(&share.fuzz_history(&id, 2, &[0; 35]).unwrap(), &id, 2, &[published]).unwrap_err(), DriveError::Malformed("history"));
    let parent_key = Key::generate().unwrap();
    let parent = Parent::Folder { id: [1; 16], key: &parent_key, generation: 1 };
    let short = crate::node::fuzz_history(&p.phone, parent, id, Kind::Folder, &key, 2, &[0; 35]).unwrap();
    assert_eq!(short.open(&p.phone.public(), parent, None, id, Kind::Folder).unwrap_err(), DriveError::Malformed("history"));
    let whole = [&1u32.to_be_bytes()[..], &[5; 32]].concat();
    let whole = crate::node::fuzz_history(&p.phone, parent, id, Kind::Folder, &key, 2, &whole).unwrap();
    assert_eq!(whole.open(&p.phone.public(), parent, None, id, Kind::Folder).unwrap().earlier.len(), 1);
    // A link's copy and what a share keeps of a link.
    let kept = crate::link::fuzz_copy(&key, &id, &[8; 16], 1, &[0; 9]).unwrap();
    assert_eq!(crate::link::open_kept(&key, &kept, &id, &[8; 16], 1).map(|_| ()).unwrap_err(), DriveError::Malformed("kept link"));
    let copy = crate::link::fuzz_copy(&key, &id, &[8; 16], 1, &[0; 9]).unwrap();
    let published = crate::share::ShareKey::generate().unwrap().publish(&p.phone, &id, 1).unwrap();
    assert_eq!(crate::link::open_copy(&key, &copy, &id, &[8; 16], &published).map(|_| ()).unwrap_err(), DriveError::Malformed("link copy"));
}
