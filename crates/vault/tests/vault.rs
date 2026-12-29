// SPDX-License-Identifier: Apache-2.0
//! The vault on a real file: what is kept comes back, what is searched is found, and nothing of it is in the clear.
#![allow(clippy::unwrap_used)]

use zeyt_vault::{Record, Vault, VaultError};

const KEY: [u8; 32] = [0x5a; 32];

fn path(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("zeyt-vault-tests-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join(format!("{name}.db"));
    let _ = std::fs::remove_file(&file);
    file
}

fn record(id: i64, text: &str) -> Record {
    Record {
        id,
        sort: id,
        body: format!("body-{id}:{text}").into_bytes(),
        text: text.to_owned(),
        tags: 0,
    }
}

const PHOTO: u32 = 1;
const FILE: u32 = 2;
const LINK: u32 = 8;

#[test]
fn the_lists_by_kind_read_only_their_own_newest_first() {
    let file = path("tags");
    let vault = Vault::open(&file, &KEY).unwrap();
    let tagged = |id: i64, tags: u32| Record {
        tags,
        ..record(id, "x")
    };
    vault
        .put(
            7,
            &[
                tagged(1, PHOTO),
                tagged(2, 0),
                tagged(3, FILE),
                tagged(4, PHOTO | LINK),
                tagged(5, LINK),
            ],
        )
        .unwrap();
    vault.put(8, &[tagged(9, PHOTO)]).unwrap();
    let ids = |page: Vec<Vec<u8>>| -> Vec<String> {
        page.into_iter()
            .map(|b| {
                String::from_utf8(b)
                    .unwrap()
                    .split(':')
                    .next()
                    .unwrap()
                    .to_owned()
            })
            .collect()
    };
    assert_eq!(
        ids(vault.tagged(7, PHOTO, None, 10).unwrap()),
        ["body-4", "body-1"]
    );
    assert_eq!(
        ids(vault.tagged(7, LINK, None, 10).unwrap()),
        ["body-5", "body-4"]
    );
    assert_eq!(
        ids(vault.tagged(7, PHOTO | FILE, None, 2).unwrap()),
        ["body-4", "body-3"]
    );
    assert_eq!(
        ids(vault.tagged(7, PHOTO | FILE, Some(3), 10).unwrap()),
        ["body-1"]
    );
    assert!(vault.tagged(7, 64, None, 10).unwrap().is_empty());
    // An edit that takes the photo away takes the message out of its list.
    vault.put(7, &[tagged(4, LINK)]).unwrap();
    assert_eq!(ids(vault.tagged(7, PHOTO, None, 10).unwrap()), ["body-1"]);
    assert_eq!(
        (
            vault.oldest(7).unwrap(),
            vault.oldest(8).unwrap(),
            vault.oldest(9).unwrap()
        ),
        (Some(1), Some(9), None)
    );
    // The file opens again as it is: the schema's step is taken once.
    drop(vault);
    let again = Vault::open(&file, &KEY).unwrap();
    assert_eq!(
        ids(again.tagged(7, LINK, None, 10).unwrap()),
        ["body-5", "body-4"]
    );
}

#[test]
fn messages_come_back_in_order_and_an_edit_replaces() {
    let vault = Vault::open(&path("order"), &KEY).unwrap();
    vault
        .put(
            7,
            &[
                record(1, "первое"),
                record(2, "второе"),
                record(3, "третье"),
            ],
        )
        .unwrap();
    vault.put(8, &[record(1, "другой чат")]).unwrap();
    let bodies = |page: Vec<Vec<u8>>| {
        page.into_iter()
            .map(|b| String::from_utf8(b).unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        bodies(vault.page(7, None, 2).unwrap()),
        ["body-3:третье", "body-2:второе"]
    );
    assert_eq!(
        bodies(vault.page(7, Some(2), 10).unwrap()),
        ["body-1:первое"]
    );
    assert_eq!(
        (
            vault.count(7).unwrap(),
            vault.count(8).unwrap(),
            vault.count(9).unwrap()
        ),
        (3, 1, 0)
    );

    vault.put(7, &[record(2, "второе, исправленное")]).unwrap();
    assert_eq!(
        vault.get(7, 2).unwrap().unwrap(),
        "body-2:второе, исправленное".as_bytes()
    );
    assert_eq!(vault.count(7).unwrap(), 3);
    vault.remove(7, &[1, 3]).unwrap();
    assert_eq!(
        bodies(vault.page(7, None, 10).unwrap()),
        ["body-2:второе, исправленное"]
    );
    assert!(vault.get(7, 1).unwrap().is_none());
    vault.remove_conversation(7).unwrap();
    assert_eq!((vault.count(7).unwrap(), vault.count(8).unwrap()), (0, 1));
}

#[test]
fn the_search_finds_words_in_any_case_and_only_what_is_still_there() {
    let vault = Vault::open(&path("search"), &KEY).unwrap();
    vault
        .put(
            7,
            &[
                record(1, "Встречаемся у Главного входа"),
                record(2, "главный вопрос — когда"),
                record(3, "см. фото"),
            ],
        )
        .unwrap();
    vault.put(8, &[record(5, "вход со двора")]).unwrap();
    let found = |query: &str, chat: Option<i64>| -> Vec<String> {
        vault
            .search(query, chat, 20, 0)
            .unwrap()
            .into_iter()
            .map(|hit| {
                format!(
                    "{}/{}",
                    hit.conversation,
                    String::from_utf8(hit.body).unwrap()
                )
            })
            .collect()
    };
    // Any case, the last word as a beginning, every word required.
    assert_eq!(
        found("ГЛАВН", None),
        [
            "7/body-2:главный вопрос — когда",
            "7/body-1:Встречаемся у Главного входа"
        ]
    );
    assert_eq!(
        found("главного вход", None),
        ["7/body-1:Встречаемся у Главного входа"]
    );
    assert_eq!(found("вход", None).len(), 2);
    assert_eq!(found("вход", Some(8)), ["8/body-5:вход со двора"]);
    assert!(found("нет такого", None).is_empty());
    // What the person typed is words, never the index's own language.
    for query in [
        "",
        "   ",
        "\"",
        "вход OR *",
        "NEAR(",
        "text:вход",
        "-вход",
        "*",
    ] {
        let _ = vault.search(query, None, 20, 0).unwrap();
    }
    assert_eq!(
        found("вход OR фото", None).len(),
        0,
        "every word is required: `OR` is a word"
    );
    // An edit moves the words, a removal takes them away.
    vault
        .put(7, &[record(1, "встречаемся в другом месте")])
        .unwrap();
    assert!(found("главного", None).is_empty());
    vault.remove(8, &[5]).unwrap();
    assert!(found("вход", None).is_empty());
    vault.remove_conversation(7).unwrap();
    assert!(found("главный", None).is_empty());
}

#[test]
fn the_search_pages_newest_first_across_chats_and_follows_edits() {
    let vault = Vault::open(&path("search-pages"), &KEY).unwrap();
    // Chats whose numbers begin alike, and messages with the same number in two of them.
    vault.put(1, &[record(5, "tea one")]).unwrap();
    vault
        .put(12, &[record(3, "tea two"), record(5, "coffee")])
        .unwrap();
    vault.put(-4, &[record(9, "tea three")]).unwrap();
    let ids = |hits: Vec<zeyt_vault::Hit>| -> Vec<(i64, String)> {
        hits.into_iter()
            .map(|hit| (hit.conversation, String::from_utf8(hit.body).unwrap()))
            .collect()
    };
    let all = ids(vault.search("tea", None, 10, 0).unwrap());
    assert_eq!(all.iter().map(|hit| hit.0).collect::<Vec<_>>(), [-4, 1, 12]);
    let mut paged = ids(vault.search("tea", None, 2, 0).unwrap());
    paged.extend(ids(vault.search("tea", None, 2, 2).unwrap()));
    assert_eq!(paged, all);
    assert_eq!(ids(vault.search("tea", Some(1), 10, 0).unwrap()).len(), 1);

    // One that had no words and got them, one that lost them, one forgotten and kept again.
    vault.put(7, &[record(20, "")]).unwrap();
    vault.put(7, &[record(20, "tea later")]).unwrap();
    vault.put(1, &[record(5, "")]).unwrap();
    vault.remove(12, &[3]).unwrap();
    vault.put(12, &[record(3, "tea again")]).unwrap();
    assert_eq!(
        ids(vault.search("tea", None, 10, 0).unwrap()),
        [
            (7, "body-20:tea later".to_owned()),
            (-4, "body-9:tea three".to_owned()),
            (12, "body-3:tea again".to_owned()),
        ]
    );
}

#[test]
fn the_queue_keeps_its_order_and_a_note_its_value() {
    let vault = Vault::open(&path("queue"), &KEY).unwrap();
    vault.put_pending("a", b"first").unwrap();
    vault.put_pending("b", b"second").unwrap();
    vault.put_pending("a", b"first again").unwrap();
    assert_eq!(
        vault.pending().unwrap(),
        [b"first again".to_vec(), b"second".to_vec()]
    );
    vault.remove_pending("a").unwrap();
    assert_eq!(vault.pending().unwrap(), [b"second".to_vec()]);
    vault.set_note("fetched:7", b"120").unwrap();
    assert_eq!(
        vault.note("fetched:7").unwrap().as_deref(),
        Some(&b"120"[..])
    );
    vault.set_note("fetched:7", b"").unwrap();
    assert_eq!(vault.note("fetched:7").unwrap(), None);
}

#[test]
fn nothing_is_in_the_clear_and_only_its_key_opens_it() {
    let file = path("cipher");
    {
        let vault = Vault::open(&file, &KEY).unwrap();
        vault
            .put(7, &[record(1, "совершенно секретные слова")])
            .unwrap();
        vault
            .put_pending("k", "неотправленный секрет".as_bytes())
            .unwrap();
    }
    // Neither the words nor SQLite's own header are readable in the file or its journal.
    for name in [file.clone(), file.with_extension("db-wal")] {
        let Ok(bytes) = std::fs::read(&name) else {
            continue;
        };
        for secret in ["секретные", "неотправленный", "SQLite format 3", "body-1"]
        {
            assert!(
                !bytes
                    .windows(secret.len())
                    .any(|window| window == secret.as_bytes()),
                "{secret} in {}",
                name.display()
            );
        }
    }
    assert_eq!(
        Vault::open(&file, &[0x11; 32]).err(),
        Some(VaultError::WrongKey)
    );
    assert!(matches!(
        Vault::open(&file, &[1, 2, 3]),
        Err(VaultError::Invalid(_))
    ));
    // A plain SQLite file is not a vault.
    let plain = path("plain");
    std::fs::write(
        &plain,
        b"SQLite format 3\0 and then something that is not a database at all",
    )
    .unwrap();
    assert_eq!(Vault::open(&plain, &KEY).err(), Some(VaultError::WrongKey));
    // With its key it is all there again; a wipe leaves nothing.
    let vault = Vault::open(&file, &KEY).unwrap();
    assert_eq!(vault.count(7).unwrap(), 1);
    assert_eq!(vault.search("секретные", None, 5, 0).unwrap().len(), 1);
    vault.wipe().unwrap();
    assert_eq!(
        (
            vault.count(7).unwrap(),
            vault.pending().unwrap().len(),
            vault.search("секретные", None, 5, 0).unwrap().len()
        ),
        (0, 0, 0)
    );
}

/// A file that cannot be read now is not one with another key: an app deletes such a file, and what was not sent yet
/// with it.
#[test]
fn a_vault_that_cannot_be_read_is_not_of_another_key() {
    let dir = std::env::temp_dir().join(format!("zeyt-vault-unreadable-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("vault.db");
    let vault = Vault::open(&path, &KEY).unwrap();
    vault.put_pending("key", b"not sent yet").unwrap();
    drop(vault);
    let wrong = Vault::open(&path, &[1; 32]).err();
    assert_eq!(wrong, Some(VaultError::WrongKey));

    // Another connection has it to itself for longer than this one waits.
    let holder = rusqlite::Connection::open(&path).unwrap();
    let key = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, &[]).extract(&KEY);
    let mut file_key = [0u8; 32];
    struct Length;
    impl ring::hkdf::KeyType for Length {
        fn len(&self) -> usize {
            32
        }
    }
    let okm = key.expand(&[b"zeyt-vault-v1"], Length).unwrap();
    okm.fill(&mut file_key).unwrap();
    let hex: String = file_key.iter().map(|b| format!("{b:02x}")).collect();
    holder
        .execute_batch(&format!(
            "PRAGMA key = \"x'{hex}'\"; PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE;"
        ))
        .unwrap();
    let busy = Vault::open(&path, &KEY).err();
    assert!(matches!(busy, Some(VaultError::Storage(_))), "{busy:?}");
    drop(holder);

    // A folder in its place: there is something, and it cannot be read.
    let folder = dir.join("folder.db");
    std::fs::create_dir_all(&folder).unwrap();
    let unreadable = Vault::open(&folder, &KEY).err();
    assert!(
        matches!(unreadable, Some(VaultError::Storage(_))),
        "{unreadable:?}"
    );

    // The file itself cannot be read for a while, as a protected one on a locked device.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |mode| {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(0o000);
        let unreadable = Vault::open(&path, &KEY).err();
        mode(0o600);
        assert!(
            matches!(unreadable, Some(VaultError::Storage(_))),
            "{unreadable:?}"
        );
    }
    let vault = Vault::open(&path, &KEY).unwrap();
    assert_eq!(vault.pending().unwrap().len(), 1);
    drop(vault);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A vault damaged on the disk, at any of its pages: opening it or reading its queue says so, or it goes on; never that it
/// cannot be read now.
#[test]
fn a_damaged_vault_says_so() {
    let file = path("damaged");
    let vault = Vault::open(&file, &KEY).unwrap();
    for id in 0..40 {
        vault.put(7, &[record(id, &"слово ".repeat(60))]).unwrap();
    }
    for key in 0..20 {
        vault.put_pending(&key.to_string(), &[key; 1_500]).unwrap();
    }
    drop(vault);
    let whole = std::fs::read(&file).unwrap();
    let open = |bytes: &[u8]| {
        for suffix in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", file.display()));
        }
        std::fs::write(&file, bytes).unwrap();
        Vault::open(&file, &KEY).and_then(|vault| Ok(vault.pending()?.len()))
    };
    let mut damaged = 0;
    for page in 0..whole.len() / 4096 {
        let mut bytes = whole.clone();
        bytes[page * 4096 + 200..page * 4096 + 264].fill(0xaa);
        match open(&bytes) {
            Err(VaultError::WrongKey) => assert_eq!(page, 0),
            Err(VaultError::Damaged(_)) => damaged += 1,
            Ok(kept) => assert_eq!(kept, 20),
            Err(other) => panic!("page {page}: {other:?}"),
        }
    }
    assert!(damaged > 5, "{damaged}");
    assert_eq!(open(&whole), Ok(20));
}
