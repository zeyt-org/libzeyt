// SPDX-License-Identifier: Apache-2.0
//! Files that Google Tink's own Java library encrypted (`interop/TinkMedia.java vectors`): this code opens them whole and
//! segment by segment. The other direction — Tink opening what this code writes — is `interop/run.sh`.

use std::path::Path;

use sha2::{Digest, Sha256};
use zeyt_media::{FileKey, HEADER_BYTES, Layout, MediaError, Reader, decrypt};

const SIZES: [u64; 6] = [0, 1, 65_480, 65_481, 131_000, 131_001];

fn key() -> FileKey {
    let bytes: Vec<u8> = (0..32).collect();
    FileKey::from_bytes(&bytes).expect("32 bytes")
}

#[allow(clippy::cast_possible_truncation)]
fn content(size: u64) -> Vec<u8> {
    (0..size).map(|i| ((i * 31 + 7) % 256) as u8).collect()
}

fn vector(size: u64) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/tink/{size}.bin"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

#[test]
fn opens_what_tink_wrote() {
    for size in SIZES {
        let object = vector(size);
        assert_eq!(
            Layout::of_ciphertext(object.len() as u64)
                .expect("a Tink size")
                .plain_size(),
            size
        );
        let mut plain = Vec::new();
        decrypt(
            &key(),
            &sha256(&object),
            size,
            object.len() as u64,
            object.as_slice(),
            &mut plain,
        )
        .unwrap_or_else(|e| panic!("{size}: {e}"));
        assert_eq!(plain, content(size), "{size}");
    }
}

#[test]
fn opens_tink_segments_in_any_order() {
    for size in SIZES {
        let object = vector(size);
        let reader = Reader::new(
            &key(),
            &object[..HEADER_BYTES as usize],
            object.len() as u64,
            size,
        )
        .expect("header");
        let layout = reader.layout();
        let mut plain = vec![0u8; size as usize];
        for index in (0..layout.segments()).rev() {
            let range = layout.ciphertext_range(index);
            let part = reader
                .open(index, &object[range.start as usize..range.end as usize])
                .expect("segment");
            let at = layout.plain_range(index).start as usize;
            plain[at..at + part.len()].copy_from_slice(&part);
        }
        assert_eq!(plain, content(size), "{size}");
    }
}

#[test]
fn refuses_tink_files_with_another_key() {
    let object = vector(65_481);
    let other = FileKey::from_bytes(&[7u8; 32]).expect("32 bytes");
    let result = decrypt(
        &other,
        &sha256(&object),
        65_481,
        object.len() as u64,
        object.as_slice(),
        &mut Vec::new(),
    );
    assert!(matches!(result, Err(MediaError::Corrupt)), "{result:?}");
}
