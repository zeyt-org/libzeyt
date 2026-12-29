// SPDX-License-Identifier: Apache-2.0
use proptest::prelude::*;

use super::*;

const SIZES: [u64; 12] = [
    0,
    1,
    540,
    541,
    542,
    65_480,
    65_481,
    131_000,
    131_001,
    200_000,
    1 << 20,
    3_000_017,
];

#[allow(clippy::cast_possible_truncation)]
fn content(size: u64) -> Vec<u8> {
    (0..size)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect()
}

fn sealed(size: u64) -> (Encrypted, Vec<u8>) {
    let mut object = Vec::new();
    let encrypted = encrypt(content(size).as_slice(), size, &mut object).expect("encrypts");
    (encrypted, object)
}

fn open(encrypted: &Encrypted, object: &[u8]) -> Result<Vec<u8>> {
    let mut plain = Vec::new();
    decrypt(
        &encrypted.key,
        &encrypted.sha256,
        encrypted.size,
        object.len() as u64,
        object,
        &mut plain,
    )?;
    Ok(plain)
}

#[test]
fn round_trips_every_size() {
    for size in SIZES {
        let (encrypted, object) = sealed(size);
        assert_eq!(encrypted.size, size);
        assert_eq!(encrypted.ciphertext_size, object.len() as u64);
        assert_eq!(encrypted.sha256, <[u8; 32]>::from(Sha256::digest(&object)));
        let layout = Layout::of_ciphertext(object.len() as u64).expect("layout");
        assert_eq!(layout.plain_size(), padded_size(size), "{size}");
        assert_eq!(
            open(&encrypted, &object).expect("opens"),
            content(size),
            "{size}"
        );
    }
}

#[test]
fn every_file_gets_its_own_key_salt_and_prefix() {
    let (first, a) = sealed(1000);
    let (second, b) = sealed(1000);
    assert_ne!(first.key, second.key);
    assert_ne!(a[..HEADER_BYTES as usize], b[..HEADER_BYTES as usize]);
    assert_ne!(a, b);
}

#[test]
fn a_changed_byte_anywhere_is_refused() {
    let (encrypted, object) = sealed(200_000);
    for at in [
        0,
        1,
        20,
        39,
        40,
        41,
        65_535,
        65_536,
        100_000,
        object.len() - 1,
    ] {
        let mut changed = object.clone();
        changed[at] ^= 0x01;
        let result = open(&encrypted, &changed);
        assert!(
            matches!(result, Err(MediaError::Corrupt | MediaError::BadHeader)),
            "byte {at}: {result:?}"
        );
    }
}

#[test]
fn a_cut_file_is_refused() {
    let (encrypted, object) = sealed(200_000);
    let layout = Layout::of_ciphertext(object.len() as u64).expect("layout");
    // Without its last segment, the one before is not marked last.
    let cut = &object[..usize_of(layout.ciphertext_range(layout.segments() - 1).start)];
    let mut plain = Vec::new();
    // The size of all the content the cut file still holds, so that only the cut itself is refused.
    let left = Layout::of_ciphertext(cut.len() as u64)
        .expect("layout")
        .plain_size();
    let result = decrypt(
        &encrypted.key,
        &encrypted.sha256,
        left,
        cut.len() as u64,
        cut,
        &mut plain,
    );
    assert!(matches!(result, Err(MediaError::Corrupt)), "{result:?}");
}

#[test]
fn swapped_segments_are_refused() {
    let (encrypted, object) = sealed(300_000);
    let layout = Layout::of_ciphertext(object.len() as u64).expect("layout");
    let (one, two) = (layout.ciphertext_range(1), layout.ciphertext_range(2));
    let mut swapped = object.clone();
    swapped[usize_of(one.start)..usize_of(one.end)]
        .copy_from_slice(&object[usize_of(two.start)..usize_of(two.end)]);
    swapped[usize_of(two.start)..usize_of(two.end)]
        .copy_from_slice(&object[usize_of(one.start)..usize_of(one.end)]);
    assert!(matches!(
        open(&encrypted, &swapped),
        Err(MediaError::Corrupt)
    ));
}

#[test]
fn another_key_or_digest_is_refused() {
    let (encrypted, object) = sealed(5000);
    let other = Encrypted {
        key: FileKey::generate().expect("key"),
        ..encrypted.clone()
    };
    assert!(matches!(open(&other, &object), Err(MediaError::Corrupt)));
    let mut digest = encrypted.sha256;
    digest[0] ^= 1;
    let other = Encrypted {
        sha256: digest,
        ..encrypted
    };
    assert!(matches!(open(&other, &object), Err(MediaError::Digest)));
}

#[test]
fn trailing_bytes_are_refused() {
    let (encrypted, mut object) = sealed(5000);
    let size = object.len() as u64;
    object.push(0);
    let mut plain = Vec::new();
    let result = decrypt(
        &encrypted.key,
        &encrypted.sha256,
        encrypted.size,
        size,
        object.as_slice(),
        &mut plain,
    );
    assert!(matches!(result, Err(MediaError::Digest)), "{result:?}");
}

#[test]
fn a_size_past_the_content_is_refused() {
    let (encrypted, object) = sealed(5000);
    let other = Encrypted {
        size: padded_size(5000) + 1,
        ..encrypted
    };
    assert!(matches!(open(&other, &object), Err(MediaError::Invalid(_))));
}

/// The size comes from the sender's description of the file: a received one must be the content's. A size that cuts
/// off content, or leaves more padding than a sender adds, is refused by the whole-file decryption and by the player's
/// reader alike.
#[test]
fn a_size_that_is_not_the_contents_is_refused() {
    let reader = |encrypted: &Encrypted, object: &[u8]| {
        Reader::new(
            &encrypted.key,
            &object[..HEADER_BYTES as usize],
            object.len() as u64,
            encrypted.size,
        )
        .and_then(|reader| {
            let layout = reader.layout();
            (0..layout.segments())
                .map(|index| {
                    let range = layout.ciphertext_range(index);
                    reader.open(index, &object[range.start as usize..range.end as usize])
                })
                .collect::<Result<Vec<_>>>()
                .map(|parts| parts.concat())
        })
    };
    // One segment and several, the last real byte in the last segment or before it.
    for size in [5_000, 65_480, 65_481, 200_000] {
        let (encrypted, object) = sealed(size);
        assert_ne!(
            content(size)[size as usize - 1],
            0,
            "the test needs a last byte that is not zero"
        );
        let with = |size: u64| Encrypted {
            size,
            ..encrypted.clone()
        };
        assert_eq!(open(&encrypted, &object).expect("opens"), content(size));
        assert_eq!(reader(&encrypted, &object).expect("opens"), content(size));
        // One byte short, or any number: a byte of content would be left in the padding.
        for short in [size - 1, size - 100, size / 2, 1, 0] {
            assert!(
                matches!(open(&with(short), &object), Err(MediaError::Invalid(_))),
                "{size}: {short}"
            );
            assert!(
                matches!(reader(&with(short), &object), Err(MediaError::Invalid(_))),
                "{size}: {short}"
            );
        }
        // Past the content's bucket: more padding than any sender adds is never a real size.
        assert!(matches!(
            open(&with(padded_size(size) + 1), &object),
            Err(MediaError::Invalid(_))
        ));
        // Within the padding: what it decrypts to is the content and then zeros, exactly what an honest sender of that
        // size would have sent (the padding is zeros), so it is the file of that size and opens as one.
        for long in [size + 1, padded_size(size)] {
            let mut expected = content(size);
            expected.resize(long as usize, 0);
            assert_eq!(
                open(&with(long), &object).expect("opens"),
                expected,
                "{size}: {long}"
            );
            assert_eq!(
                reader(&with(long), &object).expect("opens"),
                expected,
                "{size}: {long}"
            );
        }
    }
    // A content whose last bytes are zeros: a size short by those zeros is the honest file of that size.
    let mut zeros = content(3_000);
    zeros[2_990..].fill(0);
    let mut object = Vec::new();
    let encrypted = encrypt(zeros.as_slice(), 3_000, &mut object).expect("opens");
    let shorter = Encrypted {
        size: 2_990,
        ..encrypted.clone()
    };
    assert_eq!(open(&shorter, &object).expect("opens"), zeros[..2_990]);
    let cut = Encrypted {
        size: 2_989,
        ..encrypted
    };
    assert!(matches!(open(&cut, &object), Err(MediaError::Invalid(_))));
}

#[test]
fn input_shorter_than_its_size_is_an_error() {
    let result = encrypt([1u8; 10].as_slice(), 11, &mut Vec::new());
    assert!(matches!(result, Err(MediaError::Io(_))), "{result:?}");
}

#[test]
fn files_round_trip_and_failures_leave_nothing() {
    let dir = std::env::temp_dir().join(format!("zeyt-media-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let (source, sealed_path, opened) =
        (dir.join("source"), dir.join("sealed"), dir.join("opened"));
    std::fs::write(&source, content(150_000)).expect("source");
    let encrypted = encrypt_file(&source, &sealed_path).expect("encrypts");
    decrypt_file(
        &encrypted.key,
        &encrypted.sha256,
        encrypted.size,
        &sealed_path,
        &opened,
    )
    .expect("decrypts");
    assert_eq!(std::fs::read(&opened).expect("opened"), content(150_000));

    let mut digest = encrypted.sha256;
    digest[5] ^= 1;
    std::fs::remove_file(&opened).expect("remove");
    assert!(
        decrypt_file(
            &encrypted.key,
            &digest,
            encrypted.size,
            &sealed_path,
            &opened
        )
        .is_err()
    );
    assert!(!opened.exists(), "a failed decryption leaves no file");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn padding_follows_signal_buckets() {
    assert_eq!(padded_size(0), 541);
    assert_eq!(padded_size(541), 541);
    let mut previous = 0;
    for size in (0..5_000_000).step_by(997) {
        let padded = padded_size(size);
        assert!(padded >= size && padded >= previous, "{size} → {padded}");
        if size > MIN_PADDED_BYTES {
            assert!(padded * 100 <= size * 105 + 100, "{size} → {padded}");
        }
        previous = padded;
    }
}

#[test]
fn layout_matches_tink_sizes() {
    // What Tink Java wrote for these contents (tests/tink).
    for (plain, ciphertext) in [
        (0, 56),
        (1, 57),
        (65_480, 65_536),
        (65_481, 65_553),
        (131_000, 131_072),
        (131_001, 131_089),
    ] {
        assert_eq!(
            Layout::of_plaintext(plain)
                .expect("layout")
                .ciphertext_size(),
            ciphertext,
            "{plain}"
        );
    }
    assert!(Layout::of_ciphertext(55).is_err());
    // A last segment shorter than its tag.
    assert!(Layout::of_ciphertext(SEGMENT_BYTES + 15).is_err());
}

#[test]
fn bad_headers_are_refused() {
    let (encrypted, object) = sealed(1000);
    let key = &encrypted.key;
    let size = object.len() as u64;
    assert!(matches!(
        Reader::new(key, &object[..39], size, encrypted.size),
        Err(MediaError::BadHeader)
    ));
    let mut header = object[..40].to_vec();
    header[0] = 41;
    assert!(matches!(
        Reader::new(key, &header, size, encrypted.size),
        Err(MediaError::BadHeader)
    ));
    let reader = Reader::new(key, &object[..40], size, encrypted.size).expect("reader");
    assert!(matches!(reader.open(1, &[]), Err(MediaError::Invalid(_))));
    assert!(matches!(
        reader.open(0, &object[40..size as usize - 1]),
        Err(MediaError::Invalid(_))
    ));
}

#[test]
fn out_of_bounds_segment_ranges_return_empty_without_panicking() {
    let layout = Layout::of_plaintext(100_000).expect("layout");
    for index in [layout.segments(), layout.segments() + 1, u64::MAX] {
        let ct = layout.ciphertext_range(index);
        assert_eq!(ct.start, layout.ciphertext_size());
        assert_eq!(ct.end, layout.ciphertext_size());
        let pt = layout.plain_range(index);
        assert_eq!(pt.start, layout.plain_size());
        assert_eq!(pt.end, layout.plain_size());
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn layouts_agree_both_ways(plain in 0u64..(1 << 40)) {
        let layout = Layout::of_plaintext(plain).expect("layout");
        let back = Layout::of_ciphertext(layout.ciphertext_size()).expect("back");
        prop_assert_eq!(layout, back);
        prop_assert_eq!(back.plain_size(), plain);
        let last = layout.segments() - 1;
        prop_assert_eq!(layout.plain_range(last).end, plain);
        prop_assert_eq!(layout.ciphertext_range(last).end, layout.ciphertext_size());
        let offset = plain.saturating_sub(1);
        prop_assert!(layout.plain_range(layout.segment_of(offset)).contains(&offset) || plain == 0);
    }

    #[test]
    fn any_range_reads_back(size in 0u64..400_000, start in 0u64..400_000, length in 1u64..150_000) {
        let (encrypted, object) = sealed(size);
        let reader = Reader::new(&encrypted.key, &object[..40], object.len() as u64, size).expect("reader");
        let layout = reader.layout();
        let start = start.min(size);
        let end = (start + length).min(size);
        let mut read = Vec::new();
        if start < end {
            for index in layout.segment_of(start)..=layout.segment_of(end - 1) {
                let range = layout.ciphertext_range(index);
                let plain = reader.open(index, &object[usize_of(range.start)..usize_of(range.end)]).expect("segment");
                let at = layout.plain_range(index).start;
                let from = start.max(at) - at;
                let to = (end.min(at + plain.len() as u64)).saturating_sub(at);
                read.extend_from_slice(&plain[usize_of(from)..usize_of(to)]);
            }
        }
        prop_assert_eq!(read, content(size)[usize_of(start)..usize_of(end)].to_vec());
    }
}
