// SPDX-License-Identifier: Apache-2.0
//! Files of chats and stories for Swift and Kotlin (`zeyt-media`): the phone
//! encrypts a file before its upload, decrypts it after its download, and a player opens one segment at a time.
//! Every call reads or writes files or whole segments: the apps make them off the main thread.

use zeyt_media::{FileKey, MediaError as Failure, Reader};

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MediaError {
    /// Reading or writing a file failed.
    #[error("{reason}")]
    Io { reason: String },
    /// Not this format, another key, or changed bytes: the download is not the file.
    #[error("{reason}")]
    Corrupt { reason: String },
    /// Another object than the message names.
    #[error("{reason}")]
    Digest { reason: String },
    /// A wrong argument: a key of another length, a segment that does not exist.
    #[error("{reason}")]
    Invalid { reason: String },
}

impl From<Failure> for MediaError {
    fn from(error: Failure) -> Self {
        let reason = error.to_string();
        match error {
            Failure::Io(_) | Failure::Random => Self::Io { reason },
            Failure::BadHeader | Failure::Corrupt => Self::Corrupt { reason },
            Failure::Digest => Self::Digest { reason },
            Failure::TooLarge | Failure::Invalid(_) => Self::Invalid { reason },
        }
    }
}

/// What the message says of a file encrypted for upload.
#[derive(uniffi::Record)]
pub struct EncryptedFile {
    /// 32 bytes.
    pub key: Vec<u8>,
    /// SHA-256 of the object, 32 bytes.
    pub sha256: Vec<u8>,
    /// The content's real size.
    pub size: u64,
    /// The object's size: what the upload sends.
    pub ciphertext_size: u64,
}

/// Without the key: what is printed ends up in logs.
impl std::fmt::Debug for EncryptedFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedFile")
            .field("sha256", &self.sha256)
            .field("size", &self.size)
            .field("ciphertext_size", &self.ciphertext_size)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct ByteRange {
    pub start: u64,
    /// Exclusive.
    pub end: u64,
}

fn digest(sha256: &[u8]) -> Result<[u8; 32], MediaError> {
    sha256.try_into().map_err(|_| MediaError::Invalid {
        reason: "a SHA-256 is 32 bytes".to_owned(),
    })
}

/// Encrypts `source` into `destination` (a new file, replaced if it exists) with a new key.
#[uniffi::export]
pub fn media_encrypt_file(
    source: String,
    destination: String,
) -> Result<EncryptedFile, MediaError> {
    let encrypted = zeyt_media::encrypt_file(source.as_ref(), destination.as_ref())?;
    Ok(EncryptedFile {
        key: encrypted.key.as_bytes().to_vec(),
        sha256: encrypted.sha256.to_vec(),
        size: encrypted.size,
        ciphertext_size: encrypted.ciphertext_size,
    })
}

/// Decrypts the downloaded object `source` into `destination`; on any failure `destination` does not exist.
#[uniffi::export]
pub fn media_decrypt_file(
    key: Vec<u8>,
    sha256: Vec<u8>,
    size: u64,
    source: String,
    destination: String,
) -> Result<(), MediaError> {
    Ok(zeyt_media::decrypt_file(
        &FileKey::from_bytes(&key)?,
        &digest(&sha256)?,
        size,
        source.as_ref(),
        destination.as_ref(),
    )?)
}

/// How many bytes of the object a [`MediaReader`] needs first.
#[uniffi::export]
pub fn media_header_size() -> u64 {
    zeyt_media::HEADER_BYTES
}

/// One object for a player: which bytes to fetch for a range of the content, and what they decrypt to.
#[derive(Debug, uniffi::Object)]
pub struct MediaReader(Reader);

#[uniffi::export]
impl MediaReader {
    /// `header` is the object's first [`media_header_size`] bytes.
    #[uniffi::constructor]
    pub fn new(
        key: Vec<u8>,
        header: Vec<u8>,
        ciphertext_size: u64,
        size: u64,
    ) -> Result<std::sync::Arc<Self>, MediaError> {
        let reader = Reader::new(&FileKey::from_bytes(&key)?, &header, ciphertext_size, size)?;
        Ok(std::sync::Arc::new(Self(reader)))
    }

    /// The content's real size.
    pub fn size(&self) -> u64 {
        self.0.size()
    }

    pub fn segment_count(&self) -> u64 {
        self.0.layout().segments()
    }

    /// The segment holding the content's byte `offset`.
    pub fn segment_of(&self, offset: u64) -> u64 {
        self.0.layout().segment_of(offset)
    }

    /// The object's bytes to fetch for segment `index`.
    pub fn ciphertext_range(&self, index: u64) -> ByteRange {
        let range = self.0.layout().ciphertext_range(index);
        ByteRange {
            start: range.start,
            end: range.end,
        }
    }

    /// The content segment `index` gives, up to the real size.
    pub fn plain_range(&self, index: u64) -> ByteRange {
        let range = self.0.layout().plain_range(index);
        let size = self.0.size();
        ByteRange {
            start: range.start.min(size),
            end: range.end.min(size),
        }
    }

    /// Not `open`: Swift and Kotlin both treat it as a word of their own.
    pub fn open_segment(&self, index: u64, ciphertext: Vec<u8>) -> Result<Vec<u8>, MediaError> {
        Ok(self.0.open(index, &ciphertext)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_round_trips_through_the_bindings() {
        let dir = std::env::temp_dir().join(format!("zeyt-ffi-media-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = |name: &str| dir.join(name).to_string_lossy().into_owned();
        let content: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(path("plain"), &content).expect("plain");

        let sealed = media_encrypt_file(path("plain"), path("sealed")).expect("encrypts");
        assert_eq!(sealed.size, 200_000);
        media_decrypt_file(
            sealed.key.clone(),
            sealed.sha256.clone(),
            sealed.size,
            path("sealed"),
            path("opened"),
        )
        .expect("decrypts");
        assert_eq!(std::fs::read(path("opened")).expect("opened"), content);

        let object = std::fs::read(path("sealed")).expect("sealed");
        let header = object[..usize::try_from(media_header_size()).expect("fits")].to_vec();
        let reader = MediaReader::new(
            sealed.key.clone(),
            header,
            sealed.ciphertext_size,
            sealed.size,
        )
        .expect("reader");
        let index = reader.segment_of(150_000);
        let range = reader.ciphertext_range(index);
        let bytes = object[usize::try_from(range.start).expect("fits")
            ..usize::try_from(range.end).expect("fits")]
            .to_vec();
        let plain = reader.open_segment(index, bytes).expect("segment");
        let at = reader.plain_range(index);
        assert_eq!(
            plain.as_slice(),
            &content
                [usize::try_from(at.start).expect("fits")..usize::try_from(at.end).expect("fits")]
        );

        let wrong = media_decrypt_file(
            vec![0; 32],
            sealed.sha256,
            sealed.size,
            path("sealed"),
            path("wrong"),
        );
        assert!(
            matches!(wrong, Err(MediaError::Corrupt { .. })),
            "{wrong:?}"
        );
        assert!(matches!(
            media_decrypt_file(vec![0; 31], vec![0; 32], 0, path("sealed"), path("wrong")),
            Err(MediaError::Invalid { .. })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_printed_file_does_not_show_its_key() {
        let file = EncryptedFile {
            key: vec![0xab; 32],
            sha256: vec![0xcd; 32],
            size: 7,
            ciphertext_size: 541,
        };
        let printed = format!("{file:?}");
        // 0xab is 171, 0xcd is 205: the digest is there, the key is not.
        assert!(printed.contains("205"), "{printed}");
        assert!(!printed.contains("171"), "{printed}");
        assert!(!printed.contains("key"), "{printed}");
    }
}
