use std::io::{Cursor, Read};

use super::ReaderError;

/// Zeyt: the most one part may unpack to. The caller checks the archive before `read_docx` and allows this much for
/// all its parts together (`ooxml::MAX_UNPACKED` of zeyt-doc-model), so no part of a checked archive is larger.
pub const MAX_PART_BYTES: u64 = 256 * 1024 * 1024;

pub fn read_zip(
    archive: &mut zip::read::ZipArchive<Cursor<&[u8]>>,
    name: &str,
) -> Result<Vec<u8>, ReaderError> {
    read_zip_within(archive, name, MAX_PART_BYTES)
}

/// Zeyt: [`read_zip`] for a part of at most `most` bytes; a larger one is an error, and only its first `most` + 1
/// bytes are unpacked to find that out.
pub(crate) fn read_zip_within(
    archive: &mut zip::read::ZipArchive<Cursor<&[u8]>>,
    name: &str,
    most: u64,
) -> Result<Vec<u8>, ReaderError> {
    // Archives zipped on Windows keep '\' in paths, replace them to avoid zip error.
    let normalized;
    let path = if name.contains('\\') {
        normalized = name.replace('\\', "/");
        normalized.trim_start_matches('/')
    } else {
        name.trim_start_matches('/')
    };
    let mut xml = archive.by_name(path)?;
    // Zeyt: the buffer grows with what really unpacks. The size in the archive's directory is whatever its author
    // wrote there (with zip64, any u64): reserving it ended the process on a file of 293 bytes. A read that fails
    // (a broken stream, a wrong checksum) is an error, not a panic.
    let mut data = Vec::new();
    xml.by_ref()
        .take(most.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(zip::result::ZipError::Io)?;
    if data.len() as u64 > most {
        return Err(ReaderError::PartTooLarge);
    }
    // Remove BOM
    if data.starts_with(&[0xef, 0xbb, 0xbf]) {
        data.copy_within(3.., 0);
        data.truncate(data.len() - 3);
    }
    Ok(data)
}
