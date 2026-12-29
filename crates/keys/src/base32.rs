// SPDX-License-Identifier: Apache-2.0
//! Base32 for people: 32 letters and digits without the ones that look alike (no I, O, 0, 1). Codes are read
//! case-insensitively, with spaces and dashes ignored; QR texts use the upper case, which QR's alphanumeric mode packs.

const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 8 / 5 + 1);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// The bytes of a text [`encode`] made, or `None` for a letter outside the alphabet or bits left over.
pub(crate) fn decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for letter in text.bytes() {
        if letter == b'-' || letter == b' ' {
            continue;
        }
        let upper = letter.to_ascii_uppercase();
        let value = ALPHABET.iter().position(|&a| a == upper)?;
        buffer = (buffer << 5) | value as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
        buffer &= (1 << bits) - 1;
    }
    (bits < 5 && buffer == 0).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        for length in 0..40 {
            let bytes: Vec<u8> = (0..length).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(decode(&encode(&bytes)).as_deref(), Some(bytes.as_slice()));
        }
    }

    #[test]
    fn rejects_lookalikes_and_spare_bits() {
        assert_eq!(decode("O"), None);
        assert_eq!(decode("1"), None);
        // One byte is 8 bits: two letters, the last 2 bits zero. "AB" sets one of them.
        assert_eq!(decode("AB"), None);
        assert_eq!(decode("AAA"), None);
        assert_eq!(decode("a-a ").as_deref(), Some(&[0u8][..]));
    }
}
