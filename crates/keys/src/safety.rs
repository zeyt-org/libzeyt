// SPDX-License-Identifier: Apache-2.0
//! The safety number two people compare, after Signal's: each person's half is 30 digits from 5 200
//! rounds of SHA-512 over the account key and id; the halves go in byte order of their fingerprints, so both people
//! see the same 60 digits. The QR carries both fingerprints; scanning the other's QR checks all 60 digits at once.
//!
//! ```text
//! h0 = SHA-512(0x0000 | account key | account id)
//! h(i+1) = SHA-512(h(i) | account key), 5 200 times
//! fingerprint = the first 30 bytes; 6 groups of 5 bytes, each a big-endian number mod 100 000 → 5 digits
//! QR = 1 (format) | my fingerprint (30) | their fingerprint (30)
//! QR text = "ZEYTSAFE1-" | base32 of the QR bytes (the link QR's alphabet): asymmetric, so scanning one's own QR
//!               does not pass as the other person's
//! ```

use crate::account::AccountPublic;
use crate::{KeyError, Result, wire};

const ROUNDS: usize = 5200;
const FINGERPRINT_BYTES: usize = 30;
const QR_FORMAT: u8 = 1;
const QR_PREFIX: &str = "ZEYTSAFE1-";

/// The safety number of two accounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyNumber {
    digits: String,
    qr: Vec<u8>,
    expected_qr: Vec<u8>,
}

impl SafetyNumber {
    /// The number of my account and theirs; both people see the same 60 digits, while each QR puts its owner first.
    pub fn new(
        my_id: &str,
        my_key: &AccountPublic,
        their_id: &str,
        their_key: &AccountPublic,
    ) -> Result<Self> {
        let mine = fingerprint(my_id, my_key)?;
        let theirs = fingerprint(their_id, their_key)?;
        let (low, high) = if mine <= theirs {
            (mine, theirs)
        } else {
            (theirs, mine)
        };
        let digits = format!("{}{}", digits(&low), digits(&high));
        let mut qr = Vec::with_capacity(1 + 2 * FINGERPRINT_BYTES);
        qr.push(QR_FORMAT);
        qr.extend_from_slice(&mine);
        qr.extend_from_slice(&theirs);
        let mut expected_qr = Vec::with_capacity(1 + 2 * FINGERPRINT_BYTES);
        expected_qr.push(QR_FORMAT);
        expected_qr.extend_from_slice(&theirs);
        expected_qr.extend_from_slice(&mine);
        Ok(Self {
            digits,
            qr,
            expected_qr,
        })
    }

    /// 60 digits, to be shown in 12 groups of 5.
    pub fn digits(&self) -> &str {
        &self.digits
    }

    /// The bytes of the QR code to show.
    pub fn qr(&self) -> &[u8] {
        &self.qr
    }

    /// The text to put in the QR code.
    pub fn qr_text(&self) -> String {
        format!("{QR_PREFIX}{}", crate::base32::encode(&self.qr))
    }

    /// [`Self::matches_qr`] for a scanned QR text; another QR is an error.
    pub fn matches_qr_text(&self, scanned: &str) -> Result<bool> {
        let body = scanned
            .strip_prefix(QR_PREFIX)
            .ok_or(KeyError::Malformed("safety number QR"))?;
        self.matches_qr(&crate::base32::decode(body).ok_or(KeyError::Malformed("safety number QR"))?)
    }

    /// Whether the QR scanned from the other person's screen is this number. An unreadable QR is an error, not a
    /// mismatch: only a well-formed QR of another number means the keys differ.
    pub fn matches_qr(&self, scanned: &[u8]) -> Result<bool> {
        if scanned.len() != self.expected_qr.len() || scanned.first() != Some(&QR_FORMAT) {
            return Err(KeyError::Malformed("safety number QR"));
        }
        Ok(crate::same(scanned, &self.expected_qr))
    }
}

fn fingerprint(account_id: &str, key: &AccountPublic) -> Result<[u8; FINGERPRINT_BYTES]> {
    use ring::digest::{Context, SHA512};
    let id = wire::account_id(account_id)?;
    let mut context = Context::new(&SHA512);
    context.update(&[0, 0]);
    context.update(key.as_bytes());
    context.update(id);
    let mut hash = context.finish();
    for _ in 0..ROUNDS {
        let mut context = Context::new(&SHA512);
        context.update(hash.as_ref());
        context.update(key.as_bytes());
        hash = context.finish();
    }
    let mut out = [0u8; FINGERPRINT_BYTES];
    out.copy_from_slice(&hash.as_ref()[..FINGERPRINT_BYTES]);
    Ok(out)
}

fn digits(fingerprint: &[u8; FINGERPRINT_BYTES]) -> String {
    fingerprint
        .chunks_exact(5)
        .map(|chunk| {
            let number = chunk.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
            format!("{:05}", number % 100_000)
        })
        .collect()
}
