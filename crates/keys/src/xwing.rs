// SPDX-License-Identifier: Apache-2.0
//! HPKE (RFC 9180, base mode) with the X-Wing KEM (ML-KEM-768 and X25519, draft-connolly-cfrg-xwing-kem-06), HKDF-SHA256
//! and AES-256-GCM: what the copies of content keys, the archive and the device link are sealed with.
//! libcrux's verified ML-KEM through `hpke-rs`, the same code as the MLS groups on devices.

use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs::{Hpke, HpkePrivateKey, HpkePublicKey, Mode};
use hpke_rs_libcrux::HpkeLibcrux;
use zeroize::Zeroizing;

use crate::{KeyError, Result};

/// An X-Wing public key.
pub(crate) const PUBLIC_BYTES: usize = 1216;
/// An X-Wing encapsulated key.
pub(crate) const ENCAPPED_BYTES: usize = 1120;
/// The ML-KEM-768 half of a public key; the X25519 half follows it.
const MLKEM_PUBLIC_BYTES: usize = 1184;
/// The X25519 scalar [`check_public`] multiplies by. Any would do: clamped, none is a multiple of the order of the
/// curve's large subgroup or of its twist's.
const PROBE: [u8; 32] = [0x42; 32];

fn suite() -> Hpke<HpkeLibcrux> {
    Hpke::new(
        Mode::Base,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::Aes256Gcm,
    )
}

fn psk_suite() -> Hpke<HpkeLibcrux> {
    Hpke::new(
        Mode::Psk,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::Aes256Gcm,
    )
}

/// A key pair, derived from 32 bytes of seed (RFC 9180 §7.1.3 DeriveKeyPair).
pub(crate) struct KeyPair {
    private: HpkePrivateKey,
    public: Box<[u8; PUBLIC_BYTES]>,
}

impl KeyPair {
    pub(crate) fn derive(seed: &[u8; 32]) -> Result<Self> {
        let pair = suite()
            .derive_key_pair(seed)
            .map_err(|_| KeyError::Failed("x-wing key"))?;
        let (private, public) = pair.into_keys();
        let public: Box<[u8; PUBLIC_BYTES]> = public
            .as_slice()
            .to_vec()
            .into_boxed_slice()
            .try_into()
            .map_err(|_| KeyError::Failed("x-wing key"))?;
        Ok(Self { private, public })
    }

    /// A fresh pair from a random seed.
    pub(crate) fn generate() -> Result<Self> {
        Self::derive(&*crate::random::<32>()?)
    }

    pub(crate) fn public(&self) -> &[u8; PUBLIC_BYTES] {
        &self.public
    }

    /// Opens what [`seal`] sealed to [`Self::public`]: any change, or another key, is [`KeyError::BadCode`].
    pub(crate) fn open(
        &self,
        encapped: &[u8],
        info: &[u8],
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        if encapped.len() != ENCAPPED_BYTES {
            return Err(KeyError::Malformed("encapsulated key"));
        }
        suite()
            .open(encapped, &self.private, info, aad, sealed, None, None, None)
            .map(Zeroizing::new)
            .map_err(|_| KeyError::BadCode)
    }
    /// Opens what [`seal_psk`] sealed to [`Self::public`] with pre-shared secret `psk`: any change, wrong key or wrong
    /// PSK is [`KeyError::BadCode`].
    pub(crate) fn open_psk(
        &self,
        encapped: &[u8],
        info: &[u8],
        aad: &[u8],
        sealed: &[u8],
        psk: &[u8],
        psk_id: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        if encapped.len() != ENCAPPED_BYTES {
            return Err(KeyError::Malformed("encapsulated key"));
        }
        psk_suite()
            .open(
                encapped,
                &self.private,
                info,
                aad,
                sealed,
                Some(psk),
                Some(psk_id),
                None,
            )
            .map(Zeroizing::new)
            .map_err(|_| KeyError::BadCode)
    }
}

/// Whether anything can be sealed to `public`. libcrux refuses a key of the right length in two cases, and then it is
/// whoever seals that fails, not whoever made the key: an ML-KEM-768 half that is not the encoding of a key (FIPS 203
/// §7.2, a coefficient out of range), and an X25519 half of small order, whose shared secret is all zeros whatever the
/// other side's key (RFC 7748 §6.1). Nothing is sealed here: the first is libcrux's own check of the encoding, the
/// second one X25519 with a fixed scalar, which gives zeros for a point of small order and for no other.
pub(crate) fn check_public(public: &[u8; PUBLIC_BYTES]) -> Result<()> {
    use libcrux_kem::{Algorithm, Ct, PrivateKey, PublicKey};
    const BAD: KeyError = KeyError::Invalid("x-wing key");
    // The length is in the type: libcrux-kem 0.0.9 cuts the ML-KEM half out of a key before it looks at its length.
    PublicKey::decode(Algorithm::XWingKemDraft06, public).map_err(|_| BAD)?;
    let point = public.get(MLKEM_PUBLIC_BYTES..).ok_or(BAD)?;
    // libcrux-kem has X25519 as a KEM whose encapsulated key is a point: decapsulating is the one multiplication.
    let point = Ct::decode(Algorithm::X25519, point).map_err(|_| BAD)?;
    let scalar = PrivateKey::decode(Algorithm::X25519, &PROBE).map_err(|_| BAD)?;
    point.decapsulate(&scalar).map(|_| ()).map_err(|_| BAD)
}

/// Seals `plain` to `public`: the encapsulated key (1120 bytes) and the ciphertext.
pub(crate) fn seal(
    public: &[u8; PUBLIC_BYTES],
    info: &[u8],
    aad: &[u8],
    plain: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let public = HpkePublicKey::from(public.as_slice());
    let (encapped, sealed) = suite()
        .seal(&public, info, aad, plain, None, None, None)
        .map_err(|_| KeyError::Failed("hpke seal"))?;
    if encapped.len() != ENCAPPED_BYTES {
        return Err(KeyError::Failed("hpke seal"));
    }
    Ok((encapped, sealed))
}

/// Seals `plain` to `public` in RFC 9180 HPKE PSK mode, binding `psk` and `psk_id`.
pub(crate) fn seal_psk(
    public: &[u8; PUBLIC_BYTES],
    info: &[u8],
    aad: &[u8],
    plain: &[u8],
    psk: &[u8],
    psk_id: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let public = HpkePublicKey::from(public.as_slice());
    let (encapped, sealed) = psk_suite()
        .seal(&public, info, aad, plain, Some(psk), Some(psk_id), None)
        .map_err(|_| KeyError::Failed("hpke seal"))?;
    if encapped.len() != ENCAPPED_BYTES {
        return Err(KeyError::Failed("hpke seal"));
    }
    Ok((encapped, sealed))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn sizes_and_a_round_trip() {
        let pair = KeyPair::derive(&[7; 32]).unwrap();
        assert_eq!(pair.public().len(), PUBLIC_BYTES);
        // Derived: the same seed, the same key.
        assert_eq!(KeyPair::derive(&[7; 32]).unwrap().public(), pair.public());
        assert_ne!(KeyPair::derive(&[8; 32]).unwrap().public(), pair.public());
        let (encapped, sealed) = seal(pair.public(), b"info", b"aad", b"plain").unwrap();
        assert_eq!(encapped.len(), ENCAPPED_BYTES);
        assert_eq!(
            pair.open(&encapped, b"info", b"aad", &sealed)
                .unwrap()
                .as_slice(),
            b"plain"
        );
        assert_eq!(
            pair.open(&encapped, b"other", b"aad", &sealed).unwrap_err(),
            KeyError::BadCode
        );
        assert_eq!(
            pair.open(&encapped, b"info", b"other", &sealed)
                .unwrap_err(),
            KeyError::BadCode
        );
        let other = KeyPair::generate().unwrap();
        assert_eq!(
            other.open(&encapped, b"info", b"aad", &sealed).unwrap_err(),
            KeyError::BadCode
        );
        assert!(pair.open(&encapped[1..], b"info", b"aad", &sealed).is_err());
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    /// Every encoding of a point of small order (RFC 7748 §6.1; the list is libsodium's): 0, 1, the two of order 8,
    /// p − 1, and p and p + 1, which read as 0 and 1.
    const SMALL_ORDER: [&str; 7] = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];

    /// What `check_public` refuses is what libcrux fails to seal to, and nothing else of the keys here.
    #[test]
    fn a_key_nothing_seals_to_is_told_before_sealing() {
        let pair = KeyPair::derive(&[7; 32]).unwrap();
        let good = *pair.public();
        assert_eq!(check_public(&good), Ok(()));
        for seed in 0..32u8 {
            assert_eq!(check_public(KeyPair::derive(&[seed; 32]).unwrap().public()), Ok(()));
        }
        let mut refused = Vec::new();
        // An ML-KEM coefficient of 4095, above the modulus 3329.
        let mut key = good;
        key[..2].copy_from_slice(&[0xff, 0xff]);
        refused.push(key);
        for point in SMALL_ORDER {
            let mut key = good;
            key[MLKEM_PUBLIC_BYTES..].copy_from_slice(&unhex(point));
            refused.push(key);
            // X25519 does not read the top bit of a point: the same point with it set.
            key[PUBLIC_BYTES - 1] |= 0x80;
            refused.push(key);
        }
        assert_eq!(refused.len(), 15);
        for key in refused {
            assert_eq!(
                seal(&key, b"info", b"aad", b"plain").unwrap_err(),
                KeyError::Failed("hpke seal")
            );
            assert_eq!(check_public(&key), Err(KeyError::Invalid("x-wing key")));
        }
        // Any other X25519 half is sealed to, on the curve or on its twist, and passes.
        for first in 2..40u8 {
            let mut key = good;
            key[MLKEM_PUBLIC_BYTES..].copy_from_slice(&[first; 32]);
            assert!(seal(&key, b"info", b"aad", b"plain").is_ok(), "{first}");
            assert_eq!(check_public(&key), Ok(()), "{first}");
        }
    }

    /// RustCrypto's X-Wing derives the same pair from the same seed, and each side opens what the other seals.
    #[test]
    fn libcrux_and_rustcrypto_agree() {
        use hpke_rs_rust_crypto::HpkeRustCrypto;
        let rustcrypto = || {
            Hpke::<HpkeRustCrypto>::new(
                Mode::Base,
                KemAlgorithm::XWingDraft06,
                KdfAlgorithm::HkdfSha256,
                AeadAlgorithm::Aes256Gcm,
            )
        };
        for seed in [[0u8; 32], [7; 32], [0xff; 32]] {
            let ours = KeyPair::derive(&seed).unwrap();
            let theirs = rustcrypto().derive_key_pair(&seed).unwrap();
            assert_eq!(theirs.public_key().as_slice(), ours.public().as_slice());
            let (encapped, sealed) = seal(ours.public(), b"i", b"a", b"from libcrux").unwrap();
            let opened = rustcrypto()
                .open(
                    &encapped,
                    theirs.private_key(),
                    b"i",
                    b"a",
                    &sealed,
                    None,
                    None,
                    None,
                )
                .unwrap();
            assert_eq!(opened, b"from libcrux");
            let (encapped, sealed) = rustcrypto()
                .seal(
                    theirs.public_key(),
                    b"i",
                    b"a",
                    b"from RustCrypto",
                    None,
                    None,
                    None,
                )
                .unwrap();
            assert_eq!(
                ours.open(&encapped, b"i", b"a", &sealed)
                    .unwrap()
                    .as_slice(),
                b"from RustCrypto"
            );
        }
    }
}
