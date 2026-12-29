// SPDX-License-Identifier: Apache-2.0
//! libzeyt drive's primitives as the design notes names them, and nothing new: KDF is drive's `hkdf` (the label is the
//! salt), AEAD is drive's `seal` (`nonce | AES-256-GCM | tag`, the nonce random), SIGN is the device's storage key over
//! `label | 0 | bytes` ([`zeyt_drive::DeviceKeys::sign_external`]). Only the vectors' test gives a nonce.

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use zeroize::Zeroizing;
use zeyt_drive::{DeviceKeys, DevicePublic, Key};

use crate::{DocError, Hash, Result, Signature};

/// AES-GCM's nonce and tag around a sealed body.
pub(crate) const SEAL_OVERHEAD: usize = NONCE_LEN + 16;
/// Bodies are padded to a multiple of this.
pub(crate) const PAD: usize = 256;

/// `KDF(k, label, context)`: HKDF-SHA256, the label as salt, the context as info, 32 bytes.
pub(crate) fn kdf(key: &Key, label: &str, context: &[u8]) -> Result<Key> {
    use ring::hkdf::{HKDF_SHA256, Salt};
    let mut out = Zeroizing::new([0u8; 32]);
    let info = [context];
    Salt::new(HKDF_SHA256, label.as_bytes())
        .extract(key.as_bytes())
        .expand(&info, HKDF_SHA256)
        .and_then(|okm| okm.fill(out.as_mut()))
        .map_err(|_| DocError::Failed("hkdf"))?;
    Ok(Key::from_bytes(out.as_ref())?)
}

/// `AEAD(k, aad, x)`: with `None` the nonce is random; `Some` comes only from the vectors' test.
pub(crate) fn seal_with(key: &Key, nonce: Option<[u8; NONCE_LEN]>, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let nonce = match nonce {
        Some(nonce) => nonce,
        None => {
            use ring::rand::SecureRandom as _;
            let mut nonce = [0u8; NONCE_LEN];
            ring::rand::SystemRandom::new().fill(&mut nonce).map_err(|_| DocError::Failed("random"))?;
            nonce
        }
    };
    let sealer = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key.as_bytes()).map_err(|_| DocError::Failed("aead key"))?);
    let mut out = Vec::with_capacity(SEAL_OVERHEAD + plain.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(plain);
    let tag = sealer
        .seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), &mut out[NONCE_LEN..])
        .map_err(|_| DocError::Failed("aead seal"))?;
    out.extend_from_slice(tag.as_ref());
    Ok(out)
}

/// Opens [`seal_with`]; another key, aad or any changed byte is [`DocError::Sealed`].
pub(crate) fn open(key: &Key, aad: &[u8], sealed: &[u8], what: &'static str) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.len() < SEAL_OVERHEAD {
        return Err(DocError::Sealed(what));
    }
    let (nonce, body) = sealed.split_at(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| DocError::Sealed(what))?;
    let opener = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key.as_bytes()).map_err(|_| DocError::Failed("aead key"))?);
    let mut buffer = Zeroizing::new(body.to_vec());
    let plain = opener.open_in_place(nonce, Aad::from(aad), buffer.as_mut_slice()).map_err(|_| DocError::Sealed(what))?.len();
    buffer.truncate(plain);
    Ok(buffer)
}

/// `SHA(x)`: SHA-256 of the parts joined.
pub fn sha256(parts: &[&[u8]]) -> Hash {
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    for part in parts {
        context.update(part);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(context.finish().as_ref());
    out
}

/// `SIGN(label, x)` by the device's storage key.
pub(crate) fn sign(device: &DeviceKeys, label: &str, parts: &[&[u8]]) -> Result<Signature> {
    Ok(device.sign_external(label, &parts.concat())?)
}

/// Checks [`sign`] against the device's public key.
pub(crate) fn verify(device: &DevicePublic, label: &str, parts: &[&[u8]], signature: &[u8]) -> Result<()> {
    device.verify_external(label, &parts.concat(), signature).map_err(|_| DocError::BadSignature)
}

/// The content with zeros up to the nearest multiple of 256, at least 256.
pub(crate) fn pad(mut content: Vec<u8>) -> Zeroizing<Vec<u8>> {
    let length = content.len().max(1).div_ceil(PAD) * PAD;
    content.resize(length, 0);
    Zeroizing::new(content)
}

/// What is left after the content is canonical padding: zeros only, fewer than 256, to a multiple of 256.
pub(crate) fn padding(plain: &[u8], rest: &[u8], what: &'static str) -> Result<()> {
    if plain.is_empty() || !plain.len().is_multiple_of(PAD) || rest.len() >= PAD || rest.iter().any(|&b| b != 0) {
        return Err(DocError::Malformed(what));
    }
    Ok(())
}
