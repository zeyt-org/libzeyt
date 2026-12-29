// SPDX-License-Identifier: Apache-2.0
//! End-to-end keys of one call on this device, the same on every client.
//!
//! Each device makes an ephemeral X25519 pair for the call and a random frame key it encrypts its media with. It first
//! publishes a commitment (SHA-256 of its public key) and reveals the key only after it has seen the peer's commitment, so
//! a server in the middle cannot try keys until the emoji match. Frame keys travel to each participant separately:
//! X25519 → HKDF-SHA256 → AES-GCM, bound to the call, both identities and the key index. A box is CryptoKit's combined
//! form (nonce, ciphertext, tag), so this code opens what an iPhone and an Android phone seal, and they open what it seals.
//! Nothing is stored: the keys live as long as the call.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod emoji;
pub mod mls;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Slots of LiveKit's key ring: a rotated key goes to the next one, so frames in flight still decrypt.
pub const RING_SIZE: u32 = 16;
/// The slots of the pairwise exchange in this build: 0–7. Slots 8–15 belong to the call's MLS group, so a change of mode never overwrites the slot a sender still
/// encrypts with. Earlier builds rotate through all 16; their boxes are still taken ([`attributes::decode_box`]).
pub const PAIRWISE_SLOTS: u32 = 8;
const KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
/// The names the pairwise secret takes for a frame key and for a roster.
const FRAME_KEY: &str = "pairx-call-frame-key";
const ROSTER: &str = "pairx-call-roster";
/// The name the pairwise secret takes for the mode flag.
const MODE: &str = "pairx-call-mode";
/// What the mode flag says: the sender takes the call's MLS group.
const MODE_MLS: &[u8] = b"mls";
/// The most people a roster names.
const ROSTER_MOST: usize = 64;

/// A roster's words, `{"v":<version>,"u":["<id>",…]}`, as the phones' JSON writes and reads them: written with the ids
/// sorted, read strictly — an object of exactly a number `v` and a list `u` of at most 64 strings, keys in any order.
mod roster {
    use super::ROSTER_MOST;

    pub(crate) fn write(version: u32, users: &[String]) -> String {
        let mut sorted: Vec<&String> = users.iter().collect();
        sorted.sort();
        let list: Vec<String> = sorted.iter().map(|user| quote(user)).collect();
        format!("{{\"v\":{version},\"u\":[{}]}}", list.join(","))
    }

    fn quote(text: &str) -> String {
        let mut out = String::from("\"");
        for letter in text.chars() {
            match letter {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }

    struct Reader<'a> {
        text: &'a str,
        at: usize,
    }

    impl Reader<'_> {
        fn space(&mut self) {
            while self
                .text
                .as_bytes()
                .get(self.at)
                .is_some_and(|b| b" \t\r\n".contains(b))
            {
                self.at += 1;
            }
        }

        fn peek(&mut self) -> Option<u8> {
            self.space();
            self.text.as_bytes().get(self.at).copied()
        }

        fn eat(&mut self, byte: u8) -> Option<()> {
            (self.peek()? == byte).then(|| self.at += 1)
        }

        fn string(&mut self) -> Option<String> {
            self.eat(b'"')?;
            let mut out = String::new();
            let mut letters = self.text.get(self.at..)?.char_indices();
            while let Some((i, letter)) = letters.next() {
                match letter {
                    '"' => {
                        self.at += i + 1;
                        return Some(out);
                    }
                    '\\' => match letters.next()?.1 {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        'r' => out.push('\r'),
                        'b' => out.push('\u{8}'),
                        'f' => out.push('\u{c}'),
                        'u' => {
                            let hex: String = (0..4)
                                .filter_map(|_| letters.next().map(|(_, c)| c))
                                .collect();
                            out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                        }
                        _ => return None,
                    },
                    c if u32::from(c) < 0x20 => return None,
                    c => out.push(c),
                }
            }
            None
        }

        fn number(&mut self) -> Option<u32> {
            self.space();
            let start = self.at;
            while self
                .text
                .as_bytes()
                .get(self.at)
                .is_some_and(u8::is_ascii_digit)
            {
                self.at += 1;
            }
            self.text.get(start..self.at)?.parse().ok()
        }

        fn list(&mut self) -> Option<Vec<String>> {
            self.eat(b'[')?;
            let mut list = Vec::new();
            if self.peek()? == b']' {
                self.at += 1;
                return Some(list);
            }
            loop {
                list.push(self.string()?);
                if list.len() > ROSTER_MOST {
                    return None;
                }
                match self.peek()? {
                    b',' => self.at += 1,
                    b']' => {
                        self.at += 1;
                        return Some(list);
                    }
                    _ => return None,
                }
            }
        }
    }

    pub(crate) fn read(text: &str) -> Option<(u32, Vec<String>)> {
        let mut reader = Reader { text, at: 0 };
        reader.eat(b'{')?;
        let (mut version, mut users) = (None, None);
        loop {
            let key = reader.string()?;
            reader.eat(b':')?;
            match key.as_str() {
                "v" if version.is_none() => version = Some(reader.number()?),
                "u" if users.is_none() => users = Some(reader.list()?),
                _ => return None,
            }
            match reader.peek()? {
                b',' => reader.at += 1,
                b'}' => {
                    reader.at += 1;
                    break;
                }
                _ => return None,
            }
        }
        reader.space();
        (reader.at == text.len()).then_some(())?;
        Some((version?, users?))
    }
}

/// What a participant publishes about its keys in its media-room attributes: they travel on the control channel, which the
/// media encryption does not cover, so the exchange never waits for the keys it sets up.
pub mod attributes {
    use base64::Engine as _;

    use super::{BASE64, RING_SIZE};

    /// The participant's commitment to its public key ([`super::commitment`]), published first.
    pub const COMMITMENT: &str = "e2ee.c";
    /// The participant's X25519 public key, base64, published once the others' commitments are in.
    pub const PUBLIC_KEY: &str = "e2ee.k";
    /// `e2ee.b.<recipient identity>` → `<index>:<base64 sealed frame key>`.
    pub const BOX_PREFIX: &str = "e2ee.b.";
    /// `e2ee.m.<recipient identity>` → base64 of whom this participant admits to the call, sealed for the recipient
    /// ([`super::CallKeys::seal_roster`]).
    pub const ROSTER_PREFIX: &str = "e2ee.m.";
    /// `e2ee.v.<recipient identity>` → base64 of the word `mls` sealed for the recipient
    /// ([`super::CallKeys::seal_mode`]): a device that takes MLS calls says so where the server cannot strip it.
    pub const MODE_PREFIX: &str = "e2ee.v.";
    /// `"1"`: this device takes people being added to its personal call; one that does not lets exactly one other in.
    pub const PARTY: &str = "call.add";

    /// The attribute that carries this participant's roster sealed for `recipient`.
    #[must_use]
    pub fn roster_name(recipient: &str) -> String {
        format!("{ROSTER_PREFIX}{recipient}")
    }

    /// The attribute that carries this participant's mode flag sealed for `recipient`.
    #[must_use]
    pub fn mode_name(recipient: &str) -> String {
        format!("{MODE_PREFIX}{recipient}")
    }

    /// The attribute that carries the frame key sealed for `recipient`.
    #[must_use]
    pub fn box_name(recipient: &str) -> String {
        format!("{BOX_PREFIX}{recipient}")
    }

    /// An attribute's value: the key index and the sealed frame key.
    #[must_use]
    pub fn encode_box(index: u32, sealed: &[u8]) -> String {
        format!("{index}:{}", BASE64.encode(sealed))
    }

    /// The index and the box of an attribute's value; `None` when it is neither.
    #[must_use]
    pub fn decode_box(value: &str) -> Option<(u32, Vec<u8>)> {
        let (index, sealed) = value.split_once(':')?;
        let index = index.parse().ok().filter(|index| *index < RING_SIZE)?;
        Some((index, BASE64.decode(sealed).ok()?))
    }
}

/// Why a call's keys could not be made, sealed or opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CallCryptoError {
    /// Not a key, or one that agrees on nothing: a low-order point makes the shared secret all zeros.
    #[error("the peer's key is unusable")]
    BadKey,
    /// Damaged, or sealed for someone else, another call or another key index.
    #[error("the sealed key does not open")]
    BadBox,
    /// The system gave no random bytes.
    #[error("no random bytes: {0}")]
    Random(&'static str),
}

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, CallCryptoError> {
    let mut bytes = Zeroizing::new([0; N]);
    getrandom::fill(bytes.as_mut()).map_err(|_| CallCryptoError::Random("the system refused"))?;
    Ok(bytes)
}

/// A commitment to `key`: published before the key itself.
#[must_use]
pub fn commitment(key: &[u8]) -> String {
    BASE64.encode(Sha256::digest(key))
}

/// The four emoji both sides compare, from the call and every revealed public key.
#[must_use]
pub fn emoji(call_id: &str, keys: &[Vec<u8>]) -> Vec<&'static str> {
    let mut sorted: Vec<&Vec<u8>> = keys.iter().collect();
    sorted.sort();
    let mut digest = Sha256::new();
    digest.update(call_id.as_bytes());
    for key in sorted {
        digest.update(key);
    }
    let digest = digest.finalize();
    let bits = digest
        .iter()
        .take(8)
        .fold(0_u64, |bits, byte| (bits << 8) | u64::from(*byte));
    (0..4)
        .map(|place| emoji::SET[usize::try_from((bits >> (58 - place * 6)) & 63).unwrap_or(0)])
        .collect()
}

struct Length(usize);

impl KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-SHA256 (RFC 5869) to one key, as CryptoKit's `hkdfDerivedSymmetricKey`.
fn hkdf(
    secret: &[u8],
    salt: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; KEY_BYTES]>, CallCryptoError> {
    let mut key = Zeroizing::new([0; KEY_BYTES]);
    Salt::new(HKDF_SHA256, salt)
        .extract(secret)
        .expand(&[info], Length(KEY_BYTES))
        .and_then(|okm| okm.fill(key.as_mut()))
        .map_err(|_| CallCryptoError::BadKey)?;
    Ok(key)
}

/// The keys of one call on this device.
pub struct CallKeys {
    call_id: String,
    identity: String,
    secret: StaticSecret,
    public: PublicKey,
    frame_key: Zeroizing<[u8; KEY_BYTES]>,
    key_index: u32,
}

impl std::fmt::Debug for CallKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallKeys")
            .field("key_index", &self.key_index)
            .finish_non_exhaustive()
    }
}

impl CallKeys {
    /// New random keys, for one call.
    pub fn new(call_id: &str, identity: &str) -> Result<Self, CallCryptoError> {
        if call_id.is_empty()
            || call_id.contains('|')
            || identity.is_empty()
            || identity.contains('|')
        {
            return Err(CallCryptoError::BadKey);
        }
        Ok(Self::with_keys(
            call_id,
            identity,
            *random::<KEY_BYTES>()?,
            *random::<KEY_BYTES>()?,
        ))
    }

    fn with_keys(
        call_id: &str,
        identity: &str,
        secret: [u8; KEY_BYTES],
        frame_key: [u8; KEY_BYTES],
    ) -> Self {
        let secret = StaticSecret::from(secret);
        Self {
            call_id: call_id.to_owned(),
            identity: identity.to_owned(),
            public: PublicKey::from(&secret),
            secret,
            frame_key: Zeroizing::new(frame_key),
            key_index: 0,
        }
    }

    /// This device's X25519 public key for the call.
    #[must_use]
    pub fn public_key(&self) -> [u8; KEY_BYTES] {
        self.public.to_bytes()
    }

    /// The commitment to [`Self::public_key`], published before it.
    #[must_use]
    pub fn commitment(&self) -> String {
        commitment(self.public.as_bytes())
    }

    /// What the media encrypts with, for the media library's key provider.
    #[must_use]
    pub fn frame_key(&self) -> &[u8; KEY_BYTES] {
        &self.frame_key
    }

    /// The frame key's slot in the media library's key ring.
    #[must_use]
    pub fn key_index(&self) -> u32 {
        self.key_index
    }

    /// A new frame key after the room changes: whoever left cannot follow the call, whoever joined cannot read back.
    pub fn rotate(&mut self) -> Result<(), CallCryptoError> {
        self.frame_key = random()?;
        self.key_index = (self.key_index + 1) % PAIRWISE_SLOTS;
        Ok(())
    }

    /// My frame key sealed for one participant.
    pub fn seal(&self, recipient: &str, peer: &[u8]) -> Result<Vec<u8>, CallCryptoError> {
        let nonce: [u8; NONCE_BYTES] = *random()?;
        self.seal_with(recipient, peer, nonce)
    }

    fn seal_with(
        &self,
        recipient: &str,
        peer: &[u8],
        nonce: [u8; NONCE_BYTES],
    ) -> Result<Vec<u8>, CallCryptoError> {
        let key = self.channel(&self.identity, recipient, peer)?;
        let mut body = Zeroizing::new(self.frame_key.to_vec());
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(self.bound_to(&self.identity, recipient, self.key_index)),
            &mut *body,
        )
        .map_err(|_| CallCryptoError::BadKey)?;
        let mut sealed = nonce.to_vec();
        sealed.extend_from_slice(&body);
        Ok(sealed)
    }

    /// A participant's frame key sealed for me.
    pub fn open(
        &self,
        sealed: &[u8],
        sender: &str,
        peer: &[u8],
        index: u32,
    ) -> Result<Zeroizing<[u8; KEY_BYTES]>, CallCryptoError> {
        let key = self.channel(sender, &self.identity, peer)?;
        if sealed.len() < NONCE_BYTES + TAG_BYTES {
            return Err(CallCryptoError::BadBox);
        }
        let (nonce, body) = sealed.split_at(NONCE_BYTES);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| CallCryptoError::BadBox)?;
        let mut body = Zeroizing::new(body.to_vec());
        let opened = key
            .open_in_place(
                nonce,
                Aad::from(self.bound_to(sender, &self.identity, index)),
                &mut body,
            )
            .map_err(|_| CallCryptoError::BadBox)?;
        let opened: [u8; KEY_BYTES] = (&*opened).try_into().map_err(|_| CallCryptoError::BadBox)?;
        Ok(Zeroizing::new(opened))
    }

    /// Whom I admit to the call, sealed for one participant (the same bytes as
    /// `CallCrypto.sealRoster` on the iPhone and Android): the pairwise secret a frame key travels under, with a name of
    /// its own, so the media server can neither read nor write it. `version` only grows: an older list played back is
    /// ignored by whoever reads it.
    pub fn seal_roster(
        &self,
        users: &[String],
        version: u32,
        recipient: &str,
        peer: &[u8],
    ) -> Result<Vec<u8>, CallCryptoError> {
        let nonce: [u8; NONCE_BYTES] = *random()?;
        self.seal_roster_with(users, version, recipient, peer, nonce)
    }

    fn seal_roster_with(
        &self,
        users: &[String],
        version: u32,
        recipient: &str,
        peer: &[u8],
        nonce: [u8; NONCE_BYTES],
    ) -> Result<Vec<u8>, CallCryptoError> {
        let key = self.channel_for(ROSTER, &self.identity, recipient, peer)?;
        let mut body = roster::write(version, users).into_bytes();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(self.roster_bound_to(&self.identity, recipient)),
            &mut body,
        )
        .map_err(|_| CallCryptoError::BadKey)?;
        let mut sealed = nonce.to_vec();
        sealed.append(&mut body);
        Ok(sealed)
    }

    /// A participant's list sealed for me: its number and the people on it (at most 64).
    pub fn open_roster(
        &self,
        sealed: &[u8],
        sender: &str,
        peer: &[u8],
    ) -> Result<(u32, Vec<String>), CallCryptoError> {
        let key = self.channel_for(ROSTER, sender, &self.identity, peer)?;
        if sealed.len() < NONCE_BYTES + TAG_BYTES {
            return Err(CallCryptoError::BadBox);
        }
        let (nonce, body) = sealed.split_at(NONCE_BYTES);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| CallCryptoError::BadBox)?;
        let mut body = body.to_vec();
        let opened = key
            .open_in_place(
                nonce,
                Aad::from(self.roster_bound_to(sender, &self.identity)),
                &mut body,
            )
            .map_err(|_| CallCryptoError::BadBox)?;
        let text = std::str::from_utf8(opened).map_err(|_| CallCryptoError::BadBox)?;
        roster::read(text).ok_or(CallCryptoError::BadBox)
    }

    /// The mode flag for one participant: the word `mls` under the pairwise secret with a
    /// name of its own, bound to the call and both identities, as a roster is. A device that takes MLS calls publishes
    /// it in the pairwise mode; whoever opens it from a sender whose open attributes lack `call.mls` knows the server
    /// stripped them.
    pub fn seal_mode(&self, recipient: &str, peer: &[u8]) -> Result<Vec<u8>, CallCryptoError> {
        let nonce: [u8; NONCE_BYTES] = *random()?;
        self.seal_mode_with(recipient, peer, nonce)
    }

    fn seal_mode_with(
        &self,
        recipient: &str,
        peer: &[u8],
        nonce: [u8; NONCE_BYTES],
    ) -> Result<Vec<u8>, CallCryptoError> {
        let key = self.channel_for(MODE, &self.identity, recipient, peer)?;
        let mut body = MODE_MLS.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(self.mode_bound_to(&self.identity, recipient)),
            &mut body,
        )
        .map_err(|_| CallCryptoError::BadKey)?;
        let mut sealed = nonce.to_vec();
        sealed.append(&mut body);
        Ok(sealed)
    }

    /// Whether `sealed` is the mode flag `sender` sealed for me: `false` for anything else (another sender, recipient
    /// or call, a damaged box, an unusable key).
    #[must_use]
    pub fn open_mode(&self, sealed: &[u8], sender: &str, peer: &[u8]) -> bool {
        let Ok(key) = self.channel_for(MODE, sender, &self.identity, peer) else {
            return false;
        };
        if sealed.len() < NONCE_BYTES + TAG_BYTES {
            return false;
        }
        let (nonce, body) = sealed.split_at(NONCE_BYTES);
        let Ok(nonce) = Nonce::try_assume_unique_for_key(nonce) else {
            return false;
        };
        let mut body = body.to_vec();
        key.open_in_place(
            nonce,
            Aad::from(self.mode_bound_to(sender, &self.identity)),
            &mut body,
        )
        .is_ok_and(|opened| opened == MODE_MLS)
    }

    fn mode_bound_to(&self, sender: &str, recipient: &str) -> Vec<u8> {
        format!("{}|mode|{sender}|{recipient}", self.call_id).into_bytes()
    }

    fn roster_bound_to(&self, sender: &str, recipient: &str) -> Vec<u8> {
        format!("{}|roster|{sender}|{recipient}", self.call_id).into_bytes()
    }

    fn channel(
        &self,
        sender: &str,
        recipient: &str,
        peer: &[u8],
    ) -> Result<LessSafeKey, CallCryptoError> {
        self.channel_for(FRAME_KEY, sender, recipient, peer)
    }

    fn channel_for(
        &self,
        purpose: &str,
        sender: &str,
        recipient: &str,
        peer: &[u8],
    ) -> Result<LessSafeKey, CallCryptoError> {
        if self.call_id.is_empty()
            || self.call_id.contains('|')
            || sender.is_empty()
            || sender.contains('|')
            || recipient.is_empty()
            || recipient.contains('|')
        {
            return Err(CallCryptoError::BadKey);
        }
        let peer: [u8; KEY_BYTES] = peer.try_into().map_err(|_| CallCryptoError::BadKey)?;
        let shared = self.secret.diffie_hellman(&PublicKey::from(peer));
        // CryptoKit refuses a low-order peer key: the agreement would be all zeros.
        if !shared.was_contributory() {
            return Err(CallCryptoError::BadKey);
        }
        let key = hkdf(
            shared.as_bytes(),
            self.call_id.as_bytes(),
            format!("{purpose}|{sender}|{recipient}").as_bytes(),
        )?;
        UnboundKey::new(&AES_256_GCM, key.as_ref())
            .map(LessSafeKey::new)
            .map_err(|_| CallCryptoError::BadKey)
    }

    fn bound_to(&self, sender: &str, recipient: &str, index: u32) -> Vec<u8> {
        format!("{}|{sender}|{recipient}|{index}", self.call_id).into_bytes()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn bytes<const N: usize>(value: impl Fn(usize) -> usize) -> [u8; N] {
        std::array::from_fn(|i| u8::try_from(value(i) % 256).unwrap())
    }

    const A_PUBLIC: &str = "8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f";
    /// [`CallKeys::seal_mode`] of «1:a» for «2:b» in «c1» with the nonce 100…111: Apple CryptoKit makes the same bytes.
    const MODE_VECTOR: &str = "6465666768696a6b6c6d6e6f9409b8d0e5fff25a703851d11a954234fcbd74";
    const B_PUBLIC: &str = "3ebcb692149344dc54e58160cf90bed9eea1dd14e81c8e91de557af7d7afd915";

    fn alice(frame_key: [u8; KEY_BYTES]) -> CallKeys {
        CallKeys::with_keys("c1", "1:a", bytes(|i| i), frame_key)
    }

    fn bob() -> CallKeys {
        CallKeys::with_keys("c1", "2:b", bytes(|i| 255 - i), [0; KEY_BYTES])
    }

    // The values below come from Apple CryptoKit (a Swift script with the same inputs), as the Android tests' do.

    #[test]
    fn a_roster_sealed_by_cryptokit_opens_and_ours_has_its_layout() {
        // Sealed by Apple CryptoKit (the Android test's vector): «1:a» admits 102, 103 and 210, version 7, for «2:b».
        let sealed = hex(
            "6465666768696a6b6c6d6e6f6bf2f81f734635d349f72b58479b6143a20460895c6a1fc4735e83cf65940b6854f5e63dc03d1df835174b903d498b",
        );
        let opened = bob().open_roster(&sealed, "1:a", &hex(A_PUBLIC)).unwrap();
        assert_eq!(
            opened,
            (
                7,
                vec!["102".to_owned(), "103".to_owned(), "210".to_owned()]
            )
        );
        // What this side seals: the nonce, the list, the tag — and «1:a» reads it.
        let nonce: [u8; NONCE_BYTES] = bytes(|i| i + 100);
        let mine = bob()
            .seal_roster_with(&["101".to_owned()], 3, "1:a", &hex(A_PUBLIC), nonce)
            .unwrap();
        assert_eq!(&mine[..NONCE_BYTES], &nonce);
        assert_eq!(
            alice([0; 32])
                .open_roster(&mine, "2:b", &hex(B_PUBLIC))
                .unwrap(),
            (3, vec!["101".to_owned()])
        );
    }

    #[test]
    fn a_roster_opens_only_for_its_recipient_from_its_sender() {
        let eve = CallKeys::with_keys("c1", "3:e", bytes(|i| i * 7 + 3), [0; KEY_BYTES]);
        let sealed = alice([0; 32])
            .seal_roster(
                &["103".to_owned(), "102".to_owned()],
                4,
                "2:b",
                &hex(B_PUBLIC),
            )
            .unwrap();
        assert_eq!(
            bob().open_roster(&sealed, "1:a", &hex(A_PUBLIC)).unwrap(),
            (4, vec!["102".to_owned(), "103".to_owned()])
        );
        assert!(eve.open_roster(&sealed, "1:a", &hex(A_PUBLIC)).is_err());
        assert!(
            bob()
                .open_roster(&sealed, "3:e", &eve.public_key())
                .is_err()
        );
        // Not a frame key's box, and not of another call.
        assert!(bob().open(&sealed, "1:a", &hex(A_PUBLIC), 0).is_err());
        let other = CallKeys::with_keys("c2", "2:b", bytes(|i| 255 - i), [0; KEY_BYTES]);
        assert!(other.open_roster(&sealed, "1:a", &hex(A_PUBLIC)).is_err());
    }

    #[test]
    fn a_mode_flag_has_its_vector_and_opens_only_where_it_should() {
        // The vector the iPhone's and Android's CallCrypto check against: «1:a» to «2:b» in call «c1», the roster's
        // keys and nonce.
        let nonce: [u8; NONCE_BYTES] = bytes(|i| i + 100);
        let sealed = alice([0; 32])
            .seal_mode_with("2:b", &hex(B_PUBLIC), nonce)
            .unwrap();
        assert_eq!(sealed, hex(MODE_VECTOR));
        assert!(bob().open_mode(&sealed, "1:a", &hex(A_PUBLIC)));
        // Not from another sender, not for another call, not a roster's or a frame key's box, not damaged.
        let eve = CallKeys::with_keys("c1", "3:e", bytes(|i| i * 7 + 3), [0; KEY_BYTES]);
        assert!(!bob().open_mode(&sealed, "3:e", &eve.public_key()));
        assert!(!eve.open_mode(&sealed, "1:a", &hex(A_PUBLIC)));
        let other = CallKeys::with_keys("c2", "2:b", bytes(|i| 255 - i), [0; KEY_BYTES]);
        assert!(!other.open_mode(&sealed, "1:a", &hex(A_PUBLIC)));
        assert!(bob().open_roster(&sealed, "1:a", &hex(A_PUBLIC)).is_err());
        let mut damaged = sealed.clone();
        damaged[NONCE_BYTES] ^= 1;
        assert!(!bob().open_mode(&damaged, "1:a", &hex(A_PUBLIC)));
        assert!(!bob().open_mode(&sealed[..20], "1:a", &hex(A_PUBLIC)));
        assert!(!bob().open_mode(&sealed, "1:a", &[0; 32]));
        // A roster box does not pass for the flag.
        let roster = alice([0; 32])
            .seal_roster_with(&[], 1, "2:b", &hex(B_PUBLIC), nonce)
            .unwrap();
        assert!(!bob().open_mode(&roster, "1:a", &hex(A_PUBLIC)));
        assert_eq!(attributes::mode_name("2:b"), "e2ee.v.2:b");
    }

    #[test]
    fn a_rosters_words_read_strictly() {
        assert_eq!(
            roster::read(r#"{"u":["2","1"],"v":9}"#),
            Some((9, vec!["2".to_owned(), "1".to_owned()]))
        );
        assert_eq!(
            roster::read(r#" { "v" : 1 , "u" : [ ] } "#),
            Some((1, vec![]))
        );
        let odd = vec!["b\"q".to_owned(), "a\\".to_owned()];
        assert_eq!(
            roster::read(&roster::write(5, &odd)),
            Some((5, vec!["a\\".to_owned(), "b\"q".to_owned()]))
        );
        for bad in [
            r#"{"v":1}"#,
            r#"{"v":1,"u":[1]}"#,
            r#"{"v":"1","u":[]}"#,
            r#"{"v":1,"u":[],"x":0}"#,
            r#"{"v":1,"u":[]} x"#,
            r#"{"v":1,"v":2,"u":[]}"#,
            "",
            "[]",
        ] {
            assert_eq!(roster::read(bad), None, "{bad}");
        }
        let many: Vec<String> = (0..65).map(|i| i.to_string()).collect();
        assert_eq!(roster::read(&roster::write(1, &many)), None);
    }

    #[test]
    fn public_keys_match_cryptokit() {
        assert_eq!(alice([0; 32]).public_key().to_vec(), hex(A_PUBLIC));
        assert_eq!(bob().public_key().to_vec(), hex(B_PUBLIC));
    }

    #[test]
    fn a_sealed_frame_key_matches_cryptokit_and_opens_both_ways() {
        let frame_key = bytes(|i| i * 3);
        let alice = alice(frame_key);
        let bob = bob();
        let sealed = alice
            .seal_with("2:b", &bob.public_key(), bytes(|i| i + 100))
            .unwrap();
        assert_eq!(
            sealed,
            hex(
                "6465666768696a6b6c6d6e6fd8755bbd0bf0f91ae06b483a5ca1fff0d50cfe8088d2daeda08588256e48a98877c875ae1d5e53fb2d72cf9e3f7e1450"
            )
        );
        assert_eq!(
            *bob.open(&sealed, "1:a", &alice.public_key(), 0).unwrap(),
            frame_key
        );
    }

    #[test]
    fn commitment_and_emoji_match_cryptokit() {
        let (a, b) = (hex(A_PUBLIC), hex(B_PUBLIC));
        assert_eq!(
            commitment(&a),
            "7t2IPaCpRRWT3Ao45YP7dw+ifbvtIJwgQE4HXmjE8Mk="
        );
        assert_eq!(emoji("c1", &[a, b]), ["🍉", "🍑", "🌙", "🎧"]);
    }

    #[test]
    fn x25519_matches_rfc_7748() {
        let alice: [u8; 32] =
            hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .try_into()
                .unwrap();
        let bob: [u8; 32] = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
            .try_into()
            .unwrap();
        let (alice, bob) = (StaticSecret::from(alice), StaticSecret::from(bob));
        let shared = alice.diffie_hellman(&PublicKey::from(&bob));
        assert_eq!(
            shared.as_bytes().to_vec(),
            hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
        );
    }

    #[test]
    fn hkdf_matches_rfc_5869() {
        // RFC 5869, A.1, the first 32 bytes of its output.
        let key = hkdf(&[0x0b; 22], &bytes::<13>(|i| i), &bytes::<10>(|i| 0xf0 + i)).unwrap();
        assert_eq!(
            key.to_vec(),
            hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf")
        );
    }

    #[test]
    fn a_frame_key_opens_only_for_its_recipient() {
        let alice = CallKeys::new("c1", "1:a").unwrap();
        let bob = CallKeys::new("c1", "2:b").unwrap();
        let eve = CallKeys::new("c1", "3:e").unwrap();
        let sealed = alice.seal("2:b", &bob.public_key()).unwrap();
        let from = alice.public_key();
        assert_eq!(
            *bob.open(&sealed, "1:a", &from, 0).unwrap(),
            *alice.frame_key()
        );
        assert_eq!(
            eve.open(&sealed, "1:a", &from, 0).err(),
            Some(CallCryptoError::BadBox)
        );
        // Bound to the index and the call: a replayed or moved box does not open.
        assert!(bob.open(&sealed, "1:a", &from, 1).is_err());
        let elsewhere = CallKeys::new("c2", "2:b").unwrap();
        assert!(elsewhere.open(&sealed, "1:a", &from, 0).is_err());
        assert_eq!(
            bob.open(&sealed[..20], "1:a", &from, 0).err(),
            Some(CallCryptoError::BadBox)
        );
    }

    #[test]
    fn rotation_moves_to_the_next_slot_with_a_new_key() {
        let mut keys = CallKeys::new("c", "1:a").unwrap();
        let first = *keys.frame_key();
        for expected in 1..=2 * PAIRWISE_SLOTS {
            keys.rotate().unwrap();
            assert_eq!(keys.key_index(), expected % PAIRWISE_SLOTS);
            assert!(keys.key_index() < 8, "the MLS group's slots stay free");
        }
        assert_ne!(*keys.frame_key(), first);
    }

    #[test]
    fn emoji_agree_on_both_sides_and_depend_on_the_keys() {
        let (a, b, c) = (vec![1; 32], vec![2; 32], vec![3; 32]);
        let mine = emoji("c", &[a.clone(), b.clone()]);
        assert_eq!(mine, emoji("c", &[b.clone(), a.clone()]));
        assert_ne!(mine, emoji("c", &[a.clone(), c]));
        assert_ne!(mine, emoji("other", &[a, b]));
        let set: std::collections::HashSet<_> = emoji::SET.iter().collect();
        assert_eq!(set.len(), 64);
    }

    #[test]
    fn a_low_order_or_malformed_peer_key_is_refused() {
        let alice = CallKeys::new("c", "1:a").unwrap();
        assert_eq!(
            alice.seal("2:b", &[0; 32]).err(),
            Some(CallCryptoError::BadKey)
        );
        assert_eq!(
            alice.seal("2:b", &[1; 31]).err(),
            Some(CallCryptoError::BadKey)
        );
    }

    #[test]
    fn a_published_box_survives_its_attribute() {
        assert_eq!(attributes::box_name("2:b"), "e2ee.b.2:b");
        let value = attributes::encode_box(3, &[1, 2, 3]);
        assert_eq!(value, "3:AQID");
        assert_eq!(attributes::decode_box(&value), Some((3, vec![1, 2, 3])));
        assert_eq!(attributes::decode_box("16:AQID"), None, "outside the ring");
        assert_eq!(attributes::decode_box("-1:AQID"), None);
        assert_eq!(attributes::decode_box("3:AQI"), None, "strict base64");
        assert_eq!(attributes::decode_box("AQID"), None);
    }
}
