// SPDX-License-Identifier: Apache-2.0
//! A new device gets its certificate from an old one, through the server's relay.
//!
//! 1. The new device makes a [`LinkOffer`]: its request (device id, MLS signature key, kind and a one-time X-Wing key)
//!    goes to the relay, and a QR shows the link's id and the request's hash.
//! 2. The old device scans the QR, fetches the request from the relay and [`approve`]s it: it checks the request
//!    against the hash, signs a certificate and seals it (with the account key, for a full device) to the request's
//!    key (HPKE with X-Wing, [`crate::xwing`]; info `zeyt-link-v2 | link id`, associated data the hash).
//! 3. The new device opens the grant ([`LinkOffer::accept`]) and checks it is its own.
//!
//! The server can swap the request, and with it the key, but then the hash in the QR differs. Without a camera, a code
//! takes the QR's place: both devices run SPAKE2 on it ([`CodeExchange`]) and the new device sends its QR sealed with the
//! key they agree on ([`CodeKey`]). The server gets one guess per exchange; the code only proves the QR is the new
//! device's, the secrets are sealed with X-Wing. Confirming a signed-in device takes 8 digits ([`link_code`]); signing in
//! after the password takes 6 ([`sign_in_code`]), each shown only after the owner approved on their device, and a
//! wrong one spends that exchange.
//!
//! ```text
//! request = 2 | device id (16) | signature key (32) | kind (u8: 1 full, 2 web) | X-Wing public key (1216)
//! QR = 2 | link id (16) | SHA-256("zeyt-link-request-v2" | 0x00 | request) | qr_secret (32) text "ZEYTLINK2-…"
//! grant = 2 | certificate (long) | 0 or 1 | account key seed (32) if 1
//! sealed = HPKE-PSK(psk: qr_secret, psk_id: "zeyt-link-v2") encapped (1120) | ciphertext
//! ```

use spake2::{Ed25519Group, Identity, Password, Spake2};
use zeroize::Zeroizing;

use crate::account::AccountSecret;
use crate::cert::{DeviceCert, DeviceCertFields, DeviceKind};
use crate::wire::{Reader, Writer};
use crate::xwing::{self, KeyPair};
use crate::{DEVICE_ID_BYTES, KeyError, PUBLIC_KEY_BYTES, Result, base32};

const FORMAT: u8 = 2;
const LINK_ID_BYTES: usize = 16;
const HASH_BYTES: usize = 32;
const QR_SECRET_BYTES: usize = 32;
const QR_PREFIX: &str = "ZEYTLINK2-";
const REQUEST_LABEL: &[u8] = b"zeyt-link-request-v2\0";
const HPKE_INFO: &[u8] = b"zeyt-link-v2";
/// The lengths a code may have: [`sign_in_code`] and [`link_code`].
const CODE_DIGITS: [usize; 2] = [6, 8];
const CODE_INFO: &[u8] = b"zeyt-link-code-v1";
const CODE_AAD: &[u8] = b"zeyt-link-code-qr-v1";

/// What a new device asks to be certified as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkRequest {
    /// The device's id.
    pub device_id: [u8; DEVICE_ID_BYTES],
    /// Its MLS signature key.
    pub signature_key: [u8; PUBLIC_KEY_BYTES],
    /// A full device gets the account key, a browser does not. Agents are not linked: their owner certifies them.
    pub kind: DeviceKind,
}

impl LinkRequest {
    /// Its bytes for the relay, with the key the grant is sealed to.
    fn to_bytes(&self, key: &[u8; xwing::PUBLIC_BYTES]) -> Result<Vec<u8>> {
        let kind = match self.kind {
            DeviceKind::Full => 1,
            DeviceKind::Web => 2,
            DeviceKind::Agent(_) => return Err(KeyError::Invalid("linked device kind")),
        };
        Ok(Writer::new()
            .u8(FORMAT)
            .bytes(&self.device_id)
            .bytes(&self.signature_key)
            .u8(kind)
            .bytes(key)
            .finish())
    }

    /// Reads a request from the relay.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        Ok(Self::parse_with_key(bytes)?.0)
    }

    /// For the fuzzer: a request read and written again, to check it has one spelling.
    #[cfg(any(test, feature = "fuzzing"))]
    #[doc(hidden)]
    pub fn respelled(bytes: &[u8]) -> Result<Vec<u8>> {
        let (request, key) = Self::parse_with_key(bytes)?;
        request.to_bytes(&key)
    }

    /// A request and the key its grant is sealed to.
    fn parse_with_key(bytes: &[u8]) -> Result<(Self, Box<[u8; xwing::PUBLIC_BYTES]>)> {
        const WHAT: &str = "link request";
        let mut reader = Reader::new(bytes, WHAT);
        if reader.u8()? != FORMAT {
            return Err(KeyError::Malformed(WHAT));
        }
        let device_id = reader.array()?;
        let signature_key = reader.array()?;
        let kind = match reader.u8()? {
            1 => DeviceKind::Full,
            2 => DeviceKind::Web,
            _ => return Err(KeyError::Malformed(WHAT)),
        };
        let key: Box<[u8; xwing::PUBLIC_BYTES]> = reader
            .take(xwing::PUBLIC_BYTES)?
            .to_vec()
            .into_boxed_slice()
            .try_into()
            .map_err(|_| KeyError::Malformed(WHAT))?;
        reader.end()?;
        Ok((
            Self {
                device_id,
                signature_key,
                kind,
            },
            key,
        ))
    }

    fn hash(bytes: &[u8]) -> [u8; HASH_BYTES] {
        crate::sha256(&[REQUEST_LABEL, bytes])
    }
}

/// What the new device's QR code carries. `secret` never touches the relay in the clear (only the QR camera or the
/// SPAKE2-encrypted QR channel), so the relay cannot forge a grant with an attacker-chosen account key.
#[derive(Clone, PartialEq, Eq)]
pub struct LinkQr {
    link_id: [u8; LINK_ID_BYTES],
    request_hash: [u8; HASH_BYTES],
    secret: Zeroizing<[u8; QR_SECRET_BYTES]>,
}

impl std::fmt::Debug for LinkQr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkQr")
            .field("link_id", &self.link_id)
            .field("request_hash", &self.request_hash)
            .finish_non_exhaustive()
    }
}

impl LinkQr {
    /// The link's id, which the relay keys the request and the grant by.
    pub fn link_id(&self) -> &[u8; LINK_ID_BYTES] {
        &self.link_id
    }

    /// Its bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        Writer::with_capacity(1 + LINK_ID_BYTES + HASH_BYTES + QR_SECRET_BYTES)
            .u8(FORMAT)
            .bytes(&self.link_id)
            .bytes(&self.request_hash)
            .bytes(self.secret.as_ref())
            .finish()
    }

    /// Reads the bytes of a QR.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        const WHAT: &str = "link QR";
        let mut reader = Reader::new(bytes, WHAT);
        if reader.u8()? != FORMAT {
            return Err(KeyError::Malformed(WHAT));
        }
        let qr = Self {
            link_id: reader.array()?,
            request_hash: reader.array()?,
            secret: Zeroizing::new(reader.array()?),
        };
        reader.end()?;
        Ok(qr)
    }

    /// The text to put in the QR code: upper case and digits, which QR's alphanumeric mode packs tightly.
    pub fn to_text(&self) -> String {
        let raw = Zeroizing::new(self.to_bytes());
        format!("{QR_PREFIX}{}", base32::encode(&raw))
    }

    /// Reads a scanned QR text; anything else is [`KeyError::Malformed`], so a camera that read another QR fails here.
    pub fn parse_text(text: &str) -> Result<Self> {
        let body = text
            .strip_prefix(QR_PREFIX)
            .ok_or(KeyError::Malformed("link QR"))?;
        let raw = Zeroizing::new(base32::decode(body).ok_or(KeyError::Malformed("link QR"))?);
        Self::parse(&raw)
    }
}

/// The new device's side of a link: it lives until the grant arrives or the link expires.
pub struct LinkOffer {
    qr: LinkQr,
    request: LinkRequest,
    request_bytes: Vec<u8>,
    key: KeyPair,
}

impl std::fmt::Debug for LinkOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkOffer")
            .field("qr", &self.qr)
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

impl LinkOffer {
    /// A new offer for `request` with a fresh link id and X-Wing key.
    pub fn new(request: LinkRequest) -> Result<Self> {
        let key = KeyPair::generate()?;
        let request_bytes = request.to_bytes(key.public())?;
        let qr = LinkQr {
            link_id: *crate::random::<LINK_ID_BYTES>()?,
            request_hash: LinkRequest::hash(&request_bytes),
            secret: crate::random::<QR_SECRET_BYTES>()?,
        };
        Ok(Self {
            qr,
            request,
            request_bytes,
            key,
        })
    }

    /// What to show as a QR code (or seal with a [`CodeKey`]).
    pub fn qr(&self) -> &LinkQr {
        &self.qr
    }

    /// What to put on the relay for the old device.
    pub fn request_bytes(&self) -> &[u8] {
        &self.request_bytes
    }

    /// Opens the grant the old device sealed and checks it certifies this very device for `account_id`, the account
    /// this device signed in to.
    pub fn accept(&self, sealed: &[u8], account_id: &str) -> Result<Linked> {
        if sealed.len() < xwing::ENCAPPED_BYTES {
            return Err(KeyError::Malformed("link grant"));
        }
        let (encapped, ciphertext) = sealed.split_at(xwing::ENCAPPED_BYTES);
        let plain = self.key.open_psk(
            encapped,
            &info(&self.qr.link_id),
            &self.qr.request_hash,
            ciphertext,
            self.qr.secret.as_ref(),
            HPKE_INFO,
        )?;
        const WHAT: &str = "link grant";
        let mut reader = Reader::new(&plain, WHAT);
        if reader.u8()? != FORMAT {
            return Err(KeyError::Malformed(WHAT));
        }
        let cert = DeviceCert::parse(reader.long()?)?;
        let seed = match reader.u8()? {
            0 => None,
            1 => Some(Zeroizing::new(reader.array::<32>()?)),
            _ => return Err(KeyError::Malformed(WHAT)),
        };
        reader.end()?;
        let fields = cert.fields();
        if fields.account_id != account_id {
            return Err(KeyError::Mismatch("account"));
        }
        if fields.device_id != self.request.device_id
            || fields.signature_key != self.request.signature_key
            || fields.kind != self.request.kind
        {
            return Err(KeyError::Mismatch("device"));
        }
        let account = match (seed, self.request.kind.holds_account_key()) {
            (Some(seed), true) => {
                let account = AccountSecret::from_seed(seed.as_ref())?;
                if account.public() != *cert.account_key() {
                    return Err(KeyError::Mismatch("account key"));
                }
                Some(account)
            }
            (None, false) => None,
            _ => return Err(KeyError::Mismatch("account key")),
        };
        Ok(Linked { cert, account })
    }
}

/// What a linked device receives.
#[derive(Debug)]
pub struct Linked {
    /// Its certificate.
    pub cert: DeviceCert,
    /// The account key, for a full device.
    pub account: Option<AccountSecret>,
}

/// The old device's side: checks the request against the QR, certifies it and seals the grant to the QR's key.
pub fn approve(
    qr: &LinkQr,
    request: &[u8],
    account: &AccountSecret,
    account_id: &str,
    account_key_version: u32,
    now: u64,
) -> Result<Vec<u8>> {
    if !crate::same(&LinkRequest::hash(request), &qr.request_hash) {
        return Err(KeyError::Mismatch("link request"));
    }
    let (request, key) = LinkRequest::parse_with_key(request)?;
    let cert = DeviceCert::issue(
        account,
        DeviceCertFields {
            account_id: account_id.to_owned(),
            account_key_version,
            device_id: request.device_id,
            signature_key: request.signature_key,
            kind: request.kind,
            created_at: now,
        },
    )?;
    let mut writer = Writer::new();
    writer.u8(FORMAT).long(cert.to_bytes());
    if request.kind.holds_account_key() {
        writer.u8(1).bytes(account.seed());
    } else {
        writer.u8(0);
    }
    let plain = Zeroizing::new(writer.finish());
    let (mut sealed, ciphertext) = xwing::seal_psk(
        &key,
        &info(&qr.link_id),
        &qr.request_hash,
        &plain,
        qr.secret.as_ref(),
        HPKE_INFO,
    )?;
    sealed.extend_from_slice(&ciphertext);
    Ok(sealed)
}

fn info(link_id: &[u8; LINK_ID_BYTES]) -> Vec<u8> {
    [HPKE_INFO, link_id].concat()
}

/// A fresh 8-digit code for the old device to show when it confirms a signed-in device, every value equally likely.
pub fn link_code() -> Result<String> {
    digits(8)
}

/// A fresh 6-digit code for the approving device to show when a new device signs in after the password (accounts), every value equally likely.
pub fn sign_in_code() -> Result<String> {
    digits(6)
}

fn digits(count: u32) -> Result<String> {
    let span = 10u32.pow(count);
    let limit = span * (u32::MAX / span);
    loop {
        let value = u32::from_be_bytes(*crate::random::<4>()?);
        if value < limit {
            return Ok(format!("{:0width$}", value % span, width = count as usize));
        }
    }
}

/// Which device runs this side of the code exchange; the two sides must differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeSide {
    /// The old device, which shows the code.
    Approver,
    /// The new device, where the code is typed.
    NewDevice,
}

/// One side of SPAKE2 over the code (6 or 8 digits), bound to the relay's session id.
#[derive(Debug)]
pub struct CodeExchange {
    state: Spake2<Ed25519Group>,
    session_id: Vec<u8>,
}

impl CodeExchange {
    /// Starts the exchange; the returned message goes to the other device through the relay.
    pub fn start(code: &str, session_id: &[u8], side: CodeSide) -> Result<(Self, Vec<u8>)> {
        let digits: Zeroizing<String> = Zeroizing::new(
            code.chars()
                .filter(|c| !c.is_whitespace() && *c != '-')
                .collect(),
        );
        if !CODE_DIGITS.contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(KeyError::Invalid("link code"));
        }
        if session_id.is_empty() || session_id.len() > 64 {
            return Err(KeyError::Invalid("link session"));
        }
        let password = Password::new(digits.as_bytes());
        let approver = Identity::new(&[b"zeyt-link-approver\0", session_id].concat());
        let new_device = Identity::new(&[b"zeyt-link-new-device\0", session_id].concat());
        let (state, message) = match side {
            CodeSide::Approver => {
                Spake2::<Ed25519Group>::start_a(&password, &approver, &new_device)
            }
            CodeSide::NewDevice => {
                Spake2::<Ed25519Group>::start_b(&password, &approver, &new_device)
            }
        };
        Ok((
            Self {
                state,
                session_id: session_id.to_vec(),
            },
            message,
        ))
    }

    /// Finishes with the other side's message. A wrong code still gives a key; it shows when [`CodeKey::open_qr`]
    /// fails, which the relay counts as a wrong guess.
    pub fn finish(self, peer: &[u8]) -> Result<CodeKey> {
        let shared = Zeroizing::new(
            self.state
                .finish(peer)
                .map_err(|_| KeyError::Malformed("link code message"))?,
        );
        Ok(CodeKey(crate::hkdf(&self.session_id, &shared, CODE_INFO)?))
    }
}

/// The key both devices agree on when the code matches.
pub struct CodeKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for CodeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CodeKey(..)")
    }
}

impl CodeKey {
    /// The new device seals its QR for the old one.
    pub fn seal_qr(&self, qr: &LinkQr) -> Result<Vec<u8>> {
        let raw = Zeroizing::new(qr.to_bytes());
        crate::seal_aead(&self.0, CODE_AAD, &raw)
    }

    /// The old device opens it: [`KeyError::BadCode`] if the codes differed or the bytes were changed.
    pub fn open_qr(&self, sealed: &[u8]) -> Result<LinkQr> {
        LinkQr::parse(&crate::open_aead(&self.0, CODE_AAD, sealed)?)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn account(seed: u8) -> AccountSecret {
        AccountSecret::from_seed(&[seed; 32]).unwrap()
    }

    /// An offer of fixed values: [`LinkOffer::new`] takes its key, id and secret from the random source.
    fn offer(kind: DeviceKind) -> LinkOffer {
        let request = LinkRequest {
            device_id: [1; 16],
            signature_key: [2; 32],
            kind,
        };
        let key = KeyPair::derive(&[3; 32]).unwrap();
        let request_bytes = request.to_bytes(key.public()).unwrap();
        let qr = LinkQr {
            link_id: [4; 16],
            request_hash: LinkRequest::hash(&request_bytes),
            secret: Zeroizing::new([5; 32]),
        };
        LinkOffer {
            qr,
            request,
            request_bytes,
            key,
        }
    }

    /// A grant as an old device of its own making seals one: whatever certificate and seed, sealed as [`approve`]
    /// seals, so that it opens.
    fn grant(offer: &LinkOffer, cert: &DeviceCert, seed: Option<&[u8; 32]>) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.u8(FORMAT).long(cert.to_bytes());
        match seed {
            Some(seed) => writer.u8(1).bytes(seed),
            None => writer.u8(0),
        };
        let (mut sealed, ciphertext) = xwing::seal_psk(
            offer.key.public(),
            &info(&offer.qr.link_id),
            &offer.qr.request_hash,
            &writer.finish(),
            offer.qr.secret.as_ref(),
            HPKE_INFO,
        )
        .unwrap();
        sealed.extend_from_slice(&ciphertext);
        sealed
    }

    fn cert(account: &AccountSecret, request: &LinkRequest) -> DeviceCert {
        DeviceCert::issue(
            account,
            DeviceCertFields {
                account_id: "alice".to_owned(),
                account_key_version: 1,
                device_id: request.device_id,
                signature_key: request.signature_key,
                kind: request.kind,
                created_at: 100,
            },
        )
        .unwrap()
    }

    /// The old device holds the QR's secret, so what it seals opens: the new device still takes a certificate only
    /// of itself.
    #[test]
    fn a_grant_for_another_device_is_refused() {
        let alice = account(0x11);
        let offer = offer(DeviceKind::Full);
        let own = offer.request.clone();
        // The helper seals what `accept` takes.
        let linked = offer
            .accept(&grant(&offer, &cert(&alice, &own), Some(alice.seed())), "alice")
            .unwrap();
        assert_eq!(linked.account.map(|account| account.public()), Some(alice.public()));
        for other in [
            LinkRequest {
                device_id: [9; 16],
                ..own.clone()
            },
            LinkRequest {
                signature_key: [9; 32],
                ..own.clone()
            },
            LinkRequest {
                kind: DeviceKind::Web,
                ..own.clone()
            },
        ] {
            let sealed = grant(&offer, &cert(&alice, &other), Some(alice.seed()));
            assert_eq!(
                offer.accept(&sealed, "alice").unwrap_err(),
                KeyError::Mismatch("device")
            );
        }
    }

    /// A full device gets the account key its certificate is signed with and no other; a browser gets none.
    #[test]
    fn a_grant_with_the_wrong_account_key_is_refused() {
        let (alice, mallory) = (account(0x11), account(0x33));
        let full = offer(DeviceKind::Full);
        let cert_full = cert(&alice, &full.request);
        for seed in [Some(mallory.seed()), None] {
            assert_eq!(
                full.accept(&grant(&full, &cert_full, seed), "alice")
                    .unwrap_err(),
                KeyError::Mismatch("account key")
            );
        }
        let web = offer(DeviceKind::Web);
        let cert_web = cert(&alice, &web.request);
        assert!(
            web.accept(&grant(&web, &cert_web, None), "alice")
                .unwrap()
                .account
                .is_none()
        );
        assert_eq!(
            web.accept(&grant(&web, &cert_web, Some(alice.seed())), "alice")
                .unwrap_err(),
            KeyError::Mismatch("account key")
        );
    }

    /// A grant sealed by today's build for the offer above (a full device of "alice", account key version 3, at
    /// 100), and the offer's QR: both must keep reading as they do.
    const GRANT: &str = "b029816273776adacadd8f16c5aea8b24373fef71329329275f97a837edfd4873815de5be2598c47ba043d6e4611d35f\
        0f264c09742b3d47f129fea4007cf687cb94cbef54c13795dcbbc7232052cda1165e0c53e5a6a24d24ea2d9d562b21de\
        a977e5a42a6cd77a35833783a9d795fdea55a417986897fccbe474c84310a2f9f5b1ef066454e7315b487a77ea7263ea\
        3a5d878852456d753a0926a39111e469531b142190a6a680780d44ccbc3589891763b87ebe888a62274a8fa74100845e\
        40bfb7025c7befed990e1d738e998ac8801c6c798e9c47a12d602768cc2243fe1ae08b144b1a4786dcaebe1e3b68e355\
        dc1ab037cbcf027947f6999c1089f778b2580a5cb8f2e902378f4938075660d543d57bb5ea9dba3b5501ad83eee78468\
        5a3af300139b321d73bbfbeb5d71543d9c2768e1f9e35741a8a018b847558b7b3f0f2058a47f097f5f066eb86494eaa7\
        95079bdf2ce739b3a9d91741d334340b71a12acf86af152bbb220ba72f615ed1530618cffcd6d5ad90d45b26126dbc1a\
        fb81d7893f7f348770804729061ee2b421425806b1364030d6ced717731be87d8cc3af5396f3988a953f112bfad3d427\
        1b973308a62695f0947fdd9c032a116f0ea5ca3e52cf568fa77448d55b50e463d22d994ad9bbc50caf3da891b398cba0\
        d38d0c902a0ddc9caadaaa8799abcd379648c9e7fd414c0c92f29eee7c28646af619156730413baf315612b75b41c868\
        c09ff6813c5f5dc5e24e594d3c24088d6d2fa30892ed3142381e8bdcbda36420419ed75229c028c7ad83bc7839dfd2d4\
        062e7ab0d163853c820eee3ab0a7fec3a323a9a5e7e37b3bdbe5e53b8ba1934b696703721a8fd81562895046cfeb30bb\
        5c547f1b89f75daea968d5db16630d79fcb1f4863f46087b41fe60cb7908adee5484f85f6f49ecb889ea71781374146a\
        3ad4f5344998a4d77fe796438f5cf61b48c0a51b68acac0105ad3ea1a164b885e42857b98c00f455e94f02ed27a191bc\
        d8daa0b4d888ef3bb33d40cb6909202e8bdeae4776bcb319dff29b0946fe8254b77265e3971894481b4d4381b8effadb\
        9c0dc91a1b137bb8982bce69ed23c0f1bae8a19777e13eb7f5cab61362d148a381c87b1c8aed1aac5db5e5d5475fdcc1\
        441c5a8cc3e3a7bd13143e8a1385ad368245a905ba52479832f9f50a8b811215fe306cfc3564b32a91140563fba4d70e\
        6c46b869c10c6cf6b7275a3fa576d9ba76659e8ab4252979e87a894b06089797deb0e5f9b053df71acb1a9f89785384a\
        508337ca534e98a0177703e5c38bd771ed8fc545e7e05a1b9927c662eac332496c382a36b15d58d402f3cb87c583ced4\
        6cde70700232665fb9902a5003736877ab2b141dcd5ec96d453117a77ca5061aa057190c7260a3273abd1ac5e066c0f1\
        3d794b2714dd7e7e3dfb8f87a18d2401bb9efab99661bf853f1cffb4f6a40a1029fbee0cd66e97f46712a3121dbbc2f5\
        4ddd742215b766d373c82b03d674247cdaa23ba232675aa2c8cf1ba946b393996588ee7e0bc9b29e02ea023911d7b2f9\
        ca137099445d0e5ba6fc68198b2b4d76807bfe9e58c1ebc2e00aceced2ba10818ee928f3e76fce98244615f7ff4c41c7\
        3d63d36083e6c4eabfd35e5ed753cede8d27eacc26693f062983c65d917c8eee3f0dd7300e10a03f57c01fea7f78916c\
        ec6a9cd9994b3b667fd514fcec532b6c860a061a40c1ed812f294c6b0e727fd85ce92114b85ad3296eaf4cc58ccfa16f\
        c337533fcacdbe858e53c278718490030e5a83bc25aab24af39cf2c16d47bdb46e89c73f9ce06ba9566dc03889607d99\
        5d35665f9495eedfe68a332d7f3318b82a6d8bdd922866497ad2e9a2a79f4c3d09ae32e33c0718a788";
    const QR_TEXT: &str = "ZEYTLINK2-AJCAJBAEASCAJBAEASCAJBAEASCMAHT5XKSDF6XQ4GS3L7WMFL3DYAP4K7VFZMKKQ8XMCCVCDAZMZ6JFAWCSLB\
        JFAWCSLBJFAWCSLBJFAWCSLBJFAWCSLBJFAWCSLBJFAW";

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn the_vectors_stay_as_they_are() {
        let alice = account(0x11);
        let offer = offer(DeviceKind::Full);
        // The request's bytes are in it, by their hash.
        assert_eq!(offer.qr().to_text(), QR_TEXT);
        assert_eq!(&LinkQr::parse_text(QR_TEXT).unwrap(), offer.qr());
        let linked = offer.accept(&unhex(GRANT), "alice").unwrap();
        assert_eq!(linked.account.unwrap().seed(), alice.seed());
        linked.cert.check("alice", &alice.public()).unwrap();
        let fields = linked.cert.fields();
        assert_eq!(fields.device_id, [1; 16]);
        assert_eq!(fields.signature_key, [2; 32]);
        assert_eq!(fields.kind, DeviceKind::Full);
        assert_eq!((fields.account_key_version, fields.created_at), (3, 100));
        // What `approve` seals today opens the same way.
        let sealed = approve(offer.qr(), offer.request_bytes(), &alice, "alice", 3, 100).unwrap();
        assert_eq!(sealed.len(), unhex(GRANT).len());
        assert_eq!(offer.accept(&sealed, "alice").unwrap().cert, linked.cert);
    }
}
