// SPDX-License-Identifier: Apache-2.0
//! A link for people without Zeyt: Proton Drive's public link, with OPAQUE (RFC 9807,
//! `opaque-ke` of Meta) in place of Proton's SRP for the optional password.
//!
//! The link is a member without an account: a copy of the share key's generation is sealed for it with the **link key**,
//! made from a random secret that lives only in the URL's fragment (`…/s/<link>#<secret>`) and, when a password is set,
//! the OPAQUE `export_key` of that password as well — so neither the password nor the fragment alone opens anything.
//! The server keeps the copies and OPAQUE's password file, never the secret, the password or the link key.
//!
//! ```text
//! secret = 16 random bytes, base64url in the fragment
//! link key = HKDF(secret | export_key (64, with a password), "zeyt-drive-link-v1", 1 | share | link)
//! copy = AES-GCM(link key, aad = 1 | share | link | generation) of the generation's seed (32) | count (4) |
//!              (account (short) | account key (32))* — the account keys the sealing device pinned for everyone who
//!              wrote in the share, so the page checks device records with them instead of trusting its server
//! kept = AES-GCM(share seal key of generation g, aad = 1 | share | link | g) of secret | link key
//!              — for the members: the URL shown again, and a new generation sealed for the link when the key changes
//! OPAQUE = ristretto255, triple DH, Argon2id (its defaults, OWASP's: 19 MiB, 2 passes), the link id as the
//!              client's identifier and the server's as "zeyt-drive", context "zeyt-drive-link-v1"
//! ```

use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration, ClientRegistrationFinishParameters, CredentialResponse, Identifiers,
    RegistrationResponse,
};
use zeroize::Zeroizing;

use zeyt_keys::AccountPublic;

use crate::share::{ShareGeneration, ShareId, ShareKey};
use crate::wire::{Reader, Writer, account_id};
use crate::{DriveError, ID_BYTES, Key, Result};

const FORMAT: u8 = 1;
const KEY_LABEL: &[u8] = b"zeyt-drive-link-v1";
const SECRET_BYTES: usize = 16;
const EXPORT_BYTES: usize = 64;
/// OPAQUE's context, bound into its key exchange.
pub const CONTEXT: &[u8] = b"zeyt-drive-link-v1";
/// The server's identifier in OPAQUE.
pub const SERVER: &[u8] = b"zeyt-drive";

/// A link's id: 16 bytes of a UUID.
pub type LinkId = [u8; ID_BYTES];

/// OPAQUE's suite for link passwords. The server uses the same one (`link.rs`).
#[derive(Debug)]
pub struct Suite;

impl CipherSuite for Suite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeGroup = opaque_ke::Ristretto255;
    type KeyExchange = opaque_ke::key_exchange::tripledh::TripleDh;
    type Ksf = argon2::Argon2<'static>;
}

/// The system's source for OPAQUE, which takes rand_core 0.6 (hpke takes another): the same as [`crate::SystemRng`].
struct SystemRng;

impl opaque_ke::rand::RngCore for SystemRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        <crate::SystemRng as hpke::rand_core::RngCore>::fill_bytes(&mut crate::SystemRng, dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), opaque_ke::rand::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl opaque_ke::rand::CryptoRng for SystemRng {}

fn identifiers(link: &LinkId) -> Identifiers<'_> {
    Identifiers { client: Some(link.as_slice()), server: Some(SERVER) }
}

/// The secret of the URL's fragment.
#[derive(Clone, PartialEq, Eq)]
pub struct LinkSecret(Zeroizing<[u8; SECRET_BYTES]>);

impl std::fmt::Debug for LinkSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LinkSecret(..)")
    }
}

impl LinkSecret {
    /// A new one.
    pub fn generate() -> Result<Self> {
        Ok(Self(crate::random::<SECRET_BYTES>()?))
    }

    /// From the fragment.
    pub fn from_text(text: &str) -> Result<Self> {
        use base64::Engine as _;
        let bytes = Zeroizing::new(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text).map_err(|_| DriveError::Malformed("link secret"))?);
        let bytes: [u8; SECRET_BYTES] = bytes.as_slice().try_into().map_err(|_| DriveError::Malformed("link secret"))?;
        Ok(Self(Zeroizing::new(bytes)))
    }

    /// For the fragment.
    pub fn text(&self) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.0.as_ref())
    }

    /// The link key; `export` is OPAQUE's `export_key` when the link has a password.
    pub fn link_key(&self, export: Option<&[u8]>, share: &ShareId, link: &LinkId) -> Result<Key> {
        let mut ikm = Zeroizing::new(self.0.to_vec());
        if let Some(export) = export {
            if export.len() != EXPORT_BYTES {
                return Err(DriveError::Invalid("export key"));
            }
            ikm.extend_from_slice(export);
        }
        let info = Writer::new().u8(FORMAT).bytes(share).bytes(link).finish();
        Key::from_bytes(crate::hkdf(KEY_LABEL, &ikm, &info)?.as_ref())
    }
}

/// The first half of setting a password, on the device that makes the link: the request goes to the server.
pub struct PasswordSetup {
    state: ClientRegistration<Suite>,
    /// OPAQUE's registration request.
    pub request: Vec<u8>,
}

impl std::fmt::Debug for PasswordSetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PasswordSetup(..)")
    }
}

impl PasswordSetup {
    /// Starts with the password.
    pub fn start(password: &str) -> Result<Self> {
        if password.is_empty() || password.len() > 1024 {
            return Err(DriveError::Invalid("password"));
        }
        let start = ClientRegistration::<Suite>::start(&mut SystemRng, password.as_bytes()).map_err(|_| DriveError::Failed("opaque"))?;
        Ok(Self { request: start.message.serialize().to_vec(), state: start.state })
    }

    /// With the server's response: the password file for the server, and the export key for [`LinkSecret::link_key`].
    pub fn finish(self, password: &str, response: &[u8], link: &LinkId) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let response = RegistrationResponse::<Suite>::deserialize(response).map_err(|_| DriveError::Malformed("opaque response"))?;
        let ksf = argon2::Argon2::default();
        let params = ClientRegistrationFinishParameters::new(identifiers(link), Some(&ksf));
        let done = self.state.finish(&mut SystemRng, password.as_bytes(), response, params).map_err(|_| DriveError::Failed("opaque"))?;
        Ok((done.message.serialize().to_vec(), Zeroizing::new(done.export_key.to_vec())))
    }
}

/// The first half of opening a link with a password (the download page): the request goes to the server.
pub struct PasswordLogin {
    state: ClientLogin<Suite>,
    /// OPAQUE's credential request.
    pub request: Vec<u8>,
}

impl std::fmt::Debug for PasswordLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PasswordLogin(..)")
    }
}

impl PasswordLogin {
    /// Starts with the password.
    pub fn start(password: &str) -> Result<Self> {
        if password.is_empty() || password.len() > 1024 {
            return Err(DriveError::Invalid("password"));
        }
        let start = ClientLogin::<Suite>::start(&mut SystemRng, password.as_bytes()).map_err(|_| DriveError::Failed("opaque"))?;
        Ok(Self { request: start.message.serialize().to_vec(), state: start.state })
    }

    /// With the server's response: the finalization for the server and the export key; a wrong password fails here.
    pub fn finish(self, password: &str, response: &[u8], link: &LinkId) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let response = CredentialResponse::<Suite>::deserialize(response).map_err(|_| DriveError::Malformed("opaque response"))?;
        let ksf = argon2::Argon2::default();
        let params = ClientLoginFinishParameters::new(Some(CONTEXT), identifiers(link), Some(&ksf));
        let done = self.state.finish(password.as_bytes(), response, params).map_err(|_| DriveError::Sealed("password"))?;
        Ok((done.message.serialize().to_vec(), Zeroizing::new(done.export_key.to_vec())))
    }
}

fn copy_aad(share: &ShareId, link: &LinkId, generation: u32) -> Result<Vec<u8>> {
    if generation == 0 {
        return Err(DriveError::Invalid("generation"));
    }
    Ok(Writer::new().u8(FORMAT).bytes(share).bytes(link).u32(generation).finish())
}

const PINNED_MOST: usize = 10_000;

/// The share key's generation sealed for the link, with the account keys the sealing device pinned (its own and every
/// author's in the share): the page checks device records with them.
pub fn seal_copy(link_key: &Key, share: &ShareId, link: &LinkId, generation: u32, key: &ShareKey, pinned: &[(String, AccountPublic)]) -> Result<Vec<u8>> {
    if pinned.len() > PINNED_MOST {
        return Err(DriveError::Invalid("pinned accounts"));
    }
    let mut writer = Writer::new();
    writer.bytes(key.seed().as_bytes()).u32(pinned.len() as u32);
    for (account, public) in pinned {
        writer.short(account_id(account)?).bytes(public.as_bytes());
    }
    let plain = Zeroizing::new(writer.finish());
    crate::seal(link_key, &copy_aad(share, link, generation)?, &plain)
}

/// Opens the link's copy: the published generation (checked against it) and the pinned account keys.
pub fn open_copy(link_key: &Key, sealed: &[u8], share: &ShareId, link: &LinkId, published: &ShareGeneration) -> Result<(ShareKey, Vec<(String, AccountPublic)>)> {
    let plain = crate::open(link_key, &copy_aad(share, link, published.generation)?, sealed, "link copy")?;
    let mut reader = Reader::new(&plain, "link copy");
    let key = ShareKey::checked(reader.take(32)?, published)?;
    let count = reader.u32()? as usize;
    if count > PINNED_MOST {
        return Err(DriveError::Malformed("link copy"));
    }
    let mut pinned = Vec::with_capacity(count);
    for _ in 0..count {
        let account = String::from_utf8(reader.short()?.to_vec()).map_err(|_| DriveError::Malformed("link copy"))?;
        let public = AccountPublic::from_bytes(reader.take(32)?).map_err(|_| DriveError::Malformed("link copy"))?;
        pinned.push((account, public));
    }
    reader.end()?;
    Ok((key, pinned))
}

/// What the share keeps of a link for its members, sealed with the share's seal key of `generation`.
pub fn seal_kept(seal_key: &Key, share: &ShareId, link: &LinkId, generation: u32, secret: &LinkSecret, link_key: &Key) -> Result<Vec<u8>> {
    let plain = Zeroizing::new(Writer::new().bytes(secret.0.as_ref()).bytes(link_key.as_bytes()).finish());
    crate::seal(seal_key, &copy_aad(share, link, generation)?, &plain)
}

/// Opens what the share keeps of a link: its secret (the URL) and its key.
pub fn open_kept(seal_key: &Key, sealed: &[u8], share: &ShareId, link: &LinkId, generation: u32) -> Result<(LinkSecret, Key)> {
    let plain = crate::open(seal_key, &copy_aad(share, link, generation)?, sealed, "kept link")?;
    let mut reader = Reader::new(&plain, "kept link");
    let secret: [u8; SECRET_BYTES] = reader.take(SECRET_BYTES)?.try_into().map_err(|_| DriveError::Malformed("kept link"))?;
    let key = Key::from_bytes(reader.take(32)?)?;
    if !reader.rest().is_empty() {
        return Err(DriveError::Malformed("kept link"));
    }
    Ok((LinkSecret(Zeroizing::new(secret)), key))
}

/// For the fuzzer only: `plain` sealed as a link's copy, or what a share keeps of a link, is — under `key`, the link's
/// key or the share's seal key — for the readers behind AES-GCM in [`open_copy`] and [`open_kept`].
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_copy(key: &Key, share: &ShareId, link: &LinkId, generation: u32, plain: &[u8]) -> Result<Vec<u8>> {
    crate::seal(key, &copy_aad(share, link, generation)?, plain)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use opaque_ke::{CredentialFinalization, CredentialRequest, RegistrationRequest, RegistrationUpload, ServerLogin, ServerLoginStartParameters, ServerRegistration, ServerSetup};

    use super::*;

    /// The server's half, as the server's code does it.
    struct Server {
        setup: ServerSetup<Suite>,
        file: Option<Vec<u8>>,
    }

    impl Server {
        fn register(&self, link: &LinkId, request: &[u8]) -> Vec<u8> {
            let request = RegistrationRequest::<Suite>::deserialize(request).unwrap();
            ServerRegistration::<Suite>::start(&self.setup, request, link).unwrap().message.serialize().to_vec()
        }

        fn login(&self, link: &LinkId, request: &[u8]) -> (ServerLogin<Suite>, Vec<u8>) {
            let file = self.file.as_ref().map(|f| ServerRegistration::<Suite>::finish(RegistrationUpload::deserialize(f).unwrap()));
            let request = CredentialRequest::<Suite>::deserialize(request).unwrap();
            let params = ServerLoginStartParameters { context: Some(CONTEXT), identifiers: identifiers(link) };
            let start = ServerLogin::start(&mut SystemRng, &self.setup, file, request, link, params).unwrap();
            (start.state, start.message.serialize().to_vec())
        }
    }

    #[test]
    fn a_link_opens_with_its_fragment_and_its_password_only() {
        let (share, link) = ([3u8; 16], [4u8; 16]);
        let key = ShareKey::generate().unwrap();
        let device = crate::DeviceKeys::generate().unwrap();
        let published = key.publish(&device, &share, 2).unwrap();
        let secret = LinkSecret::generate().unwrap();
        assert_eq!(LinkSecret::from_text(&secret.text()).unwrap(), secret);
        assert_eq!(secret.text().len(), 22);

        // Without a password: the fragment alone.
        let plain = secret.link_key(None, &share, &link).unwrap();
        let anna = zeyt_keys::AccountSecret::generate().unwrap().public();
        let pinned = vec![("anna".to_owned(), anna)];
        let copy = seal_copy(&plain, &share, &link, 2, &key, &pinned).unwrap();
        let (opened, keys) = open_copy(&plain, &copy, &share, &link, &published).unwrap();
        assert_eq!((opened.public_key(), keys), (key.public_key(), pinned.clone()), "the pinned account keys come with it");
        assert!(open_copy(&plain, &copy, &share, &[5u8; 16], &published).is_err(), "another link's copy");
        assert!(open_copy(&LinkSecret::generate().unwrap().link_key(None, &share, &link).unwrap(), &copy, &share, &link, &published).is_err());

        // With a password: registered by the device, opened by the page.
        let mut server = Server { setup: ServerSetup::<Suite>::new(&mut SystemRng), file: None };
        let setup = PasswordSetup::start("весна 2027").unwrap();
        let response = server.register(&link, &setup.request);
        let (file, export) = setup.finish("весна 2027", &response, &link).unwrap();
        server.file = Some(file);
        let with = secret.link_key(Some(&export), &share, &link).unwrap();
        assert_ne!(with.as_bytes(), plain.as_bytes(), "the password changes the key");
        let copy = seal_copy(&with, &share, &link, 2, &key, &pinned).unwrap();
        assert!(open_copy(&plain, &copy, &share, &link, &published).is_err(), "the fragment alone opens nothing");

        let login = PasswordLogin::start("весна 2027").unwrap();
        let (state, response) = server.login(&link, &login.request);
        let (finalization, export) = login.finish("весна 2027", &response, &link).unwrap();
        state.finish(CredentialFinalization::deserialize(&finalization).unwrap()).unwrap();
        let opened = secret.link_key(Some(&export), &share, &link).unwrap();
        assert_eq!(open_copy(&opened, &copy, &share, &link, &published).unwrap().0.public_key(), key.public_key());

        let wrong = PasswordLogin::start("осень").unwrap();
        let (_, response) = server.login(&link, &wrong.request);
        assert!(wrong.finish("осень", &response, &link).is_err(), "a wrong password fails on the page");
        let elsewhere = PasswordLogin::start("весна 2027").unwrap();
        let (_, response) = server.login(&link, &elsewhere.request);
        assert!(elsewhere.finish("весна 2027", &response, &[5u8; 16]).is_err(), "bound to the link");

        // What the members keep: the URL and the key, for a new generation.
        let seal = key.seal_key(&share).unwrap();
        let kept = seal_kept(&seal, &share, &link, 2, &secret, &with).unwrap();
        let (again, again_key) = open_kept(&seal, &kept, &share, &link, 2).unwrap();
        assert_eq!((again, again_key.as_bytes()), (secret, with.as_bytes()));
        assert!(open_kept(&seal, &kept, &share, &link, 3).is_err());
    }
}
