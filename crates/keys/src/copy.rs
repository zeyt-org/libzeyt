// SPDX-License-Identifier: Apache-2.0
//! The copy of an account's content keys that the account key opens, and so the recovery code does.
//!
//! Each account has one X-Wing key for it, derived from its account key. Whoever makes a version of a group's content
//! ring seals it to the copy key of every account of the group, with HPKE (RFC 9180, base mode: X-Wing, HKDF-SHA256,
//! AES-256-GCM; [`crate::xwing`]): nothing has to be typed for a new key to be kept, and a recording of today's copies
//! stays closed to a quantum computer. The copy key is public, so sealing
//! proves nothing about who sealed: the device that keeps a version signs it, and a key nobody vouches for is refused.
//!
//! ```text
//! seed = HKDF-SHA256(salt: none, ikm: account key seed,
//!           info: "zeyt-key-copy-v2" | 0x00 | account id (short) | account key version (u32)) 32 bytes
//! pair = DeriveKeyPair(seed), X-Wing RFC 9180 §7.1.3
//! address = 2 (format) | account id (short) | account key version (u32) | account key (32) | copy key (1216)
//!         | signature (64) the account key's, label "zeyt-key-copy-address-v2", over all before it
//! bound = "zeyt-key-copy-v2" | 0x00 | 2 (format) | account id (short) | SHA-256(copy key) | group id (long)
//!         | ring version (u32) | created at epoch (u64)
//! copy = 2 (format) | ring version (u32) | created at epoch (u64) | HPKE encapsulated key (1120)
//!         | HPKE(info: "zeyt-key-copy-v2", AAD: bound; signature (64) | certificate (long) | key (32))
//! signed = bound | SHA-256(key) Ed25519, the device's MLS signature key
//! ```

use ring::signature::{ED25519, UnparsedPublicKey};
use zeroize::Zeroizing;

use crate::account::{AccountPublic, AccountSecret};
use crate::cert::DeviceCert;
use crate::wire::{self, Reader, Writer};
use crate::xwing::{self, KeyPair};
use crate::{KeyError, PUBLIC_KEY_BYTES, Result, SIGNATURE_BYTES};

const FORMAT: u8 = 2;
/// The greatest number a later format may take ([`is_later`]).
const LAST_FORMAT: u8 = 15;
const LABEL: &[u8] = b"zeyt-key-copy-v2";
const ADDRESS_LABEL: &str = "zeyt-key-copy-address-v2";
pub(crate) use xwing::ENCAPPED_BYTES;
/// The length of a copy key (an X-Wing public key).
pub const COPY_KEY_BYTES: usize = xwing::PUBLIC_BYTES;
/// The length of a content key.
pub const CONTENT_KEY_BYTES: usize = 32;
/// The longest group id, as MLS groups of Zeyt have them.
pub const GROUP_ID_MOST: usize = 64;

/// The private half of an account's copy key: it opens the copies sealed to the account.
pub struct CopySecret {
    account_id: String,
    seed: Zeroizing<[u8; 32]>,
    pair: KeyPair,
}

impl std::fmt::Debug for CopySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CopySecret")
            .field("account_id", &self.account_id)
            .finish_non_exhaustive()
    }
}

impl CopySecret {
    /// The copy key of `account_id` while its account key is `account`, at `account_key_version`.
    pub fn of(account: &AccountSecret, account_id: &str, account_key_version: u32) -> Result<Self> {
        let info = Writer::new()
            .bytes(LABEL)
            .u8(0)
            .short(wire::account_id(account_id)?)
            .u32(account_key_version)
            .finish();
        let seed = crate::hkdf(&[], account.seed(), &info)?;
        Self::from_seed(account_id, seed)
    }

    fn from_seed(account_id: &str, seed: Zeroizing<[u8; 32]>) -> Result<Self> {
        Ok(Self {
            account_id: account_id.to_owned(),
            pair: KeyPair::derive(&seed)?,
            seed,
        })
    }

    /// The account whose copies it opens.
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// The public half, which others seal to.
    pub(crate) fn public(&self) -> &[u8; COPY_KEY_BYTES] {
        self.pair.public()
    }

    /// The seed the pair is derived from: what an archive record of a past copy key keeps.
    pub(crate) fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        self.seed.clone()
    }

    pub(crate) fn from_bytes(account_id: &str, bytes: &[u8]) -> Result<Self> {
        wire::account_id(account_id)?;
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| KeyError::Invalid("copy key"))?;
        Self::from_seed(account_id, Zeroizing::new(seed))
    }

    pub(crate) fn decrypt(
        &self,
        label: &[u8],
        bound: &[u8],
        encapped: &[u8],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.pair.open(encapped, label, bound, sealed)
    }

    /// Opens a copy the server gave as a version of `group_id`'s ring, and checks the device that signed it: its
    /// signature and its certificate. Whether that device's account may vouch for the group's keys is the caller's
    /// question: the group's roster knows ([`OpenedCopy::cert`]).
    pub fn open(&self, group_id: &[u8], copy: &[u8]) -> Result<OpenedCopy> {
        const WHAT: &str = "key copy";
        let mut reader = Reader::new(copy, WHAT);
        if reader.u8()? != FORMAT {
            return Err(KeyError::Malformed(WHAT));
        }
        let place = CopyPlace {
            group_id,
            ring_version: reader.u32()?,
            created_epoch: reader.u64()?,
        };
        let encapped = reader.take(ENCAPPED_BYTES)?;
        let bound = place.bound(&self.account_id, self.public())?;
        let plain = self.decrypt(LABEL, &bound, encapped, reader.rest())?;
        let mut reader = Reader::new(&plain, WHAT);
        let signature = reader.array::<SIGNATURE_BYTES>()?;
        let cert = DeviceCert::parse(reader.long()?)?;
        let key = Zeroizing::new(reader.array::<CONTENT_KEY_BYTES>()?);
        reader.end()?;
        verify(&cert, &signed(&bound, &key), &signature)?;
        Ok(OpenedCopy {
            ring_version: place.ring_version,
            created_epoch: place.created_epoch,
            key,
            cert,
        })
    }
}

/// Whether a copy is of a format after this build's: a later build wrote it, and it is not damaged. What it holds is not
/// known here, which is another thing than its not being there.
///
/// Formats are numbered one after another, and none goes past [`LAST_FORMAT`]: any other first byte is damage, which
/// must not pass for a later build's copy, for the app then waits for an update that would not help.
pub fn is_later(copy: &[u8]) -> bool {
    copy.first()
        .is_some_and(|format| (FORMAT + 1..=LAST_FORMAT).contains(format))
}

/// Where others seal an account's copies: its copy key, signed by its account key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyAddress {
    account_id: String,
    account_key_version: u32,
    account_key: AccountPublic,
    copy_key: Box<[u8; COPY_KEY_BYTES]>,
    bytes: Vec<u8>,
}

impl CopyAddress {
    /// The address of `account_id` while its account key is `account`, at `account_key_version`, for `accounts` to
    /// publish.
    pub fn issue(
        account: &AccountSecret,
        account_id: &str,
        account_key_version: u32,
    ) -> Result<Self> {
        let copy_key =
            Box::new(*CopySecret::of(account, account_id, account_key_version)?.public());
        let account_key = account.public();
        let mut bytes = Writer::new()
            .u8(FORMAT)
            .short(wire::account_id(account_id)?)
            .u32(account_key_version)
            .bytes(account_key.as_bytes())
            .bytes(copy_key.as_slice())
            .finish();
        let signature = account.sign(ADDRESS_LABEL, &bytes);
        bytes.extend_from_slice(&signature);
        Ok(Self {
            account_id: account_id.to_owned(),
            account_key_version,
            account_key,
            copy_key,
            bytes,
        })
    }

    /// Reads an address and checks its signature by the account key it names. Whether that key is the person's is
    /// the caller's question: the group's roster pins it.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        const WHAT: &str = "key copy address";
        let mut reader = Reader::new(bytes, WHAT);
        if reader.u8()? != FORMAT {
            return Err(KeyError::Malformed(WHAT));
        }
        let account_id = wire::read_account_id(&mut reader)?;
        let account_key_version = reader.u32()?;
        let account_key = AccountPublic::from_bytes(&reader.array::<PUBLIC_KEY_BYTES>()?)?;
        let copy_key: Box<[u8; COPY_KEY_BYTES]> = reader
            .take(COPY_KEY_BYTES)?
            .to_vec()
            .into_boxed_slice()
            .try_into()
            .map_err(|_| KeyError::Malformed(WHAT))?;
        let body = bytes.len() - reader.rest().len();
        let signature = reader.array::<SIGNATURE_BYTES>()?;
        reader.end()?;
        account_key.verify(ADDRESS_LABEL, &bytes[..body], &signature)?;
        // A key nothing can be sealed to is not an address, whoever signed it: sealing to it fails for whoever keeps a
        // copy for this account, and one such copy fails a group's whole new version of its ring.
        xwing::check_public(&copy_key)?;
        Ok(Self {
            account_id,
            account_key_version,
            account_key,
            copy_key,
            bytes: bytes.to_vec(),
        })
    }

    /// Its bytes.
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The account.
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// The version of the account key.
    pub fn account_key_version(&self) -> u32 {
        self.account_key_version
    }

    /// The account key that signed it.
    pub fn account_key(&self) -> &AccountPublic {
        &self.account_key
    }

    /// The copy key others seal to.
    pub fn copy_key(&self) -> &[u8; COPY_KEY_BYTES] {
        &self.copy_key
    }

    /// Seals a version of a ring to this account. `sign` is the device's MLS signature key over the bytes it is
    /// given; `cert` is that device's certificate. A signature that the certificate's key does not verify is refused
    /// here, before anything leaves the device.
    pub fn seal(
        &self,
        place: &CopyPlace<'_>,
        key: &[u8; CONTENT_KEY_BYTES],
        cert: &DeviceCert,
        sign: impl FnOnce(&[u8]) -> Result<[u8; SIGNATURE_BYTES]>,
    ) -> Result<Vec<u8>> {
        let bound = place.bound(&self.account_id, &self.copy_key)?;
        let message = signed(&bound, key);
        let signature = sign(&message)?;
        verify(cert, &message, &signature)?;
        let plain = Zeroizing::new(
            Writer::new()
                .bytes(&signature)
                .long(cert.to_bytes())
                .bytes(key)
                .finish(),
        );
        self.assemble(place, &bound, &plain)
    }

    /// For tests and the fuzzer: a copy whose inside is `plain` as it is — what anyone who knows the address, the
    /// server first of all, can send in place of `signature | certificate | key`.
    #[cfg(any(test, feature = "fuzzing"))]
    #[doc(hidden)]
    pub fn seal_raw(&self, place: &CopyPlace<'_>, plain: &[u8]) -> Result<Vec<u8>> {
        let bound = place.bound(&self.account_id, &self.copy_key)?;
        self.assemble(place, &bound, plain)
    }

    fn assemble(&self, place: &CopyPlace<'_>, bound: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
        let (encapped, ciphertext) = self.encrypt(LABEL, bound, plain)?;
        Ok(Writer::new()
            .u8(FORMAT)
            .u32(place.ring_version)
            .u64(place.created_epoch)
            .bytes(&encapped)
            .bytes(&ciphertext)
            .finish())
    }

    pub(crate) fn encrypt(
        &self,
        label: &[u8],
        bound: &[u8],
        plain: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        xwing::seal(&self.copy_key, label, bound, plain)
    }
}

/// Which key a copy keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyPlace<'a> {
    /// The MLS group.
    pub group_id: &'a [u8],
    /// The version of its ring.
    pub ring_version: u32,
    /// The epoch the version was made for.
    pub created_epoch: u64,
}

impl CopyPlace<'_> {
    /// What the signature and the ciphertext are bound to.
    fn bound(&self, account_id: &str, copy_key: &[u8; COPY_KEY_BYTES]) -> Result<Vec<u8>> {
        if self.group_id.is_empty() || self.group_id.len() > GROUP_ID_MOST {
            return Err(KeyError::Invalid("group id"));
        }
        if self.ring_version == 0 {
            return Err(KeyError::Invalid("ring version"));
        }
        Ok(Writer::new()
            .bytes(LABEL)
            .u8(0)
            .u8(FORMAT)
            .short(wire::account_id(account_id)?)
            .bytes(&crate::sha256(&[copy_key]))
            .long(self.group_id)
            .u32(self.ring_version)
            .u64(self.created_epoch)
            .finish())
    }
}

/// What a copy says in the clear: the version of the ring and the epoch it was made for. For the server, which cannot
/// open the copy: it checks that it stores what was announced. Nothing vouches for them until the copy is opened.
pub fn header(copy: &[u8]) -> Result<(u32, u64)> {
    const WHAT: &str = "key copy";
    let mut reader = Reader::new(copy, WHAT);
    if reader.u8()? != FORMAT {
        return Err(KeyError::Malformed(WHAT));
    }
    let header = (reader.u32()?, reader.u64()?);
    if header.0 == 0 {
        return Err(KeyError::Malformed(WHAT));
    }
    reader.take(ENCAPPED_BYTES)?;
    // At least an AEAD tag must remain after the encapsulated key.
    if reader.rest().len() < 16 {
        return Err(KeyError::Malformed(WHAT));
    }
    Ok(header)
}

/// A copy opened, its signature and certificate checked.
pub struct OpenedCopy {
    /// The version of the ring.
    pub ring_version: u32,
    /// The epoch the version was made for.
    pub created_epoch: u64,
    /// The key.
    pub key: Zeroizing<[u8; CONTENT_KEY_BYTES]>,
    /// The certificate of the device that signed the copy.
    pub cert: DeviceCert,
}

impl std::fmt::Debug for OpenedCopy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenedCopy")
            .field("ring_version", &self.ring_version)
            .field("created_epoch", &self.created_epoch)
            .field("cert", &self.cert.fields())
            .finish_non_exhaustive()
    }
}

fn signed(bound: &[u8], key: &[u8; CONTENT_KEY_BYTES]) -> Vec<u8> {
    [bound, &crate::sha256(&[key])].concat()
}

pub(crate) fn verify(cert: &DeviceCert, message: &[u8], signature: &[u8]) -> Result<()> {
    UnparsedPublicKey::new(&ED25519, cert.fields().signature_key)
        .verify(message, signature)
        .map_err(|_| KeyError::BadSignature)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use ring::signature::{Ed25519KeyPair, KeyPair as _};

    use super::*;
    use crate::cert::{DeviceCertFields, DeviceKind};

    const GROUP: &[u8] = b"chat";
    const KEY: [u8; 32] = [0x42; 32];

    struct Signer {
        pair: Ed25519KeyPair,
        cert: DeviceCert,
    }

    impl Signer {
        fn new(account: &AccountSecret, id: &str, seed: u8) -> Self {
            let pair = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
            let cert = DeviceCert::issue(
                account,
                DeviceCertFields {
                    account_id: id.to_owned(),
                    account_key_version: 1,
                    device_id: [seed; 16],
                    signature_key: pair.public_key().as_ref().try_into().unwrap(),
                    kind: DeviceKind::Full,
                    created_at: 0,
                },
            )
            .unwrap();
            Self { pair, cert }
        }

        fn seal(&self, to: &CopyAddress, place: &CopyPlace<'_>) -> Vec<u8> {
            to.seal(place, &KEY, &self.cert, |message| {
                Ok(self.pair.sign(message).as_ref().try_into().unwrap())
            })
            .unwrap()
        }
    }

    fn place(group_id: &[u8], ring_version: u32) -> CopyPlace<'_> {
        CopyPlace {
            group_id,
            ring_version,
            created_epoch: 7,
        }
    }

    fn account(seed: u8) -> AccountSecret {
        AccountSecret::from_seed(&[seed; 32]).unwrap()
    }

    /// The Swift and Kotlin tests check the same address (its SHA-256, [`ADDRESS_SHA256`]). The copy key's X-Wing
    /// pair is also derived by RustCrypto's X-Wing, which shares no code with libcrux (`xwing::tests`).
    const ADDRESS: &str = "0203626f62000000018139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394f560b13a6c9466\
        e0820b89b2a91cc3129156156ab487f9260dc68668bac9df68cd89d5727a97ad9ab0a887f77c83a563809935f6742e65\
        b7026f8b430fc1bdb0860890cac625e7186b136b70e1b4f84305b2a14106e7610ef8ced9e63a891c2231f706e4b045a6\
        da401472bf700036940683179a674e295a9d682666042739807490098bf5ac72b52913db44a9267bb713968c9459378e\
        36bfa94cc9b94419d1b836fc88bd65539d742031cde38a16642a1c27bbadd66e2472aaf86586f9b96622fa696b3a39a6\
        c06df27409c268cbe6b709710048fa642265e30a648c011fc3b0aae72983ebccc418909a78b833bbc969990c62323cf3\
        9a3cdf0859304809c4213499bccf54b6c6df265e7b63c84ae958fafb03cc24938817b9dec48093f569a62677d24c066e\
        896867519627718be8f78105789c1cc2b06a7b180cd07f2be06ffeb08f34d45afa6260093241db2942b0e38a972b0d9c\
        86370a45bf5e0c3302db8ef4f89d98a88680169c0a91c5f9c51b1e33bb69d54d5a01b13fda24fd82b99e2b6ee688a3cc\
        95318564bb18f22c04c97419d71354c5450d98af85f45ec435a83bbc2b32567b09c71ecf4b7ca37c82c5b69429165351\
        38a01ec0a9101b55c4d957a2cb1ee4ec42602a833ae474a8a161ac4b672b77ca61d87f92c44fb2624a1310a90b3596cc\
        e208a1557b0e1c5070301aec4a05cc85289ec6577d99713d118ad0ca6cb40927192c7b0f66aff1f7004bc91602278df9\
        92102a5587c2064a021cc4a1d316514cbcf86c95ac07a4d432233591c2fc81ae2af5aacd7c40912732091a929fd64b90\
        5308e44abd772cbfd27bbe14787fe26766dde766f533b82b656c253a76e39864e0fc3c1a20ba8bb11ef2acc71e280803\
        8287dc48a9828b7ce8e3b5fed659156a8a44c1af69187c068a7232f1b7f1cb196b2b42ce956ab5603758633e3fc423b6\
        e0661e0ab240686c1da626c7ecce8ce617b255c8d544849da8c4505a27e55b4be624cca245ceacd7839e66b50d1acbd2\
        cb89c1489d9b431332f3ccc8e4509130437a4bb878d116b630bf43488c107c87b936b6bc96a3db986f32f30c88d53db5\
        619831858611772506acc7c1861b3b60b1191a766d45b63b2a6e7e833b1bf08f6f0184d7559526e52ee8201910d6bf96\
        63043661b2b15307375ab3af19319b408fc6142b70cc81df70c8dc07b6b971c19732afb1c6a2171a6ce4d14f8a290c62\
        303f416225ef2971633c4413d78843602abde24fee5b3d74265ae1392bc765b03ab63376a63fe53cb112ca7f88300f45\
        a770f435a0e89c06f438077abc5425d10ecf89ad1fbc39e2562c2d4934e0a65cf0a6a7fa683cad3217d2a75b465132d9\
        f1430735491535a999e76ac0957a30094f9d37296755759e82053a76ab0b54011e8c2dc3d0bfc3985fb52853fa23689d\
        f74ab7f254595c42422c614e3a54f8c3caaf727e965b246534bc45703d855c4002f37918497a26f2b0b3334b8e45c4a7\
        2c9a88a36713db0832661c55225fd1d704ec29ccdbe33c77390f658c21afc40a7e7763ce463394873ef86652e2e3c225\
        8520272642ff0228cc40cec4ea5a5a7c5d6f7a9dfcd720871b3f40ea052d164083138a1bf48871079afab3d2f872ab6c\
        81ef5266ea05c46c92d5e53324aac05515c4dcc2adbc659381ebd8040f7274ac798cbb5bf8d5d4a193e634209657f2a2\
        7436521fe1deb825057f2db45619eca149d87e865a0d9c1d50f8a9c9684a1d8ae32263393d36339e67dda6d2e1136f58\
        c305d213788a0b86601f9cc8d39b26fbee8b80c201a9a8ee0f";
    const COPY: &str = "0200000005000000000000000795f35d2c64a502a8795581b9d9b7437148b1115590a53ebed398b476f9bc440e0b7e55\
        f1e3a8facedd1200781648007d298476f611be642d592aa6959b454e82834063a8571aa30b405eee243fba25e1d0c42f\
        4f5f3d04727af4e779c1df060174543b04c7f07dddd79a5ef85b71bebd6e9a08d66026125263dfde0225522c9965a6db\
        3199f99ddb35357339ba2c4bc6e6374e73519f25776625205000fa6b64161e59eda4a1e0b1680b9a7ef8b742c0fedc31\
        f295ae5d4efe7d7da693b92268c0f8100cd28da77ecc9aae9ceeabfbcdffd4a8a0d9594270c97f5ed6689561b19c8db9\
        5df0fd302fbdc4b899d1f1eaf8f0a85ba0b561bda1758ab257a4a11471f58ddc46bab0d1038aa50f19ff2ed986a3497f\
        f825e358bb21fe19c976c43700a2adf96fa1bffd206bf43dcbc5eb2f548ffc9737b698fe251dcd93ff89441c4c5ac46b\
        09faf63ddfdc16e6a7eb69bb77fbf4e03c5fb2fdace964e45f9cf041e28c258597876750fefdd0b928eaddaead7be44c\
        4a5509112bfeadbbe5e1e11fc360dd8c2b6d4ea5aa9eb6ad65fc5f47b1ba7f0d3f9aa27b8f6d719dacecbd1ed469ef94\
        25484fdd9e2d05d6144f49808e2b75ee543fbb0562ed4cbc1324ca863990a3a70f78bc328404be09d3c49459ff49f30e\
        ab05eb8e8b858514a582d47a4d2e56c4fd29fb483d0223f79e87cec7816eda7214221d3bd48e1e8c899933492842bece\
        2ef40cdd007b58e3fbb8c682c2a597fa100a3993eb56ccf1ab354dc6278dff5573e34bafcab85db968c94ea01279555d\
        417ddaddffad6058cca8e994941f68168630e0a9438c77135a58ae92f502b38d5e1094e5c47adec0569ac045958e0e2e\
        6c5e2a4d39eecf4c80c3fed22fed2579bd6e0f8d3a8bb1f5f993a922c50aab335aea3bb46a28dbf6f4520e9868919f62\
        45b3dc6b2c9650e11832e0daaa302140e0ac38a5ee35f7a13ee00bb16a1a20013a4d7b49210b4078988e3e277d2f8b9c\
        fe72d5a13a5ea9880184de69b8d74a977330afc216cd096f777911bf5baa294a372953c594d8e2a8406ada65934d8254\
        7da0c424d91ac9b85d1886363b363a30d73b6560768c367382cdfe4b7950105c84e191a82769bafd3fb7e16356378147\
        a2fd2cf9391dd1f9337b5f24f27c1f7b62d0310c1fe0da44746aca0c048fd69b88be3ff1f2a9b5f4b35e8b1d16198bc7\
        b286e93ee4705726ba0674d65a5fc3f690084ed3dbc157f4921c84989b8f3ce80db1bf8450b273ff489b6d4e60424731\
        5eda0724cd1f370dbcb586754e51a2c087b788bea35ccf9470764ae43d242e4c79e4e551967318337a35e9d2cc37efce\
        de3944b11a630039b3aeb429bbbd3ae60390017ad8c3c0f51d8a60e4721a69ffe0742e11e505678b06142ca13db4c27b\
        db01aff2753fdf3eee53b72a6cbb82248f2a13c64aa983aa671a96dfaafac16fbc02c38350c33f924efddc0d9b6b1989\
        cc29317436129d2b59226717d59ca5fc207ea82aa659e2e9d43a92f58942adb68f986bad941f056f25b3b4841739dab3\
        3ebfc652bfac99ae4f21cdea3ec52fea8e52e9c454f3a5032da1d4d3045ee2195f95b39c815baf7186e9edc2c193c67f\
        653b99e0bab59ed9d786630ac457efc38a0df7efc0316d7f8a06b42e05ef877560d658c04f25b332dfc864881b02b789\
        a023af4a47e6750a38719f237fe25124e415f6d5f9575f68afa6e542ffe1e6860555ac9a91444a5c61f3fb9e1a91117d\
        b64291cc5e11da4e944e11ba0b307b3f7964b272fbb24f3c9ae033195ed2e8e13fc44b0c98cfff224f8697b06962899f\
        75f631e4149aa055187bdcad402c0f4fbfd96340c01bb1c010153071b73bf2352c51d851062dcbbda2cd55bc4775a34b\
        104053ee598e7eb244dfad755a796d8d5f3a4a3e656a7118ac3cd3200a27d459fa6a19893e206b3e1348d45098a7087c\
        588da6adb1d2e6b82dd5ef04ae4805cbb759b001";

    const ADDRESS_SHA256: &str = "30a1e4220f9af4d6ab241f46030a42b01366bb9b52f8e92887674d2a558f5c62";

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn the_vectors_stay_as_they_are() {
        let bob = account(2);
        assert_eq!(
            CopyAddress::issue(&bob, "bob", 1).unwrap().to_bytes(),
            unhex(ADDRESS)
        );
        let opened = CopySecret::of(&bob, "bob", 1)
            .unwrap()
            .open(GROUP, &unhex(COPY))
            .unwrap();
        assert_eq!((opened.ring_version, opened.created_epoch), (5, 7));
        assert_eq!(header(&unhex(COPY)), Ok((5, 7)));
        assert!(header(&unhex(COPY)[..1100]).is_err());
        assert_eq!(
            crate::sha256(&[&unhex(ADDRESS)]).to_vec(),
            unhex(ADDRESS_SHA256)
        );
        assert_eq!(*opened.key, KEY);
        assert_eq!(opened.cert.fields().account_id, "alice");
    }

    #[test]
    fn a_copy_opens_with_the_account_key_alone() {
        let (alice, bob) = (account(1), account(2));
        // Alice's device keeps a version for Bob, knowing only his published address.
        let address = CopyAddress::issue(&bob, "bob", 1).unwrap();
        let address = CopyAddress::parse(address.to_bytes()).unwrap();
        assert_eq!(address.account_id(), "bob");
        assert_eq!(address.account_key(), &bob.public());
        let copy = Signer::new(&alice, "alice", 3).seal(&address, &place(GROUP, 5));

        // Bob has nothing but the account key his code gave back.
        let opened = CopySecret::of(&account(2), "bob", 1)
            .unwrap()
            .open(GROUP, &copy)
            .unwrap();
        assert_eq!((opened.ring_version, opened.created_epoch), (5, 7));
        assert_eq!(*opened.key, KEY);
        assert_eq!(opened.cert.fields().account_id, "alice");
    }

    #[test]
    fn a_copy_is_of_one_account_key_group_and_version() {
        let bob = account(2);
        let signer = Signer::new(&bob, "bob", 3);
        let copy = signer.seal(
            &CopyAddress::issue(&bob, "bob", 1).unwrap(),
            &place(GROUP, 5),
        );
        let open = |account: &AccountSecret, id: &str, version, group: &[u8], copy: &[u8]| {
            CopySecret::of(account, id, version)
                .unwrap()
                .open(group, copy)
                .map(|_| ())
        };
        assert_eq!(open(&bob, "bob", 1, GROUP, &copy), Ok(()));
        for refused in [
            open(&account(4), "bob", 1, GROUP, &copy),
            open(&bob, "mallory", 1, GROUP, &copy),
            open(&bob, "bob", 2, GROUP, &copy),
            open(&bob, "bob", 1, b"another chat", &copy),
        ] {
            assert_eq!(refused, Err(KeyError::BadCode));
        }
        // Every byte counts: the version and the epoch in the clear too.
        for index in 0..copy.len() {
            let mut changed = copy.clone();
            changed[index] ^= 1;
            assert!(
                open(&bob, "bob", 1, GROUP, &changed).is_err(),
                "byte {index}"
            );
        }
        for length in 0..copy.len() {
            assert!(open(&bob, "bob", 1, GROUP, &copy[..length]).is_err());
        }
    }

    /// The server knows the copy key and the whole format: it can seal, but not sign.
    #[test]
    fn a_key_nobody_vouches_for_is_refused() {
        let bob = account(2);
        let address = CopyAddress::issue(&bob, "bob", 1).unwrap();
        let honest = Signer::new(&bob, "bob", 3);
        let place = place(GROUP, 5);
        let server = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();

        // Sealing refuses a signature of another key to begin with.
        assert_eq!(
            address
                .seal(&place, &KEY, &honest.cert, |message| {
                    Ok(server.sign(message).as_ref().try_into().unwrap())
                })
                .unwrap_err(),
            KeyError::BadSignature
        );

        // A server of its own code does not: with Bob's real certificate and its own signature, or none.
        let bound = place.bound("bob", &address.copy_key).unwrap();
        let mut forgeries = vec![[0u8; SIGNATURE_BYTES]];
        forgeries.push(
            server
                .sign(&signed(&bound, &KEY))
                .as_ref()
                .try_into()
                .unwrap(),
        );
        // A real signature of Bob's device, but over another key.
        forgeries.push(
            honest
                .pair
                .sign(&signed(&bound, &[0x43; 32]))
                .as_ref()
                .try_into()
                .unwrap(),
        );
        for signature in forgeries {
            let plain = Writer::new()
                .bytes(&signature)
                .long(honest.cert.to_bytes())
                .bytes(&KEY)
                .finish();
            let copy = address.seal_raw(&place, &plain).unwrap();
            assert_eq!(
                CopySecret::of(&bob, "bob", 1)
                    .unwrap()
                    .open(GROUP, &copy)
                    .unwrap_err(),
                KeyError::BadSignature
            );
        }
    }

    #[test]
    fn an_address_is_signed_by_its_account_key() {
        let bob = account(2);
        let address = CopyAddress::issue(&bob, "bob", 1).unwrap();
        for index in 0..address.to_bytes().len() {
            let mut changed = address.to_bytes().to_vec();
            changed[index] ^= 1;
            assert!(CopyAddress::parse(&changed).is_err(), "byte {index}");
        }
        for length in 0..address.to_bytes().len() {
            assert!(CopyAddress::parse(&address.to_bytes()[..length]).is_err());
        }
        // Another account, account key or version has another copy key.
        let key = |account: &AccountSecret, id: &str, version| {
            Box::new(*CopySecret::of(account, id, version).unwrap().public())
        };
        assert_eq!(address.copy_key, key(&bob, "bob", 1));
        assert_ne!(address.copy_key, key(&bob, "bob", 2));
        assert_ne!(address.copy_key, key(&bob, "bobby", 1));
        assert_ne!(address.copy_key, key(&account(4), "bob", 1));
    }

    /// An account signs an address whose key nothing can be sealed to: an ML-KEM half out of range, an X25519 half of
    /// small order. Kept in a group, it would fail every device that makes a version of the ring.
    #[test]
    fn an_address_nothing_can_be_sealed_to_is_refused() {
        let bob = account(2);
        let good = CopyAddress::issue(&bob, "bob", 1).unwrap();
        let signed_with = |copy_key: &[u8; COPY_KEY_BYTES]| {
            let mut bytes = Writer::new()
                .u8(FORMAT)
                .short(b"bob")
                .u32(1)
                .bytes(bob.public().as_bytes())
                .bytes(copy_key)
                .finish();
            let signature = bob.sign(ADDRESS_LABEL, &bytes);
            bytes.extend_from_slice(&signature);
            bytes
        };
        // The helper spells an address as `issue` does.
        assert_eq!(signed_with(good.copy_key()), good.to_bytes());
        let mut out_of_range = *good.copy_key();
        out_of_range[..2].copy_from_slice(&[0xff, 0xff]);
        let mut small_order = *good.copy_key();
        small_order[COPY_KEY_BYTES - 32..].copy_from_slice(&[0; 32]);
        for copy_key in [out_of_range, small_order] {
            // Sealing to it fails, which is what an honest device would meet.
            assert_eq!(
                xwing::seal(&copy_key, LABEL, b"bound", b"plain").unwrap_err(),
                KeyError::Failed("hpke seal")
            );
            assert_eq!(
                CopyAddress::parse(&signed_with(&copy_key)).unwrap_err(),
                KeyError::Invalid("x-wing key")
            );
        }
    }

    #[test]
    fn a_copy_names_a_group_and_a_version() {
        let bob = account(2);
        let address = CopyAddress::issue(&bob, "bob", 1).unwrap();
        let signer = Signer::new(&bob, "bob", 3);
        let long = [0u8; GROUP_ID_MOST + 1];
        for place in [place(b"", 1), place(&long, 1), place(GROUP, 0)] {
            assert!(matches!(
                address.seal(&place, &KEY, &signer.cert, |message| {
                    Ok(signer.pair.sign(message).as_ref().try_into().unwrap())
                }),
                Err(KeyError::Invalid(_))
            ));
        }
    }
}
