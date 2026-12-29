// SPDX-License-Identifier: Apache-2.0
//! What an account keeps to read with after its account key is replaced: records sealed to the copy
//! key of its new account key and signed by a device of that key. The groups of the earlier key stay behind, and these
//! records are how their content still opens.
//!
//! A record is not a copy ([`crate::copy`]): others seal copies to an account, a record is the account's own. Only a
//! full device certified by the account's current key vouches for one, so an earlier key makes none.
//!
//! ```text
//! bound = "zeyt-key-archive-v2" | 0x00 | 2 (format) | account id (short) | SHA-256(copy key)
//!        | kind (u8: 1 past group, 2 past copy key) | name (long)
//! name = the group's id, or the version (u32) of the earlier account key
//! record = 2 (format) | kind (u8) | HPKE encapsulated key (1120)
//!        | HPKE(info: "zeyt-key-archive-v2", AAD: bound; signature (64) | certificate (long) | content)
//!                                                       HPKE with X-Wing, as the copies ([`crate::xwing`])
//! signed = bound | SHA-256(content) Ed25519, the device's MLS signature key
//! ```
//!
//! The content of a past copy key is the seed of its pair (32). It is derived from the earlier account key one way
//! ([`crate::copy`]): it opens the copies sealed to it and certifies nothing. The content of a past group is its
//! reader's (`zeyt_mls::PastGroup`).

use zeroize::Zeroizing;

use crate::account::AccountSecret;
use crate::cert::DeviceCert;
use crate::copy::{self, COPY_KEY_BYTES, CopyAddress, CopySecret, ENCAPPED_BYTES, GROUP_ID_MOST};
use crate::wire::{self, Reader, Writer};
use crate::{KeyError, Result, SIGNATURE_BYTES};

const FORMAT: u8 = 2;
const LABEL: &[u8] = b"zeyt-key-archive-v2";
const WHAT: &str = "archive record";

/// What a record keeps, and which one of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Archived<'a> {
    /// A group of an earlier account key, by its id.
    Group(&'a [u8]),
    /// The copy key of an earlier account key, by that key's version.
    CopyKey(u32),
}

impl Archived<'_> {
    fn kind(&self) -> u8 {
        match self {
            Self::Group(_) => 1,
            Self::CopyKey(_) => 2,
        }
    }

    /// What the signature and the ciphertext are bound to.
    fn bound(&self, account_id: &str, copy_key: &[u8; COPY_KEY_BYTES]) -> Result<Vec<u8>> {
        let version;
        let name: &[u8] = match self {
            Self::Group(id) if id.is_empty() || id.len() > GROUP_ID_MOST => {
                return Err(KeyError::Invalid("group id"));
            }
            Self::Group(id) => id,
            Self::CopyKey(number) => {
                version = number.to_be_bytes();
                &version
            }
        };
        Ok(Writer::new()
            .bytes(LABEL)
            .u8(0)
            .u8(FORMAT)
            .short(wire::account_id(account_id)?)
            .bytes(&crate::sha256(&[copy_key]))
            .u8(self.kind())
            .long(name)
            .finish())
    }
}

/// Whether a device with this certificate vouches for the account's archive under the account key of `own`.
fn vouches(cert: &DeviceCert, own: &DeviceCert) -> bool {
    let (fields, mine) = (cert.fields(), own.fields());
    fields.kind.holds_account_key()
        && fields.account_id == mine.account_id
        && fields.account_key_version == mine.account_key_version
        && cert.account_key() == own.account_key()
}

/// Seals a record to the account's own new copy key. `cert` and `sign` are those of a full device of the very account
/// key that signed `address`; anything else is refused here, before anything leaves the device.
pub fn seal(
    address: &CopyAddress,
    what: &Archived<'_>,
    content: &[u8],
    cert: &DeviceCert,
    sign: impl FnOnce(&[u8]) -> Result<[u8; SIGNATURE_BYTES]>,
) -> Result<Vec<u8>> {
    let fields = cert.fields();
    let own = fields.kind.holds_account_key()
        && fields.account_id == address.account_id()
        && fields.account_key_version == address.account_key_version()
        && cert.account_key() == address.account_key();
    if !own {
        return Err(KeyError::Mismatch("the archive of another account key"));
    }
    let bound = what.bound(address.account_id(), address.copy_key())?;
    let message = signed(&bound, content);
    let signature = sign(&message)?;
    copy::verify(cert, &message, &signature)?;
    let plain = Zeroizing::new(
        Writer::new()
            .bytes(&signature)
            .long(cert.to_bytes())
            .bytes(content)
            .finish(),
    );
    assemble(address, what, &bound, &plain)
}

fn assemble(
    address: &CopyAddress,
    what: &Archived<'_>,
    bound: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>> {
    let (encapped, sealed) = address.encrypt(LABEL, bound, plain)?;
    Ok(Writer::new()
        .u8(FORMAT)
        .u8(what.kind())
        .bytes(&encapped)
        .bytes(&sealed)
        .finish())
}

/// For tests and the fuzzer: a record whose inside is `plain` as it is — what anyone who knows the address, the server
/// first of all, can send in place of `signature | certificate | content`.
#[cfg(any(test, feature = "fuzzing"))]
#[doc(hidden)]
pub fn seal_raw(address: &CopyAddress, what: &Archived<'_>, plain: &[u8]) -> Result<Vec<u8>> {
    let bound = what.bound(address.account_id(), address.copy_key())?;
    assemble(address, what, &bound, plain)
}

/// Opens a record the server gave for `what`. `secret` is the copy key of the account's current key and `own` the
/// certificate of this device, of the same key: only its devices vouch for a record. One that was revoked since still
/// does: after losing every device the owner revokes them all, and theirs are the records there are.
pub fn open(
    secret: &CopySecret,
    own: &DeviceCert,
    what: &Archived<'_>,
    record: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if secret.account_id() != own.fields().account_id {
        return Err(KeyError::Mismatch("the copy key of another account"));
    }
    let mut reader = Reader::new(record, WHAT);
    if reader.u8()? != FORMAT || reader.u8()? != what.kind() {
        return Err(KeyError::Malformed(WHAT));
    }
    let encapped = reader.take(ENCAPPED_BYTES)?;
    let bound = what.bound(secret.account_id(), secret.public())?;
    let plain = secret.decrypt(LABEL, &bound, encapped, reader.rest())?;
    let mut reader = Reader::new(&plain, WHAT);
    let signature = reader.array::<SIGNATURE_BYTES>()?;
    let cert = DeviceCert::parse(reader.long()?)?;
    let content = reader.rest();
    if !vouches(&cert, own) {
        return Err(KeyError::Mismatch("a record of another account key"));
    }
    copy::verify(&cert, &signed(&bound, content), &signature)?;
    Ok(Zeroizing::new(content.to_vec()))
}

fn signed(bound: &[u8], content: &[u8]) -> Vec<u8> {
    [bound, &crate::sha256(&[content])].concat()
}

/// The copy key of an earlier account key, kept to open what was sealed to it.
#[derive(Debug)]
pub struct PastCopyKey {
    account_key_version: u32,
    secret: CopySecret,
}

impl PastCopyKey {
    /// The copy key of `account_id` while its account key was `account`, at `account_key_version`.
    pub fn of(account: &AccountSecret, account_id: &str, account_key_version: u32) -> Result<Self> {
        Ok(Self {
            account_key_version,
            secret: CopySecret::of(account, account_id, account_key_version)?,
        })
    }

    /// The key as the device's database keeps it.
    pub fn from_bytes(account_id: &str, account_key_version: u32, bytes: &[u8]) -> Result<Self> {
        Ok(Self {
            account_key_version,
            secret: CopySecret::from_bytes(account_id, bytes)?,
        })
    }

    /// Its private half, for the device's encrypted database only.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        self.secret.to_bytes()
    }

    /// The version of the account key it belongs to.
    pub fn account_key_version(&self) -> u32 {
        self.account_key_version
    }

    /// What opens the copies sealed to it.
    pub fn secret(&self) -> &CopySecret {
        &self.secret
    }

    /// Whether `other` is this very key.
    pub fn is_same(&self, other: &Self) -> bool {
        // The public halves say it, without looking at the private ones.
        self.account_key_version == other.account_key_version
            && self.secret.account_id() == other.secret.account_id()
            && self.secret.public() == other.secret.public()
    }

    /// Seals it into the archive of the account's newer key ([`seal`]).
    pub fn seal(
        &self,
        address: &CopyAddress,
        cert: &DeviceCert,
        sign: impl FnOnce(&[u8]) -> Result<[u8; SIGNATURE_BYTES]>,
    ) -> Result<Vec<u8>> {
        if self.secret.account_id() != address.account_id()
            || self.account_key_version >= address.account_key_version()
        {
            return Err(KeyError::Mismatch("a copy key that is not an earlier one"));
        }
        seal(
            address,
            &Archived::CopyKey(self.account_key_version),
            self.to_bytes().as_ref(),
            cert,
            sign,
        )
    }

    /// Opens the record of the copy key of `account_key_version` ([`open`]).
    pub fn open(
        secret: &CopySecret,
        own: &DeviceCert,
        account_key_version: u32,
        record: &[u8],
    ) -> Result<Self> {
        if account_key_version >= own.fields().account_key_version {
            return Err(KeyError::Mismatch("a copy key that is not an earlier one"));
        }
        let what = Archived::CopyKey(account_key_version);
        let content = open(secret, own, &what, record)?;
        Self::from_bytes(secret.account_id(), account_key_version, &content)
            .map_err(|_| KeyError::Malformed(WHAT))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use ring::signature::{Ed25519KeyPair, KeyPair as _};

    use super::*;
    use crate::cert::{AgentMode, DeviceCertFields, DeviceKind};
    use crate::copy::CopyPlace;

    const GROUP: Archived<'static> = Archived::Group(b"chat");
    const CONTENT: &[u8] = b"a past group";

    fn account(seed: u8) -> AccountSecret {
        AccountSecret::from_seed(&[seed; 32]).unwrap()
    }

    struct Phone {
        pair: Ed25519KeyPair,
        cert: DeviceCert,
    }

    impl Phone {
        fn new(account: &AccountSecret, id: &str, version: u32, kind: DeviceKind) -> Self {
            let pair = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
            let fields = DeviceCertFields {
                account_id: id.to_owned(),
                account_key_version: version,
                device_id: [7; 16],
                signature_key: pair.public_key().as_ref().try_into().unwrap(),
                kind,
                created_at: 0,
            };
            let cert = DeviceCert::issue(account, fields).unwrap();
            Self { pair, cert }
        }

        fn sign(&self, message: &[u8]) -> Result<[u8; SIGNATURE_BYTES]> {
            Ok(self.pair.sign(message).as_ref().try_into().unwrap())
        }

        fn seal(&self, to: &CopyAddress, what: &Archived<'_>) -> Result<Vec<u8>> {
            seal(to, what, CONTENT, &self.cert, |message| self.sign(message))
        }
    }

    /// Bob's new key, at version 2, after the one of version 1.
    struct Bob {
        address: CopyAddress,
        secret: CopySecret,
        phone: Phone,
    }

    fn bob() -> Bob {
        let account = account(2);
        Bob {
            address: CopyAddress::issue(&account, "bob", 2).unwrap(),
            secret: CopySecret::of(&account, "bob", 2).unwrap(),
            phone: Phone::new(&account, "bob", 2, DeviceKind::Full),
        }
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    const RECORD: &str = "0201ebbe1a3d7a6a09ab388cd8f443b5f6bd67c27aa4c01e585788774b0adb55245a02f148f46748062ff735bd7853c1\
        ec38eaa544b4a9b8f2da2cbaffb579550557dcc02abb2e588bf214a009a44b901bbce67ec2267bc7193a167965282a2f\
        3c2ce697940029ffcb63efeeb2191121ef98323cb7e8d31a665fd5d7598d8897287e609aabb04dc606358b09a9a55deb\
        1354a414fbea3c909865902e2f6836127f9ba8cd8de470f05287b4353008476ea36bb47b22ba18d5522c71ab9e6c04a8\
        bf00be9d7c33d99e751e962ccf26d9b6d4e4115fcf85ccdabe77f5e6d4c7bed03ca1c6893e1c789c06a703827bac6fa4\
        8e23fb1f1de2bcc23f7df30fcd17b587fb0d02fe2985752e8d99f147cf16b80bdb8a9dbc21b0de3a31fb6161b4750c8f\
        b0249125b59b4974f402e3c59b0aa593c65cd0a42e2deee0ba7656971781befea7e3b6c5bed71960edc33057df0b0c57\
        4dea6b907e80f6cc845fa69441361db48f3381f7d7d746efb27e189f5a558c9a97c9f72abd58a2abc3cf4b020f8c835f\
        7d2e613e3e5ec6ee1e6cba81a7030071217040d10d509fb91902d2b44bcb466d208522cf6f24305ce7f27d8cbc33e899\
        9a7d5650ac0e1a0c83063bb43a346a643f685c49c0d57b0eb0273e3c72c1e2c2416a2b66fd7f48d73c12bed8bcee0b21\
        5f1dda7a06c7db43bb50b780b5a38d7910d10b2c783b42f2d0285f389b456113d04a0a2b98fbd142a257d0376bdcde73\
        8712e5a53a5116687bf90df76e61bb0232993f286390b5f56b67e76eff40b3e4011be6333c2596a2b5e233292387f5f3\
        d1030f64ab8c541d576ed14b0b007e34c861437ef16529305a9485b70bf2858d7d9180f074a58fdfe8c2cb3c73bd060f\
        f5f35e025bee99da80d393e118c26281f99e255ee4d39367075281be542a6148bd55d1dcb10142e6f2409c85df33e752\
        6b90db808a3b031607cc3a05be220eff3e9f3081b6b90aa4eb500b668ed7b4769584716e64b027453c08c6f4e29d5fae\
        66e7d801bae1e3c49914cee789467cc011035b1f5a91525f8f7b30f71885c902eb410c4306665605f7aa11500172dac6\
        b58c9f15dacdfc84f0d6b8a8cd8a138abef7f387910768f2a95c8dd06661295e54cd57b4641a3f5195b164c638d23812\
        36f9e8ce4747496e27bb074e38406b0c50eeaf303e6d1e1f8b43e14aff492e3c7f3c3669d6fe80b20dd79e41378a225d\
        fe757aa8b16614df71d1c1bec7058548d21b200b714c6aa95cf69a80b27093dfd3b665390db500f8248704018844561f\
        04f4bafdb98eb62d86031c2fb331075eecb5d90169fd1eea5fc99202809f627c843abe7cf14baf12abf1b540d327d35f\
        8e941b938ef1d7ef632e42e2e4c4a22eec02d0b44ac2e038e64be0196f9353f6d0a23529a5be0a3ed1962ace55c1a405\
        0b261ecec552ddf0e8564e6022857e0dafa9b556061a9849aa87311bd95cef2be13e49254d439918e05e1028a7c1d481\
        2e1c62646a8433b4d82cbaca48710d0bc626db7be92648708106a9a58b4e9e84a94e21254bb6742bb70bdbe2b8aafa5d\
        2fdc92aa7d03669b32bd50af18d137b85e2560d22bea14a02afed68039f744b98f2fbbd99e6c2732a84541803690dc12\
        b912129a2dd54f4d8e26beef2661b585aa54e1c8bf5d2ac55ec7c97deda4a6b46ac538b740b94ea2c10b65f17b137fb6\
        ebc9d235d60a96109f36c74ae35780e50403a67f8b6c9074e0fbdbfa6121c4331ceca46efd0ceef2431575286668c2fc\
        93ef39eef52b31b5c46ef3819d608ea2dc7f0d9469eead9f84747af443c3d90df76a0f04c757ae7a00ed51b93c12859d\
        49ff9de99f28feb5704613602941ef6382dae1a9ff6253db7ab826fa9ce17c410538631d775501b63de5cb8ba031248a\
        f44328efa9ec2079d8b644f03933c8dedbec2350d9fdd9cb9cf585fce43098ddd9f20d";
    const PAST_KEY: &str = "0202d49e4269979c1299b6d01d8d9e8c165f08d1141912cd433f141bc0a944752eb0a0d751e08a37758b570be6682b1d\
        62d41043cb6900af070df256d30cbaef28064291b79c8aea9d8ad8610c62a9b82ce936ad3e2b18a8bbdef5dc9bd5630f\
        43107a3af89238e5906b598c3cb2da3cb6f37c82d7ecc99bbf87515815f9a17b2a6d37d420b80471f4a0decb21b11fbc\
        7a9817ca5f33b7070898b279e729bd22f30c8f7ace70387aaf3ca6f0bef5762f714f5dba4791555f8c9cfef4733fc4aa\
        fc18bf1af9393bbfb596ad14773307e9a3c2448f6d812925a0c8d3a010a107d44b6154f624b778d0b9f61ac4dc803eb6\
        caee1a7622a56d9a159f3cdebbf840102736c8d789095fe6b83a1adb9a275c8e557f89355a6504bd4de1fd248099b4b7\
        03d19fbe4aaf0d8964ab3623ddb34af024252aa4716d48079a7fbb9ddf95b40e0738d69fcdac518ae9a9bac4270b26f8\
        a946f06e662e04e1313078d23b40399f6dda1ef1b484f0981ccb7a0e7f5d2dea9752b813434349d593c417199b9837c3\
        0c595d6924a3e7c086991c10e74ffcd225a88fe93d9ae4ba86274c57ae26dd5c5c51ede28e92183e7d935bd7cd2cc8ca\
        5b7d8aadad4fd258d22dfa5562548376b29975ec9e60200b316d90fba8210a688cc4da516c865a7ed9a92aef94c31aef\
        b3ca30960fa181c737761cdbc6a64af0b3f9e3a7f0dc7b661cf839aaae1eeec6ff69cd5b38a198312e8e338e71a692dc\
        21c6abeeccf2c1c237ec56abb13d5f2727d73ba62e4fdb785a0015f154d5aa2191b5be73e8fe611a3322dbc18cb40a9a\
        0bacf499146153fc7c2bd0966b88d90bfe734537d097a9261e0b7dd792a3d026a3c8562e01655f6de0ad7d59b8897622\
        c164eb7b04b24ed029ba9ed67a482eb74652b9b236fab41551bf3d00ae845294e4206f9a02ad689e75356549d63dec9b\
        527f71f33c52d006357392ec89bdaefce43aadc905f445257f17b967405bb45132653934ad7b5ad2a867cdd1c591410e\
        4b1cc3dbadb6d3c3252d67cbef20f182ab861dc1d20aebed19403028dca1e50cff5ce6c7fccd5662ccfe0373e0163017\
        c1abc438c453885dfd38c263c7c883fbfa57771449eebc9a0a15ea784978ca7a15d54566e71c9a1217313d94c1c1b335\
        42157ef6bf10f6bd33ba5424c6e1fbbc39c28c90e23a4c51a7db333ff584420655337736f74a4361a885cfeee8d83604\
        c2dca64cc08edf07f031390176be53d81cb0a424e5bdc1b40bb8bcc7c709d10c1104121c4d037146dbdacd235a676176\
        bf0e697c419e33f9dcd714fed54ce0927bf93870c48c36c2ff99df4aea79b0ef4caf6720c245c03a3edc65007d259b52\
        8c276c23a25884084074fc65c9a37bff60e55eaa146308a05c920d2360eaf4b56d4a64d2affa2094a8f5607e0caadc43\
        762862818e6beb2b9938394aaffd486b2487acfa1b7a71563d6295fa8eb7e8ffb361d416c44a7352e9b71e48b6f19a99\
        06cd09f9c708b179721842dc378af6033c8231e8deedeabb74dff782ecbe0bbdd3a12e2ecbf640bfc4cc2bfba7049dcc\
        46709d1974229660155a1e06124148d4ff79c5c020371f3400042984b5a6c0ff6bf6924e4c032bcc5d9ef7851bc52794\
        32c4288a70bbeccfb53e39e5b05cbb81a11f1e9c39987a10e86d080fead52f2e24face4357c0620038fd07a8ab1456f5\
        e0df9412be61be362f7a692b50e88417bcd10703d46e894616ac37e587898714f738d6d2281c5ff2ac0c153430fbca82\
        1cb1879be51e2a630967999ea35976b9f1563f49371c4bc8f52e313edf2044349a79967dda15b9c11fbf94616b95cc58\
        54d560c93cd5fa50cf9f83f2db24849dfeaf5e253635920c218aa1602e21cbe4c36d57782a48d36e5d9c23787b8128f7\
        a60dad2217ff238fcbd41f289e235c3ed3bd0024fecf7ef8b198c36f6ecb2e9f1316e05f871826121676eddb20b1016b\
        5a8269bd09898d";

    #[test]
    fn the_vectors_stay_as_they_are() {
        let bob = bob();
        let opened = open(&bob.secret, &bob.phone.cert, &GROUP, &unhex(RECORD)).unwrap();
        assert_eq!(*opened, CONTENT);
        let past = PastCopyKey::open(&bob.secret, &bob.phone.cert, 1, &unhex(PAST_KEY)).unwrap();
        let before = PastCopyKey::of(&account(1), "bob", 1).unwrap();
        assert_eq!(past.to_bytes(), before.to_bytes());
    }

    #[test]
    fn a_record_is_of_one_account_key_and_place() {
        let bob = bob();
        let record = bob.phone.seal(&bob.address, &GROUP).unwrap();
        let read = |secret: &CopySecret, what: &Archived<'_>, record: &[u8]| {
            open(secret, &bob.phone.cert, what, record).map(|content| content.to_vec())
        };
        assert_eq!(read(&bob.secret, &GROUP, &record), Ok(CONTENT.to_vec()));
        assert_eq!(
            read(&bob.secret, &Archived::Group(b"another"), &record),
            Err(KeyError::BadCode)
        );
        assert!(read(&bob.secret, &Archived::CopyKey(1), &record).is_err());
        for (seed, id, version) in [(4, "bob", 2), (2, "bob", 3), (2, "mallory", 2)] {
            let other = CopySecret::of(&account(seed), id, version).unwrap();
            assert!(read(&other, &GROUP, &record).is_err());
        }
        for index in 0..record.len() {
            let mut changed = record.clone();
            changed[index] ^= 1;
            assert!(read(&bob.secret, &GROUP, &changed).is_err(), "byte {index}");
        }
        for length in 0..record.len() {
            assert!(read(&bob.secret, &GROUP, &record[..length]).is_err());
        }
    }

    /// Anyone can seal to the address, which is public.
    #[test]
    fn only_a_full_device_of_the_current_key_vouches() {
        let bob = bob();
        let others = [
            Phone::new(&account(1), "bob", 1, DeviceKind::Full),
            Phone::new(&account(1), "bob", 2, DeviceKind::Full),
            Phone::new(&account(2), "bob", 1, DeviceKind::Full),
            Phone::new(&account(2), "mallory", 2, DeviceKind::Full),
            Phone::new(&account(2), "bob", 2, DeviceKind::Web),
            Phone::new(&account(2), "bob", 2, DeviceKind::Agent(AgentMode::Local)),
        ];
        let bound = GROUP.bound("bob", bob.address.copy_key()).unwrap();
        let forge = |cert: &DeviceCert, signature: [u8; SIGNATURE_BYTES], content: &[u8]| {
            let plain = Writer::new()
                .bytes(&signature)
                .long(cert.to_bytes())
                .bytes(content)
                .finish();
            let record = seal_raw(&bob.address, &GROUP, &plain).unwrap();
            open(&bob.secret, &bob.phone.cert, &GROUP, &record).map(|content| content.to_vec())
        };
        let honest = bob.phone.sign(&signed(&bound, CONTENT)).unwrap();
        assert_eq!(
            forge(&bob.phone.cert, honest, CONTENT),
            Ok(CONTENT.to_vec())
        );
        for other in &others {
            // Sealing refuses it to begin with; so does opening what a changed client sealed.
            assert!(matches!(
                other.seal(&bob.address, &GROUP),
                Err(KeyError::Mismatch(_))
            ));
            let signature = other.sign(&signed(&bound, CONTENT)).unwrap();
            assert!(matches!(
                forge(&other.cert, signature, CONTENT),
                Err(KeyError::Mismatch(_))
            ));
        }
        // With the right certificate: no signature, one over another content, and a copy's.
        let copied = bob
            .phone
            .sign(&[&b"zeyt-key-copy-v1\0"[..], CONTENT].concat())
            .unwrap();
        for (signature, content) in [
            ([0; SIGNATURE_BYTES], CONTENT),
            (honest, &b"another"[..]),
            (copied, CONTENT),
        ] {
            assert_eq!(
                forge(&bob.phone.cert, signature, content),
                Err(KeyError::BadSignature)
            );
        }
        // A signature of another key is refused before the record leaves.
        assert_eq!(
            seal(&bob.address, &GROUP, CONTENT, &bob.phone.cert, |_| {
                Ok([0; SIGNATURE_BYTES])
            }),
            Err(KeyError::BadSignature)
        );
        for id in [&b""[..], &[0; GROUP_ID_MOST + 1]] {
            let refused = bob.phone.seal(&bob.address, &Archived::Group(id));
            assert_eq!(refused, Err(KeyError::Invalid("group id")));
        }
    }

    /// The account key is gone, and the copies sealed to it still open: with what the archive kept, and nothing more.
    #[test]
    fn a_past_copy_key_opens_the_copies_sealed_to_it() {
        let (before, bob) = (account(1), bob());
        let old = Phone::new(&before, "bob", 1, DeviceKind::Full);
        let place = CopyPlace {
            group_id: b"chat",
            ring_version: 3,
            created_epoch: 9,
        };
        let address = CopyAddress::issue(&before, "bob", 1).unwrap();
        let copy = address
            .seal(&place, &[0x42; 32], &old.cert, |message| old.sign(message))
            .unwrap();

        let key = PastCopyKey::of(&before, "bob", 1).unwrap();
        let sign = |message: &[u8]| bob.phone.sign(message);
        let record = key.seal(&bob.address, &bob.phone.cert, sign).unwrap();
        let kept = PastCopyKey::open(&bob.secret, &bob.phone.cert, 1, &record).unwrap();
        assert_eq!(kept.account_key_version(), 1);
        let kept = PastCopyKey::from_bytes("bob", 1, kept.to_bytes().as_ref()).unwrap();
        let opened = kept.secret().open(b"chat", &copy).unwrap();
        assert_eq!((opened.ring_version, *opened.key), (3, [0x42; 32]));

        // Neither the current key nor a later one is an earlier one; nor is another account's.
        for (seed, id, version) in [(2, "bob", 2), (3, "bob", 3), (1, "mallory", 1)] {
            let key = PastCopyKey::of(&account(seed), id, version).unwrap();
            assert!(matches!(
                key.seal(&bob.address, &bob.phone.cert, sign),
                Err(KeyError::Mismatch(_))
            ));
        }
        for version in [2, 3] {
            let what = Archived::CopyKey(version);
            let record = seal(&bob.address, &what, &[1; 32], &bob.phone.cert, sign).unwrap();
            assert_eq!(
                PastCopyKey::open(&bob.secret, &bob.phone.cert, version, &record).unwrap_err(),
                KeyError::Mismatch("a copy key that is not an earlier one")
            );
        }
        // A record of something else in its place, or cut short inside.
        let short = seal(
            &bob.address,
            &Archived::CopyKey(1),
            &[1; 31],
            &bob.phone.cert,
            sign,
        )
        .unwrap();
        assert_eq!(
            PastCopyKey::open(&bob.secret, &bob.phone.cert, 1, &short).unwrap_err(),
            KeyError::Malformed(WHAT)
        );
    }
}
