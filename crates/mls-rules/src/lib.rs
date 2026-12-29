// SPDX-License-Identifier: Apache-2.0
//! The rules of Zeyt's MLS groups, in one place for every device (`zeyt-mls`) and for the
//! delivery server: the roster in the group context and the checks
//! a commit must pass before anyone merges it. They work on OpenMLS's `PublicGroup`, which a member and the server both
//! keep: the server checks commits without any secret.
//!
//! - Every leaf carries its device certificate (extension `zeyt_device_cert`) signed by the account key the roster pins.
//! - Only owners and admins add accounts; a member drops only accounts whose devices all leave.
//! - The server is the only external sender and may propose `Remove` and nothing else.
//! - A new device of an account in the roster joins by external commit and changes nothing else.
//! - A group's purpose never changes. A personal chat keeps its two accounts for life: the only change of its roster is
//!   one of them replacing the other's account key, with every device of the old key leaving in the same commit.
//! - An account key is replaced only by a newer version, and the old one stays in the entry's history.
//! - A group chat numbers whoever joins and keeps whoever left as a former; with no owner or admin left who has a
//!   device in it, the member who joined first may make themselves an admin, and nobody else changes a role.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod policy;
mod roster;

pub use roster::{Purpose, Role, Roster, RosterEntry, Succession};

/// The ciphersuite of every group: MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519 (0x004F) of
/// draft-ietf-mls-pq-ciphersuites — the hybrid X-Wing KEM (ML-KEM-768 with X25519), so a recording of today's traffic
/// stays closed to a future quantum computer while X25519 still holds if ML-KEM falls. Signatures stay Ed25519.
pub const CIPHERSUITE: openmls::prelude::Ciphersuite =
    openmls::prelude::Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;
/// The length of an HPKE public key of [`CIPHERSUITE`], which neither MLS nor OpenMLS checks: an X-Wing key is
/// ML-KEM-768's encapsulation key (1184 bytes) followed by an X25519 key (32). A key package's init key and every
/// leaf's encryption key must have it ([`policy::check_init_key`], [`policy::check_leaf`]): others encrypt to them.
pub const HPKE_PUBLIC_KEY_BYTES: usize = 1184 + 32;
/// The leaf extension that carries a device's certificate, from the private range of RFC 9420.
pub const DEVICE_CERT_EXTENSION: u16 = 0xF0A0;
/// The group context extension that carries the roster.
pub const ROSTER_EXTENSION: u16 = 0xF0A1;
/// What a device lists among its leaf's capabilities when it reads and writes the records of protected chats in their
/// first format (`zeyt-content`). A personal chat and an account's own group require it, so
/// MLS itself keeps out a device that does not: its build would show what it cannot read. The next format is the next
/// number.
pub const CONTENT_V1_EXTENSION: u16 = 0xF0A2;
/// What a device lists among its leaf's capabilities when it keeps the rules of group chats:
/// a group chat requires it, so a build that does not know them never joins one.
pub const GROUP_V1_EXTENSION: u16 = 0xF0A4;
/// The credential the server signs its proposals with, as groups name it among their external senders.
pub const SERVER_IDENTITY: &[u8] = b"zeyt-server";

/// Why a group or a change of it breaks the rules.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleError {
    /// Bytes that are not what they claim (a roster, a certificate).
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// A change the rules do not allow: whoever checks it leaves the group where it was.
    #[error("refused: {0}")]
    Refused(&'static str),
    /// A wrong argument.
    #[error("invalid {0}")]
    Invalid(&'static str),
}

/// The crate's result.
pub type Result<T, E = RuleError> = std::result::Result<T, E>;

/// The server as a group's external sender: its Ed25519 public key under [`SERVER_IDENTITY`].
pub fn server_sender(server_key: &[u8]) -> openmls::prelude::ExternalSender {
    openmls::prelude::ExternalSender::new(
        server_key.to_vec().into(),
        openmls::prelude::BasicCredential::new(SERVER_IDENTITY.to_vec()).into(),
    )
}

/// The extensions a group of `purpose` requires every leaf to list among its capabilities: MLS refuses a commit that
/// adds a leaf without one of them. Whether a key package fits a group is told by the same list (`accounts`, which hands
/// the packages out).
pub fn required_extensions(purpose: Purpose) -> Vec<u16> {
    let mut required = vec![DEVICE_CERT_EXTENSION, ROSTER_EXTENSION];
    if purpose != Purpose::Folder {
        required.push(CONTENT_V1_EXTENSION);
    }
    if purpose == Purpose::Group {
        required.push(GROUP_V1_EXTENSION);
    }
    required
}

/// The canonical `GroupContext` extensions of a Zeyt group: `zeyt_roster`, the server as the sole external sender, and
/// the exact `RequiredCapabilities` for this purpose. Both `zeyt-mls` (when creating or committing) and `policy` (when
/// checking commits and joins) use this exact set so no extra extensions, proposal types or credentials can slip in.
pub fn context_extensions(
    roster: &Roster,
    server_key: &[u8],
) -> Result<openmls::prelude::Extensions<openmls::prelude::GroupContext>> {
    use openmls::prelude::*;
    let server = server_sender(server_key);
    let required: Vec<ExtensionType> = required_extensions(roster.purpose())
        .into_iter()
        .map(ExtensionType::Unknown)
        .collect();
    Extensions::from_vec(vec![
        Extension::Unknown(ROSTER_EXTENSION, UnknownExtension(roster.to_bytes())),
        Extension::ExternalSenders(vec![server]),
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &required,
            &[],
            &[CredentialType::Basic],
        )),
    ])
    .map_err(|_| RuleError::Invalid("group context extensions"))
}

/// Equal in time that does not depend on where the slices differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
