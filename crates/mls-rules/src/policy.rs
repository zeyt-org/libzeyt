// SPDX-License-Identifier: Apache-2.0
//! The checks of a group and of each commit: MLS checks the cryptography, this checks who may
//! change the group. A commit that breaks a rule is refused whole, by every member and by the server alike.

use openmls::prelude::*;
use zeyt_keys::{DeviceCert, DeviceKind};

use crate::roster::Roster;
use crate::{ROSTER_EXTENSION, Result, RuleError};

/// The roster in a group context's extensions.
pub fn roster_of(extensions: &Extensions<GroupContext>) -> Result<Roster> {
    let extension = extensions
        .unknown(ROSTER_EXTENSION)
        .ok_or(RuleError::Refused("a group without a roster"))?;
    Roster::parse(&extension.0)
}

/// The certificate of a leaf, checked against the roster: who the device is. Whether it was revoked is no part of
/// this: members hear of that at different times, and all of them and the server must take the same commits
/// (RFC 9750, 6.4 and 6.5).
pub fn check_leaf(leaf: &LeafNode, roster: &Roster) -> Result<DeviceCert> {
    check_encryption_key(leaf)?;
    let extension = leaf
        .extensions()
        .unknown(crate::DEVICE_CERT_EXTENSION)
        .ok_or(RuleError::Refused("a leaf without a certificate"))?;
    let cert = DeviceCert::parse(&extension.0)
        .map_err(|_| RuleError::Refused("a leaf with a bad certificate"))?;
    let fields = cert.fields();
    if !crate::same(leaf.signature_key().as_slice(), &fields.signature_key) {
        return Err(RuleError::Refused("a certificate of another signature key"));
    }
    let identity = BasicCredential::try_from(leaf.credential().clone())
        .map_err(|_| RuleError::Refused("a leaf without a basic credential"))?;
    if identity.identity() != fields.device_id {
        return Err(RuleError::Refused("a certificate of another device"));
    }
    let entry = roster.get(&fields.account_id).ok_or(RuleError::Refused(
        "a device of an account outside the roster",
    ))?;
    if entry.account_key_version != fields.account_key_version {
        return Err(RuleError::Refused(
            "a device certified by an old account key",
        ));
    }
    cert.check(&fields.account_id, &entry.account_key)
        .map_err(|_| RuleError::Refused("a device not certified by the pinned account key"))?;
    if matches!(fields.kind, DeviceKind::Agent(_)) && !roster.admits_agent(&fields.device_id) {
        return Err(RuleError::Refused("an agent the roster does not admit"));
    }
    Ok(cert)
}

/// The length of a leaf's HPKE encryption key. OpenMLS gives no access to its bytes; its encoding is those bytes behind
/// their length (RFC 9420, 2.1.2).
fn encryption_key_bytes(leaf: &LeafNode) -> Result<usize> {
    use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
    const BAD: RuleError = RuleError::Refused("a leaf with a bad encryption key");
    let encoded = leaf
        .encryption_key()
        .tls_serialize_detached()
        .map_err(|_| BAD)?;
    let key = VLBytes::tls_deserialize_exact(&encoded).map_err(|_| BAD)?;
    Ok(key.as_slice().len())
}

/// A leaf's encryption key has the length of the suite's HPKE public keys ([`crate::HPKE_PUBLIC_KEY_BYTES`]): whoever
/// commits next encrypts to it, and one of another length is no key of the suite.
pub fn check_encryption_key(leaf: &LeafNode) -> Result<()> {
    if encryption_key_bytes(leaf)? != crate::HPKE_PUBLIC_KEY_BYTES {
        return Err(RuleError::Refused(
            "a leaf with an encryption key of the wrong length",
        ));
    }
    Ok(())
}

/// The extensions a leaf lists among its capabilities: what its device's build knows of Zeyt's groups. It fits a group
/// of a purpose when all of [`crate::required_extensions`] are there.
pub fn listed_extensions(leaf: &LeafNode) -> Vec<u16> {
    leaf.capabilities()
        .extensions()
        .iter()
        .map(|extension| u16::from(*extension))
        .collect()
}

/// A key package's init key has the length of the suite's HPKE public keys ([`crate::HPKE_PUBLIC_KEY_BYTES`]): whoever
/// adds the package encrypts the welcome to it. Its leaf is [`check_leaf`]'s to check.
pub fn check_init_key(package: &KeyPackage) -> Result<()> {
    if package.hpke_init_key().as_slice().len() != crate::HPKE_PUBLIC_KEY_BYTES {
        return Err(RuleError::Refused(
            "a key package with an init key of the wrong length",
        ));
    }
    Ok(())
}

/// The certificate of the leaf at `index` in `group`.
pub fn cert_at(group: &PublicGroup, index: LeafNodeIndex) -> Result<DeviceCert> {
    let leaf = group
        .leaf(index)
        .ok_or(RuleError::Refused("a leaf outside the group"))?;
    let extension = leaf
        .extensions()
        .unknown(crate::DEVICE_CERT_EXTENSION)
        .ok_or(RuleError::Refused("a leaf without a certificate"))?;
    DeviceCert::parse(&extension.0).map_err(|_| RuleError::Refused("a leaf with a bad certificate"))
}

/// The account of the leaf at `index` in `group`, by its certificate.
pub fn account_at(group: &PublicGroup, index: LeafNodeIndex) -> Result<String> {
    Ok(cert_at(group, index)?.fields().account_id.clone())
}

/// Checks a staged commit of `sender` against the group as it is now, and against nothing else: what one member knows
/// and another does not yet would leave them in different groups (RFC 9750, 6.4). A device that learned of a
/// revocation may be reading what that device did before it (RFC 9420, 5.3.2): it takes that too, then removes the
/// device.
pub fn check_commit(
    group: &PublicGroup,
    staged: &StagedCommit,
    sender: &Sender,
    server_key: &[u8],
) -> Result<()> {
    if group.ciphersuite() != crate::CIPHERSUITE
        || group.group_context().protocol_version() != ProtocolVersion::Mls10
    {
        return Err(RuleError::Refused("a group of another suite or version"));
    }
    let old = roster_of(group.group_context().extensions())?;
    let new = roster_of(staged.group_context().extensions())?;
    check_external_senders(staged.group_context().extensions(), server_key)?;
    check_requirements(staged.group_context().extensions(), &new)?;
    let expected_extensions = crate::context_extensions(&new, server_key)?;
    if staged.group_context().extensions() != &expected_extensions {
        return Err(RuleError::Refused(
            "a group context with unexpected extensions",
        ));
    }
    if new.purpose() != old.purpose() {
        return Err(RuleError::Refused("a group's purpose changed"));
    }
    // An account key is replaced only by a newer one, and the replaced key stays in the entry's history.
    let mut rekeyed: Vec<&str> = Vec::new();
    for was in old.accounts() {
        let Some(is) = new.get(&was.account_id) else {
            continue;
        };
        if was.account_key == is.account_key && was.account_key_version == is.account_key_version {
            if was.previous_keys != is.previous_keys {
                return Err(RuleError::Refused("an account's key history changed"));
            }
        } else if new.purpose() == crate::Purpose::Group && was.is_returned_as(is)
            || new.purpose() != crate::Purpose::Group && was.is_rekeyed_to(is)
        {
            // In a group chat a new key comes as someone new: with the old join number it would be handed the keys of
            // what was written before it came.
            rekeyed.push(&was.account_id);
        } else {
            return Err(RuleError::Refused(
                "an account key replaced without its history",
            ));
        }
    }
    // A brand-new account starts with no fabricated key history (prevents author impersonation via previous_keys).
    for is in new.accounts() {
        if old.get_author(&is.account_id).is_none() && !is.previous_keys.is_empty() {
            return Err(RuleError::Refused("a new account with fabricated key history"));
        }
    }

    // Strict allowlist of proposal types: prevents PSK/ReInit/SelfRemove/Custom bricking and server overreach.
    for queued in staged.queued_proposals() {
        let allowed = match (queued.sender(), queued.proposal()) {
            (Sender::External(_), Proposal::Remove(_)) => true,
            (Sender::Member(_), Proposal::Update(_) | Proposal::Remove(_)) => true,
            (Sender::Member(by), Proposal::Add(_) | Proposal::GroupContextExtensions(_)) => {
                *sender == Sender::Member(*by)
            }
            (
                Sender::NewMemberCommit,
                Proposal::ExternalInit(_) | Proposal::Remove(_),
            ) => true,
            _ => false,
        };
        if !allowed {
            return Err(RuleError::Refused("a proposal the rules do not allow"));
        }
        if matches!(queued.proposal(), Proposal::GroupContextExtensions(_)) && new == old {
            return Err(RuleError::Refused(
                "group context extensions changed without a roster change",
            ));
        }
    }

    let removed: Vec<LeafNodeIndex> = staged
        .remove_proposals()
        .map(|queued| queued.remove_proposal().removed())
        .collect();
    // The leaves each removed by a proposal of a non-agent device of its own account: someone leaving.
    let mut by_own: Vec<LeafNodeIndex> = Vec::new();
    for queued in staged.remove_proposals() {
        if let Sender::Member(by) = queued.sender() {
            let proposer = cert_at(group, *by)?;
            if matches!(proposer.fields().kind, DeviceKind::Agent(_)) {
                continue;
            }
            let target = queued.remove_proposal().removed();
            if proposer.fields().account_id == account_at(group, target)? {
                by_own.push(target);
            }
        }
    }

    match sender {
        Sender::Member(index) => {
            let author_cert = cert_at(group, *index)?;
            let author = author_cert.fields().account_id.clone();
            let is_agent = matches!(author_cert.fields().kind, DeviceKind::Agent(_));
            let role = old
                .get(&author)
                .ok_or(RuleError::Refused("an author outside the roster"))?
                .role;
            // An admitted agent never inherits its owner/admin's membership powers.
            if is_agent {
                if new != old {
                    return Err(RuleError::Refused("an agent changed the roster"));
                }
                if staged.add_proposals().next().is_some() {
                    return Err(RuleError::Refused("an agent added devices"));
                }
            }
            // Nobody replaces their own account key from inside a group: whoever holds a device of the old key
            // would hand the group to a key of their choosing.
            if rekeyed.contains(&author.as_str()) {
                return Err(RuleError::Refused(
                    "an author replaced their own account key",
                ));
            }
            if new != old {
                if new.purpose() == crate::Purpose::Group {
                    check_group_change(group, &old, &new, &author, &removed)?;
                    check_succession(group, &old, &new, &author)?;
                }
                check_roster_change(
                    group, &old, &new, &author, role, &removed, &by_own, &rekeyed,
                )?;
            }
            // A member removes its own devices or what the server proposed, or takes the proposals of a member who
            // leaves (removing its own devices); owners and admins remove anyone except the owner's devices.
            for remove in staged.remove_proposals() {
                let target_leaf = remove.remove_proposal().removed();
                let target = cert_at(group, target_leaf)?;
                let fields = target.fields();
                let proposer = match remove.sender() {
                    Sender::Member(by) => Some((*by, cert_at(group, *by)?)),
                    _ => None,
                };
                if let Some((by, proposer_cert)) = &proposer
                    && matches!(proposer_cert.fields().kind, DeviceKind::Agent(_))
                    && target_leaf != *by
                {
                    return Err(RuleError::Refused("an agent removed another device"));
                }
                // Of an owner (in a group chat or folder), only the owner's own devices, another owner, or the server
                // take devices out: an admin (even committing a member's proposal) does not.
                if old.get(&fields.account_id).map(|e| e.role) == Some(crate::Role::Owner)
                    && let Some((_, proposer_cert)) = &proposer
                    && proposer_cert.fields().account_id != fields.account_id
                    && role.manages()
                    && (role != crate::Role::Owner
                        || old.get(&proposer_cert.fields().account_id).map(|e| e.role)
                            != Some(crate::Role::Owner))
                {
                    return Err(RuleError::Refused("an admin removed the owner's device"));
                }
                if matches!(remove.sender(), Sender::External(_)) {
                    continue;
                }
                if !is_agent && role.manages() {
                    continue;
                }
                if let Some((by, proposer_cert)) = &proposer
                    && ((!matches!(proposer_cert.fields().kind, DeviceKind::Agent(_))
                        && proposer_cert.fields().account_id == fields.account_id)
                        || (matches!(proposer_cert.fields().kind, DeviceKind::Agent(_))
                            && target_leaf == *by))
                {
                    continue;
                }
                // The devices of a replaced key leave with it.
                let is_rekeyed = rekeyed.contains(&fields.account_id.as_str());
                if (!is_agent && fields.account_id == author) || is_rekeyed {
                    continue;
                }
                return Err(RuleError::Refused("a member removed someone else's device"));
            }
        }
        Sender::NewMemberCommit => {
            if !removed.is_empty() {
                return Err(RuleError::Refused(
                    "an external commit that removes devices",
                ));
            }
            // A device of an account already in the roster joins by itself; it changes nothing else.
            if new != old {
                return Err(RuleError::Refused(
                    "an external commit that changes the roster",
                ));
            }
            if staged.add_proposals().next().is_some() {
                return Err(RuleError::Refused("an external commit that adds others"));
            }
        }
        _ => {
            return Err(RuleError::Refused(
                "a commit by a sender that may not commit",
            ));
        }
    }

    // Every leaf the commit brings in or changes must be a certified device of the new roster, and an Update /
    // UpdatePath keeps the exact same device identity (account, device id, signature key, kind).
    for add in staged.add_proposals() {
        let package = add.add_proposal().key_package();
        check_init_key(package)?;
        check_leaf(package.leaf_node(), &new)?;
    }
    for update in staged.update_proposals() {
        let updated = check_leaf(update.update_proposal().leaf_node(), &new)?;
        let Sender::Member(by) = update.sender() else {
            return Err(RuleError::Refused("an update not by a member"));
        };
        check_same_device(&cert_at(group, *by)?, &updated)?;
    }
    if let Some(leaf) = staged.update_path_leaf_node() {
        let updated = check_leaf(leaf, &new)?;
        match sender {
            Sender::Member(index) => check_same_device(&cert_at(group, *index)?, &updated)?,
            Sender::NewMemberCommit => check_new_device(group, &removed, &updated)?,
            _ => {}
        }
    }
    // Leaves that stay must still belong to the roster: an account leaves the roster only with all its devices, and an
    // unadmitted agent cannot stay behind.
    for member in group.members() {
        if removed.contains(&member.index) {
            continue;
        }
        let cert = cert_at(group, member.index)?;
        let fields = cert.fields();
        let (Some(was), Some(is)) = (old.get(&fields.account_id), new.get(&fields.account_id))
        else {
            return Err(RuleError::Refused(
                "an account left the roster with devices in the group",
            ));
        };
        if was.account_key != is.account_key || was.account_key_version != is.account_key_version {
            return Err(RuleError::Refused(
                "an account key changed under its devices",
            ));
        }
        if matches!(fields.kind, DeviceKind::Agent(_)) && !new.admits_agent(&fields.device_id) {
            return Err(RuleError::Refused(
                "an agent left the roster with its device in the group",
            ));
        }
    }
    Ok(())
}

/// An Update or UpdatePath refreshes HPKE encryption keys, never swapping a leaf to another device or key.
fn check_same_device(before: &DeviceCert, after: &DeviceCert) -> Result<()> {
    let a = before.fields();
    let b = after.fields();
    if a.account_id != b.account_id
        || a.device_id != b.device_id
        || !crate::same(&a.signature_key, &b.signature_key)
        || a.kind != b.kind
    {
        return Err(RuleError::Refused("an update changed the leaf's device"));
    }
    Ok(())
}

/// A device that joins by itself is not in the group already, by its signature key or as the same device of its
/// account. MLS wants signature keys unique only of what an `Add` brings (RFC 9420, 12.2): a second leaf of one key
/// would pass, every later join would fail on the tree it leaves, and removing the device would take one leaf of two.
fn check_new_device(
    group: &PublicGroup,
    removed: &[LeafNodeIndex],
    joining: &DeviceCert,
) -> Result<()> {
    let new = joining.fields();
    for member in group.members() {
        if removed.contains(&member.index) {
            continue;
        }
        let cert = cert_at(group, member.index)?;
        let old = cert.fields();
        if crate::same(&old.signature_key, &new.signature_key)
            || (old.account_id == new.account_id && old.device_id == new.device_id)
        {
            return Err(RuleError::Refused(
                "an external commit by a device already in the group",
            ));
        }
    }
    Ok(())
}

/// A roster change by an author with `role`: owners and admins change anything (an owner stays); anyone may drop an
/// account whose devices all leave in this commit (someone who left or was removed by the server); a member of a
/// personal chat may replace the other's account key.
#[allow(clippy::too_many_arguments)]
fn check_roster_change(
    group: &PublicGroup,
    old: &Roster,
    new: &Roster,
    author: &str,
    role: crate::Role,
    removed: &[LeafNodeIndex],
    by_own: &[LeafNodeIndex],
    rekeyed: &[&str],
) -> Result<()> {
    // In a group chat with no one left to manage it, the member who joined first makes themselves an admin; `check_group_change` has checked that they may.
    let promoted = |entry: &crate::RosterEntry| {
        entry.account_id == author
            && entry.role == crate::Role::Admin
            && old
                .get(author)
                .is_some_and(|was| was.role == crate::Role::Member)
    };
    if role.manages() {
        // An admin does not make, unmake, or rekey owners.
        fn owners(roster: &Roster) -> Vec<&crate::RosterEntry> {
            roster
                .accounts()
                .iter()
                .filter(|entry| entry.role == crate::Role::Owner)
                .collect()
        }
        if role != crate::Role::Owner && owners(old) != owners(new) && !succeeds(old, new, author) {
            return Err(RuleError::Refused("an admin changed the owners"));
        }
        return Ok(());
    }
    // Taking over from an owner with no device left; `check_succession` has checked all of it.
    if succeeds(old, new, author) {
        return Ok(());
    }
    // A member: only drops, of accounts that keep no device in the group.
    if new.agents() != old.agents() {
        return Err(RuleError::Refused("a member changed the agents"));
    }
    for entry in new.accounts() {
        // In a personal chat one of the two replaces the other's key; `check_commit` has checked the replacement itself and that the author's own key stays.
        let rekey = old.purpose() == crate::Purpose::Conversation
            && rekeyed.contains(&entry.account_id.as_str());
        let promotion = old.purpose() == crate::Purpose::Group && promoted(entry);
        if old.get(&entry.account_id) != Some(entry) && !rekey && !promotion {
            return Err(RuleError::Refused("a member added or changed an account"));
        }
    }
    for entry in old.accounts() {
        if new.get(&entry.account_id).is_some() {
            continue;
        }
        for member in group.members() {
            if account_at(group, member.index)? != entry.account_id {
                continue;
            }
            if !removed.contains(&member.index) {
                return Err(RuleError::Refused(
                    "a member dropped an account that keeps devices",
                ));
            }
            // An owner or admin leaves only by their own proposals; the server's word does not take them out.
            if entry.role.manages() && !by_own.contains(&member.index) {
                return Err(RuleError::Refused(
                    "a member dropped an owner or admin who did not leave",
                ));
            }
        }
        // One with no device left at all is the server's word alone.
        if entry.role.manages()
            && !group
                .members()
                .any(|m| account_at(group, m.index).is_ok_and(|a| a == entry.account_id))
        {
            return Err(RuleError::Refused(
                "a member dropped an owner or admin who did not leave",
            ));
        }
    }
    Ok(())
}

/// What a group chat's roster may become in one commit, whoever makes it: join numbers are kept,
/// and a new or returning account gets one above every number given before; an account that leaves becomes a former
/// with the keys it had; a former stays as it was or comes back, with its keys still in its history. A member makes
/// themselves an admin only when no owner or admin keeps a device in the group and they joined first of those who do.
fn check_group_change(
    group: &PublicGroup,
    old: &Roster,
    new: &Roster,
    author: &str,
    removed: &[LeafNodeIndex],
) -> Result<()> {
    if new.joins() < old.joins() {
        return Err(RuleError::Refused("join numbers went back"));
    }
    let fresh = |joined: u32| joined > old.joins() && joined <= new.joins();
    let mut joining_numbers: Vec<u32> = Vec::new();
    for was in old.accounts() {
        match new.get(&was.account_id) {
            Some(is) if fresh(is.joined) && was.is_returned_as(is) => {
                joining_numbers.push(is.joined);
            }
            Some(is) if is.joined != was.joined => {
                return Err(RuleError::Refused("a join number changed"));
            }
            Some(_) => {}
            None => {
                let kept = new
                    .formers()
                    .iter()
                    .any(|entry| entry.account_id == was.account_id);
                if !kept || new.get_author(&was.account_id) != Some(was) {
                    return Err(RuleError::Refused(
                        "an account left without staying a former",
                    ));
                }
            }
        }
    }
    for was in old.formers() {
        if let Some(is) = new.get(&was.account_id) {
            let same_key = is.history() == was.history();
            let rekeyed_once = is.previous_keys == was.history()
                && is.account_key_version > was.account_key_version
                && !was.has_key(&is.account_key);
            if !fresh(is.joined) || (!same_key && !rekeyed_once) {
                return Err(RuleError::Refused("a former came back with another past"));
            }
            joining_numbers.push(is.joined);
        } else if new.get_author(&was.account_id) != Some(was) {
            return Err(RuleError::Refused("a former changed"));
        }
    }
    for is in new.accounts() {
        let known = old.get_author(&is.account_id).is_some();
        if !known {
            if !fresh(is.joined) {
                return Err(RuleError::Refused(
                    "a new account without a new join number",
                ));
            }
            joining_numbers.push(is.joined);
        }
    }
    // Join numbers must be contiguous from old.joins() + 1 with no gaps or phantom jumps (prevents u32::MAX freeze).
    joining_numbers.sort_unstable();
    let expected_joins = old
        .joins()
        .checked_add(u32::try_from(joining_numbers.len()).unwrap_or(u32::MAX));
    let contiguous = expected_joins == Some(new.joins())
        && joining_numbers
            .iter()
            .enumerate()
            .all(|(offset, &number)| number == old.joins() + 1 + offset as u32);
    if !contiguous {
        return Err(RuleError::Refused("join numbers skipped or jumped"));
    }
    for is in new.formers() {
        if old.get_author(&is.account_id).is_none() {
            return Err(RuleError::Refused("a former that was never here"));
        }
    }

    // The ring is handed on from the version made at the last join: every member must agree where that is.
    let epoch = group.group_context().epoch().as_u64() + 1;
    let join_epoch_ok = if new.joins() > old.joins() {
        new.join_epoch() == epoch
    } else {
        new.join_epoch() == old.join_epoch()
    };
    if !join_epoch_ok {
        return Err(RuleError::Refused("a join epoch that is not this commit's"));
    }

    // A role the author gave themselves: only the promotion of the rules, and nothing else of anyone's role.
    let (Some(was), Some(is)) = (old.get(author), new.get(author)) else {
        return Ok(());
    };
    if was.role == crate::Role::Member
        && is.role != crate::Role::Member
        && !succeeds(old, new, author)
    {
        if is.role != crate::Role::Admin {
            return Err(RuleError::Refused("a member made themselves an owner"));
        }
        let with_devices = accounts_with_devices(group, removed)?;
        // An owner or admin in the roster manages it, devices or not: the server takes devices out, not roles.
        let managed = new
            .accounts()
            .iter()
            .any(|entry| entry.account_id != author && entry.role.manages());
        let first = old
            .accounts()
            .iter()
            .filter(|entry| with_devices.contains(&entry.account_id))
            .min_by_key(|entry| entry.joined)
            .map(|entry| entry.account_id.as_str());
        if managed || first != Some(author) {
            return Err(RuleError::Refused("a member made themselves an admin"));
        }
        let others_kept = new.accounts().iter().all(|entry| {
            entry.account_id == author
                || old.get(&entry.account_id).map(|e| e.role) == Some(entry.role)
        });
        if !others_kept {
            return Err(RuleError::Refused("a promotion that changes other roles"));
        }
    }
    Ok(())
}

/// Whether the commit is the one that ends an owner's replacement: `author` is the successor and takes the ownership,
/// the owner becomes a member, and nothing else changes.
fn succeeds(old: &Roster, new: &Roster, author: &str) -> bool {
    old.succession()
        .is_some_and(|under_way| under_way.successor == author)
        && old.succeeded().is_ok_and(|expected| &expected == new)
}

/// The replacement of a group chat's owner, in two commits. The first names the successor for
/// everyone to see; only the second gives them the ownership, and only while the owner has no device in the group. How
/// long it takes between them is the server's to enforce: MLS has no clock, and members that judged the time by their
/// own would end up in different groups.
fn check_succession(group: &PublicGroup, old: &Roster, new: &Roster, author: &str) -> Result<()> {
    if succeeds(old, new, author) {
        // The leaves before the commit: one that takes out the owner's last device does not also replace them.
        let owner = old.owner().map(|entry| entry.account_id.as_str());
        if accounts_with_devices(group, &[])?
            .iter()
            .any(|id| Some(id.as_str()) == owner)
        {
            return Err(RuleError::Refused("an owner with a device was replaced"));
        }
        return Ok(());
    }
    let carried = new.succession_from(old);
    if new.succession() == carried.as_ref() {
        return Ok(());
    }
    let Some(begun) = new.succession() else {
        // Called off: by the owner, an admin, or whoever was to take over.
        let manages = old.get(author).is_some_and(|entry| entry.role.manages());
        let own = old
            .succession()
            .is_some_and(|under_way| under_way.successor == author);
        if manages || own {
            return Ok(());
        }
        return Err(RuleError::Refused(
            "a member called off the owner's replacement",
        ));
    };
    let alone = old.succession().is_none()
        && old
            .with_succession(Some(begun.clone()))
            .is_ok_and(|expected| &expected == new);
    if !alone
        || begun.successor != author
        || begun.epoch != group.group_context().epoch().as_u64() + 1
        || !old.may_succeed(&accounts_with_devices(group, &[])?, author)
    {
        return Err(RuleError::Refused(
            "an owner's replacement begun against the rules",
        ));
    }
    Ok(())
}

/// The accounts that keep a device in the group after this commit's removals.
fn accounts_with_devices(group: &PublicGroup, removed: &[LeafNodeIndex]) -> Result<Vec<String>> {
    let mut accounts = Vec::new();
    for member in group.members() {
        if removed.contains(&member.index) {
            continue;
        }
        let account = account_at(group, member.index)?;
        if !accounts.contains(&account) {
            accounts.push(account);
        }
    }
    Ok(accounts)
}

/// A group that holds chat records — a personal chat, an account's own group — requires of every leaf the format of
/// those records ([`crate::CONTENT_V1_EXTENSION`]), and no commit takes the requirement away.
pub fn check_requirements(extensions: &Extensions<GroupContext>, roster: &Roster) -> Result<()> {
    if roster.purpose() == crate::Purpose::Folder {
        return Ok(());
    }
    let requires = |extension: u16| {
        extensions.required_capabilities().is_some_and(|required| {
            required
                .extension_types()
                .contains(&ExtensionType::Unknown(extension))
        })
    };
    // A group chat also requires its own rules, so a build that does not keep them never joins.
    let group_ok = roster.purpose() != crate::Purpose::Group || requires(crate::GROUP_V1_EXTENSION);
    if requires(crate::CONTENT_V1_EXTENSION) && group_ok {
        Ok(())
    } else {
        Err(RuleError::Refused(
            "a chat that does not require its records' format",
        ))
    }
}

/// The group's external senders are exactly the server's key: a group made with another is not ours.
pub fn check_external_senders(
    extensions: &Extensions<GroupContext>,
    server_key: &[u8],
) -> Result<()> {
    let senders = extensions.external_senders().ok_or(RuleError::Refused(
        "a group without the server as external sender",
    ))?;
    let expected = crate::server_sender(server_key);
    let ok = senders.len() == 1 && senders.first() == Some(&expected);
    if ok {
        Ok(())
    } else {
        Err(RuleError::Refused("a group with other external senders"))
    }
}

/// Checks a whole group a device is about to join (a Welcome or an external commit): its roster, its server, and every
/// leaf; and that the roster pins this device's own account key. A revoked device may still be in it.
pub fn check_group(group: &PublicGroup, own: &DeviceCert, server_key: &[u8]) -> Result<Roster> {
    if group.ciphersuite() != crate::CIPHERSUITE
        || group.group_context().protocol_version() != ProtocolVersion::Mls10
    {
        return Err(RuleError::Refused("a group of another suite or version"));
    }
    let roster = roster_of(group.group_context().extensions())?;
    check_external_senders(group.group_context().extensions(), server_key)?;
    check_requirements(group.group_context().extensions(), &roster)?;
    let expected_extensions = crate::context_extensions(&roster, server_key)?;
    if group.group_context().extensions() != &expected_extensions {
        return Err(RuleError::Refused(
            "a group context with unexpected extensions",
        ));
    }
    if group.group_context().epoch().as_u64() == 0 {
        if roster
            .accounts()
            .iter()
            .any(|entry| !entry.previous_keys.is_empty())
        {
            return Err(RuleError::Refused(
                "a new group with fabricated key history",
            ));
        }
        if !roster.formers().is_empty() || roster.join_epoch() != 0 {
            return Err(RuleError::Refused(
                "a new group with fabricated roster history",
            ));
        }
    }
    let mine = roster
        .get(&own.fields().account_id)
        .ok_or(RuleError::Refused(
            "a group whose roster lacks this account",
        ))?;
    if mine.account_key != *own.account_key() {
        return Err(RuleError::Refused(
            "a group that pins another key for this account",
        ));
    }
    for member in group.members() {
        let leaf = group
            .leaf(member.index)
            .ok_or(RuleError::Refused("a member without a leaf"))?;
        check_leaf(leaf, &roster)?;
    }
    Ok(roster)
}
