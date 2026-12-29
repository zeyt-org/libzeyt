// SPDX-License-Identifier: Apache-2.0
//! zeyt-keys as the protocol uses it, including what a server in the middle would try.
#![allow(clippy::unwrap_used)]

use proptest::prelude::*;
use zeyt_keys::link::{self, CodeExchange, CodeSide, LinkOffer, LinkQr, LinkRequest};
use zeyt_keys::recovery::{self, BackupContents, BackupParams, PasskeySecret, RecoveryCode};
use zeyt_keys::{
    AccountPublic, AccountSecret, AgentMode, DeviceCert, DeviceCertFields, DeviceKind, KeyError,
    Revocation, SafetyNumber,
};

const ACCOUNT: &str = "acc_0123456789abcdefghijklmnopqrstu";
const CHEAP: BackupParams = BackupParams {
    memory_kib: 8 * 1024,
    passes: 1,
    lanes: 1,
};

fn fields(kind: DeviceKind) -> DeviceCertFields {
    DeviceCertFields {
        account_id: ACCOUNT.to_owned(),
        account_key_version: 1,
        device_id: [7; 16],
        signature_key: [9; 32],
        kind,
        created_at: 1_795_800_000,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn a_certificate_reads_back_and_checks_against_the_pinned_key() {
    let account = AccountSecret::generate().unwrap();
    for kind in [
        DeviceKind::Full,
        DeviceKind::Web,
        DeviceKind::Agent(AgentMode::Local),
        DeviceKind::Agent(AgentMode::Cloud),
    ] {
        let cert = DeviceCert::issue(&account, fields(kind)).unwrap();
        let read = DeviceCert::parse(cert.to_bytes()).unwrap();
        assert_eq!(read, cert);
        assert_eq!(read.fields().kind, kind);
        read.check(ACCOUNT, &account.public()).unwrap();
    }
}

#[test]
fn a_certificate_of_another_key_or_account_does_not_pass_the_check() {
    let account = AccountSecret::generate().unwrap();
    let server = AccountSecret::generate().unwrap();
    // The server signs a certificate with a key of its own: it is valid by itself, but not under the pinned key.
    let forged = DeviceCert::issue(&server, fields(DeviceKind::Full)).unwrap();
    let forged = DeviceCert::parse(forged.to_bytes()).unwrap();
    assert_eq!(
        forged.check(ACCOUNT, &account.public()),
        Err(KeyError::Mismatch("account key"))
    );
    let cert = DeviceCert::issue(&account, fields(DeviceKind::Full)).unwrap();
    assert_eq!(
        cert.check("acc_someone_else", &account.public()),
        Err(KeyError::Mismatch("account"))
    );
}

#[test]
fn every_changed_byte_of_a_certificate_is_caught() {
    let account = AccountSecret::generate().unwrap();
    let bytes = DeviceCert::issue(&account, fields(DeviceKind::Full))
        .unwrap()
        .to_bytes()
        .to_vec();
    for index in 0..bytes.len() {
        let mut changed = bytes.clone();
        changed[index] ^= 0x01;
        assert!(DeviceCert::parse(&changed).is_err(), "byte {index}");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(DeviceCert::parse(&longer).is_err());
    assert!(DeviceCert::parse(&bytes[..bytes.len() - 1]).is_err());
}

#[test]
fn a_revocation_names_its_device_and_is_not_a_certificate() {
    let account = AccountSecret::generate().unwrap();
    let cert = DeviceCert::issue(&account, fields(DeviceKind::Full)).unwrap();
    let revocation = Revocation::issue(&account, ACCOUNT, 1, [7; 16], 1_795_900_000).unwrap();
    let read = Revocation::parse(revocation.to_bytes()).unwrap();
    assert_eq!(read, revocation);
    assert!(cert.is_revoked_by(&read));
    let other = Revocation::issue(&account, ACCOUNT, 1, [8; 16], 1_795_900_000).unwrap();
    assert!(!cert.is_revoked_by(&other));
    // Both start alike; the labels keep one from reading as the other.
    assert!(DeviceCert::parse(revocation.to_bytes()).is_err());
    assert!(Revocation::parse(cert.to_bytes()).is_err());
}

#[test]
fn both_people_see_the_same_safety_number() {
    let alice = AccountSecret::generate().unwrap().public();
    let bob = AccountSecret::generate().unwrap().public();
    let from_alice = SafetyNumber::new("alice", &alice, "bob", &bob).unwrap();
    let from_bob = SafetyNumber::new("bob", &bob, "alice", &alice).unwrap();
    assert_eq!(from_alice.digits(), from_bob.digits());
    assert_ne!(from_alice.qr(), from_bob.qr());
    assert_eq!(from_alice.digits().len(), 60);
    assert!(from_alice.digits().bytes().all(|b| b.is_ascii_digit()));
    assert!(from_bob.matches_qr(from_alice.qr()).unwrap());
    assert!(from_alice.matches_qr(from_bob.qr()).unwrap());
    // Scanning a reflection of one's own QR never passes as the other person's.
    assert!(!from_alice.matches_qr(from_alice.qr()).unwrap());
    assert!(!from_bob.matches_qr(from_bob.qr()).unwrap());

    // The server gave Bob another key for Alice: the QR differs.
    let swapped = AccountSecret::generate().unwrap().public();
    let attacked = SafetyNumber::new("bob", &bob, "alice", &swapped).unwrap();
    assert!(!attacked.matches_qr(from_alice.qr()).unwrap());
    assert!(attacked.matches_qr(b"not a safety number").is_err());

    // The QR as text, which cameras read reliably.
    assert!(from_alice.qr_text().starts_with("ZEYTSAFE1-"));
    assert!(from_bob.matches_qr_text(&from_alice.qr_text()).unwrap());
    assert!(!attacked.matches_qr_text(&from_alice.qr_text()).unwrap());
    assert!(from_bob.matches_qr_text("ZEYTLINK1-AAAA").is_err());
}

#[test]
fn a_full_device_links_by_qr_and_gets_the_account_key() {
    let account = AccountSecret::generate().unwrap();
    let request = LinkRequest {
        device_id: [1; 16],
        signature_key: [2; 32],
        kind: DeviceKind::Full,
    };
    let offer = LinkOffer::new(request).unwrap();

    // The QR travels by camera, the request by the relay.
    let scanned = LinkQr::parse_text(&offer.qr().to_text()).unwrap();
    assert_eq!(&scanned, offer.qr());
    let sealed = link::approve(&scanned, offer.request_bytes(), &account, ACCOUNT, 3, 100).unwrap();

    let linked = offer.accept(&sealed, ACCOUNT).unwrap();
    assert_eq!(
        linked.account.as_ref().map(AccountSecret::public),
        Some(account.public())
    );
    let cert = linked.cert;
    cert.check(ACCOUNT, &account.public()).unwrap();
    assert_eq!(cert.fields().device_id, [1; 16]);
    assert_eq!(cert.fields().account_key_version, 3);
}

#[test]
fn a_browser_links_without_the_account_key() {
    let account = AccountSecret::generate().unwrap();
    let offer = LinkOffer::new(LinkRequest {
        device_id: [1; 16],
        signature_key: [2; 32],
        kind: DeviceKind::Web,
    })
    .unwrap();
    let sealed =
        link::approve(offer.qr(), offer.request_bytes(), &account, ACCOUNT, 1, 100).unwrap();
    let linked = offer.accept(&sealed, ACCOUNT).unwrap();
    assert!(linked.account.is_none());
    assert_eq!(linked.cert.fields().kind, DeviceKind::Web);
}

#[test]
fn an_agent_is_not_linked() {
    let request = LinkRequest {
        device_id: [1; 16],
        signature_key: [2; 32],
        kind: DeviceKind::Agent(AgentMode::Local),
    };
    assert_eq!(
        LinkOffer::new(request).unwrap_err(),
        KeyError::Invalid("linked device kind")
    );
}

#[test]
fn the_server_cannot_swap_the_request_or_open_the_grant() {
    let account = AccountSecret::generate().unwrap();
    let offer = LinkOffer::new(LinkRequest {
        device_id: [1; 16],
        signature_key: [2; 32],
        kind: DeviceKind::Full,
    })
    .unwrap();

    // The relay hands the old device the server's own device instead.
    let server_device = LinkOffer::new(LinkRequest {
        device_id: [6; 16],
        signature_key: [6; 32],
        kind: DeviceKind::Full,
    })
    .unwrap();
    assert_eq!(
        link::approve(
            offer.qr(),
            server_device.request_bytes(),
            &account,
            ACCOUNT,
            1,
            100
        ),
        Err(KeyError::Mismatch("link request"))
    );

    // The grant for the real device opens nowhere else, and not when changed.
    let sealed =
        link::approve(offer.qr(), offer.request_bytes(), &account, ACCOUNT, 1, 100).unwrap();
    assert_eq!(
        server_device.accept(&sealed, ACCOUNT).unwrap_err(),
        KeyError::BadCode
    );
    let mut changed = sealed.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    assert_eq!(
        offer.accept(&changed, ACCOUNT).unwrap_err(),
        KeyError::BadCode
    );
    // A grant for the right device but another account (the person signed in elsewhere) is refused.
    assert_eq!(
        offer.accept(&sealed, "acc_other").unwrap_err(),
        KeyError::Mismatch("account")
    );

    // K1: The relay knows link_id and request_bytes, but NOT the QR secret, so it cannot forge a grant with its own
    // account key without scanning the QR or completing the SPAKE2 code exchange.
    let attacker_account = AccountSecret::generate().unwrap();
    let mut forged_qr_bytes = offer.qr().to_bytes();
    let secret_start = forged_qr_bytes.len() - 32;
    forged_qr_bytes[secret_start] ^= 0xff;
    let forged_qr = LinkQr::parse(&forged_qr_bytes).unwrap();
    let forged_grant = link::approve(
        &forged_qr,
        offer.request_bytes(),
        &attacker_account,
        ACCOUNT,
        1,
        100,
    )
    .unwrap();
    assert_eq!(
        offer.accept(&forged_grant, ACCOUNT).unwrap_err(),
        KeyError::BadCode
    );
}

#[test]
fn external_signing_rejects_nul_in_label() {
    let account = AccountSecret::generate().unwrap();
    assert_eq!(
        account.sign_external("zeyt-drive-a\0b", b"body").unwrap_err(),
        KeyError::Invalid("label")
    );
    assert_eq!(
        account
            .public()
            .verify_external("zeyt-drive-a\0b", b"body", &[0; 64])
            .unwrap_err(),
        KeyError::Invalid("label")
    );
}

#[test]
fn an_eight_digit_code_carries_the_qr_when_there_is_no_camera() {
    let account = AccountSecret::generate().unwrap();
    let code = link::link_code().unwrap();
    assert_eq!(code.len(), 8);
    let session = b"relay-session-1";

    let (approver, to_new) = CodeExchange::start(&code, session, CodeSide::Approver).unwrap();
    let (new_device, to_old) = CodeExchange::start(&code, session, CodeSide::NewDevice).unwrap();
    let old_key = approver.finish(&to_old).unwrap();
    let new_key = new_device.finish(&to_new).unwrap();

    let offer = LinkOffer::new(LinkRequest {
        device_id: [1; 16],
        signature_key: [2; 32],
        kind: DeviceKind::Full,
    })
    .unwrap();
    let qr = old_key
        .open_qr(&new_key.seal_qr(offer.qr()).unwrap())
        .unwrap();
    let sealed = link::approve(&qr, offer.request_bytes(), &account, ACCOUNT, 1, 100).unwrap();
    assert!(offer.accept(&sealed, ACCOUNT).unwrap().account.is_some());
}

#[test]
fn a_six_digit_sign_in_code_carries_the_qr_too() {
    let account = AccountSecret::generate().unwrap();
    let code = link::sign_in_code().unwrap();
    assert_eq!(code.len(), 6);
    assert!(code.bytes().all(|b| b.is_ascii_digit()));
    let session = b"sign-in-link-round-1";
    let (approver, to_new) = CodeExchange::start(&code, session, CodeSide::Approver).unwrap();
    let (new_device, to_old) = CodeExchange::start(&code, session, CodeSide::NewDevice).unwrap();
    let old_key = approver.finish(&to_old).unwrap();
    let new_key = new_device.finish(&to_new).unwrap();
    let offer = LinkOffer::new(LinkRequest {
        device_id: [3; 16],
        signature_key: [4; 32],
        kind: DeviceKind::Web,
    })
    .unwrap();
    let qr = old_key
        .open_qr(&new_key.seal_qr(offer.qr()).unwrap())
        .unwrap();
    let sealed = link::approve(&qr, offer.request_bytes(), &account, ACCOUNT, 1, 100).unwrap();
    assert!(offer.accept(&sealed, ACCOUNT).unwrap().account.is_none());
    // Six digits never stand for eight: the same digits with two more are another code.
    let (approver, to_new) = CodeExchange::start("123456", session, CodeSide::Approver).unwrap();
    let (new_device, to_old) =
        CodeExchange::start("12345600", session, CodeSide::NewDevice).unwrap();
    let (old_key, new_key) = (
        approver.finish(&to_old).unwrap(),
        new_device.finish(&to_new).unwrap(),
    );
    assert_eq!(
        old_key
            .open_qr(&new_key.seal_qr(offer.qr()).unwrap())
            .unwrap_err(),
        KeyError::BadCode
    );
}

#[test]
fn a_wrong_code_or_another_session_opens_nothing() {
    let offer = LinkOffer::new(LinkRequest {
        device_id: [1; 16],
        signature_key: [2; 32],
        kind: DeviceKind::Full,
    })
    .unwrap();
    for (typed, session) in [("12345679", &b"s1"[..]), ("12345678", &b"s2"[..])] {
        let (approver, to_new) =
            CodeExchange::start("1234 5678", b"s1", CodeSide::Approver).unwrap();
        let (new_device, to_old) =
            CodeExchange::start(typed, session, CodeSide::NewDevice).unwrap();
        let old_key = approver.finish(&to_old).unwrap();
        let new_key = new_device.finish(&to_new).unwrap();
        assert_eq!(
            old_key
                .open_qr(&new_key.seal_qr(offer.qr()).unwrap())
                .unwrap_err(),
            KeyError::BadCode
        );
    }
    assert!(CodeExchange::start("1234567", b"s", CodeSide::Approver).is_err());
    assert!(CodeExchange::start("12345", b"s", CodeSide::Approver).is_err());
    assert!(CodeExchange::start("1234567a", b"s", CodeSide::Approver).is_err());
}

#[test]
fn a_recovery_code_reads_back_however_it_is_typed() {
    let code = RecoveryCode::generate().unwrap();
    let text = code.to_text();
    assert_eq!(text.len(), 32 + 7);
    assert_eq!(text.split('-').count(), 8);
    let typed = text.to_lowercase().replace('-', " ");
    let account = AccountSecret::generate().unwrap();
    let contents = BackupContents {
        account_id: ACCOUNT.to_owned(),
        account_key_version: 2,
        account,
        verified: vec![(
            "acc_bob".to_owned(),
            AccountSecret::generate().unwrap().public(),
        )],
    };
    let backup = recovery::seal_backup_with(&code, &contents, CHEAP).unwrap();
    let opened =
        recovery::open_backup(&RecoveryCode::parse(&typed).unwrap(), &backup, ACCOUNT).unwrap();
    assert_eq!(opened.account.public(), contents.account.public());
    assert_eq!(opened.account_key_version, 2);
    assert_eq!(opened.verified, contents.verified);
    assert!(RecoveryCode::parse("ABCD").is_err());
}

#[test]
fn a_backup_opens_only_with_its_code_for_its_account_unchanged() {
    let code = RecoveryCode::generate().unwrap();
    let contents = BackupContents {
        account_id: ACCOUNT.to_owned(),
        account_key_version: 1,
        account: AccountSecret::generate().unwrap(),
        verified: Vec::new(),
    };
    let backup = recovery::seal_backup_with(&code, &contents, CHEAP).unwrap();
    let wrong = RecoveryCode::generate().unwrap();
    assert_eq!(
        recovery::open_backup(&wrong, &backup, ACCOUNT).unwrap_err(),
        KeyError::BadCode
    );
    assert_eq!(
        recovery::open_backup(&code, &backup, "acc_other").unwrap_err(),
        KeyError::BadCode
    );
    let mut changed = backup.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    assert_eq!(
        recovery::open_backup(&code, &changed, ACCOUNT).unwrap_err(),
        KeyError::BadCode
    );
    // A server that rewrites the cost to exhaust the phone is stopped before Argon2 runs.
    let mut costly = backup.clone();
    costly[1..5].copy_from_slice(&(4 * 1024 * 1024u32).to_be_bytes());
    assert_eq!(
        recovery::open_backup(&code, &costly, ACCOUNT).unwrap_err(),
        KeyError::Invalid("backup parameters")
    );
    // A cheaper cost than the header says changes the associated data: the backup does not open.
    let mut cheaper = backup.clone();
    cheaper[5..9].copy_from_slice(&2u32.to_be_bytes());
    assert_eq!(
        recovery::open_backup(&code, &cheaper, ACCOUNT).unwrap_err(),
        KeyError::BadCode
    );
}

/// Fixed values the Swift and Kotlin tests compare against: Ed25519 and SHA-512 are deterministic, so the same seed
/// and fields give the same bytes on every platform. Checked against an independent Python implementation
/// (RFC 8032 §6 reference Ed25519 and hashlib SHA-512).
#[test]
fn vectors() {
    let alice = AccountSecret::from_seed(&[0x11; 32]).unwrap();
    let bob = AccountSecret::from_seed(&[0x22; 32]).unwrap();
    assert_eq!(
        hex(alice.public().as_bytes()),
        "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"
    );
    let cert = DeviceCert::issue(&alice, fields(DeviceKind::Full)).unwrap();
    assert_eq!(hex(cert.to_bytes()), CERT_VECTOR);
    let number = SafetyNumber::new("alice", &alice.public(), "bob", &bob.public()).unwrap();
    assert_eq!(number.digits(), SAFETY_VECTOR);
}

const CERT_VECTOR: &str = "01236163635f303132333435363738396162636465666768696a6b6c6d6e6f70717273747500000001d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c97787370707070707070707070707070707070709090909090909090909090909090909090909090909090909090909090909090100000000006b09bbc0c38866946d2d865575b28ea670b22ef7ba47952c8f7428c5229162f564b63a3458cd8f65e531a2ae12042404bc7a6658fc7d65bc7ce1f04e888053524060220d";
const SAFETY_VECTOR: &str = "624593921209926005812379114066039398323028818496617620009759";

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    /// Whatever the network brings, reading it does not panic.
    #[test]
    fn reading_any_bytes_does_not_panic(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        let _ = DeviceCert::parse(&bytes);
        let _ = Revocation::parse(&bytes);
        let _ = LinkRequest::parse(&bytes);
        let _ = LinkQr::parse(&bytes);
        let _ = AccountPublic::from_bytes(&bytes);
    }

    #[test]
    fn reading_any_text_does_not_panic(text in ".{0,200}") {
        let _ = LinkQr::parse_text(&text);
        let _ = RecoveryCode::parse(&text);
    }
}

#[test]
fn a_passkey_copy_opens_only_with_its_secret_for_its_account_unchanged() {
    let account = AccountSecret::generate().unwrap();
    let friend = AccountSecret::generate().unwrap().public();
    let contents = BackupContents {
        account_id: ACCOUNT.into(),
        account_key_version: 3,
        account: AccountSecret::from_seed(account.seed()).unwrap(),
        verified: vec![("acc_friend".into(), friend)],
    };
    let secret = PasskeySecret::from_bytes(&[7u8; 32]).unwrap();
    let backup = recovery::seal_backup_passkey(&secret, &contents).unwrap();
    let opened = recovery::open_backup_passkey(&secret, &backup, ACCOUNT).unwrap();
    assert_eq!(opened.account.seed(), account.seed());
    assert_eq!(opened.account_key_version, 3);
    assert_eq!(opened.verified, vec![("acc_friend".to_owned(), friend)]);

    let other = PasskeySecret::from_bytes(&[8u8; 32]).unwrap();
    assert_eq!(
        recovery::open_backup_passkey(&other, &backup, ACCOUNT).unwrap_err(),
        KeyError::BadCode
    );
    assert_eq!(
        recovery::open_backup_passkey(&secret, &backup, "acc_other").unwrap_err(),
        KeyError::BadCode
    );
    let mut changed = backup.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert_eq!(
        recovery::open_backup_passkey(&secret, &changed, ACCOUNT).unwrap_err(),
        KeyError::BadCode
    );
    // The salt is in the associated data: a copy with another salt does not open.
    let mut salted = backup.clone();
    salted[1] ^= 1;
    assert_eq!(
        recovery::open_backup_passkey(&secret, &salted, ACCOUNT).unwrap_err(),
        KeyError::BadCode
    );
    // The code's backup and the passkey's copy are not each other's.
    assert!(recovery::open_backup_passkey(&secret, &[1u8; 80], ACCOUNT).is_err());
    assert!(PasskeySecret::from_bytes(&[7u8; 31]).is_err());
}

/// A cost outside the bounds is refused before Argon2 runs, when sealing and when a backup's header names it: below
/// them a server could have the code tried cheaply, above them it could exhaust the phone.
#[test]
fn a_backup_cost_out_of_bounds_is_refused() {
    let code = RecoveryCode::generate().unwrap();
    let contents = BackupContents {
        account_id: ACCOUNT.to_owned(),
        account_key_version: 1,
        account: AccountSecret::generate().unwrap(),
        verified: Vec::new(),
    };
    let backup = recovery::seal_backup_with(&code, &contents, CHEAP).unwrap();
    // The header: format, memory (4), passes (4), lanes (1).
    assert_eq!(backup[1..5], (8 * 1024u32).to_be_bytes());
    let out_of_bounds = [
        BackupParams {
            memory_kib: 8 * 1024 - 1,
            ..CHEAP
        },
        BackupParams {
            memory_kib: 0,
            ..CHEAP
        },
        BackupParams {
            memory_kib: 256 * 1024 + 1,
            ..CHEAP
        },
        BackupParams { passes: 0, ..CHEAP },
        BackupParams {
            passes: 11,
            ..CHEAP
        },
        BackupParams { lanes: 0, ..CHEAP },
        BackupParams { lanes: 5, ..CHEAP },
    ];
    for params in out_of_bounds {
        assert_eq!(
            recovery::seal_backup_with(&code, &contents, params).unwrap_err(),
            KeyError::Invalid("backup parameters"),
            "{params:?}"
        );
        let mut rewritten = backup.clone();
        rewritten[1..5].copy_from_slice(&params.memory_kib.to_be_bytes());
        rewritten[5..9].copy_from_slice(&params.passes.to_be_bytes());
        rewritten[9] = params.lanes;
        assert_eq!(
            recovery::open_backup(&code, &rewritten, ACCOUNT).unwrap_err(),
            KeyError::Invalid("backup parameters"),
            "{params:?}"
        );
    }
}

/// The two ends of a code exchange are different sides, and a message that was changed on the way agrees on nothing.
#[test]
fn a_code_exchange_needs_both_sides_and_whole_messages() {
    let session = b"relay-session-1";
    let offer = LinkOffer::new(LinkRequest {
        device_id: [1; 16],
        signature_key: [2; 32],
        kind: DeviceKind::Full,
    })
    .unwrap();
    // The same side on both ends: the message of another device of its side, and its own handed back by the relay.
    for side in [CodeSide::Approver, CodeSide::NewDevice] {
        let (one, _) = CodeExchange::start("12345678", session, side).unwrap();
        let (other, from_other) = CodeExchange::start("12345678", session, side).unwrap();
        for exchange in [one, other] {
            assert_eq!(
                exchange.finish(&from_other).unwrap_err(),
                KeyError::Malformed("link code message")
            );
        }
    }
    // A message cut short, grown, or with another side's mark is no message.
    let start = |side| CodeExchange::start("12345678", session, side).unwrap();
    let (_, to_old) = start(CodeSide::NewDevice);
    let longer = [to_old.as_slice(), &[0]].concat();
    let mut marked = to_old.clone();
    marked[0] ^= 1;
    let bad: [&[u8]; 4] = [&to_old[..to_old.len() - 1], &longer, &marked, &[]];
    for bad in bad {
        assert_eq!(
            start(CodeSide::Approver).0.finish(bad).unwrap_err(),
            KeyError::Malformed("link code message")
        );
    }
    // One with a changed byte inside is either no message or gives another key: the QR does not open.
    for index in 1..to_old.len() {
        let (approver, to_new) = start(CodeSide::Approver);
        let (new_device, to_old) = start(CodeSide::NewDevice);
        let new_key = new_device.finish(&to_new).unwrap();
        let mut changed = to_old;
        changed[index] ^= 1;
        match approver.finish(&changed) {
            Err(error) => assert_eq!(error, KeyError::Malformed("link code message")),
            Ok(old_key) => assert_eq!(
                old_key
                    .open_qr(&new_key.seal_qr(offer.qr()).unwrap())
                    .unwrap_err(),
                KeyError::BadCode,
                "byte {index}"
            ),
        }
    }
}

/// Bytes as today's builds write them, kept so that a change of what a format byte stands for fails here, not on
/// someone's phone: a backup under its recovery code (the key is HKDF over Argon2id's output) and a
/// passkey's copy still open, to the same contents, and each person's safety QR has their own half first.
#[test]
fn what_was_sealed_and_shown_before_still_reads() {
    let alice = AccountSecret::from_seed(&[0x11; 32]).unwrap();
    let bob = AccountSecret::from_seed(&[0x22; 32]).unwrap();
    let check = |opened: BackupContents| {
        assert_eq!(opened.account_id, ACCOUNT);
        assert_eq!(opened.account_key_version, 2);
        assert_eq!(opened.account.seed(), alice.seed());
        assert_eq!(opened.verified, vec![("acc_bob".to_owned(), bob.public())]);
    };
    let code = RecoveryCode::parse(BACKUP_CODE).unwrap();
    assert_eq!(code.to_text().as_str(), BACKUP_CODE);
    // 8 MiB, one pass, one lane: the cheapest cost a backup may name.
    check(recovery::open_backup(&code, &unhex(BACKUP_VECTOR), ACCOUNT).unwrap());
    let secret = PasskeySecret::from_bytes(&[7u8; 32]).unwrap();
    check(recovery::open_backup_passkey(&secret, &unhex(PASSKEY_BACKUP_VECTOR), ACCOUNT).unwrap());

    let from_alice = SafetyNumber::new("alice", &alice.public(), "bob", &bob.public()).unwrap();
    let from_bob = SafetyNumber::new("bob", &bob.public(), "alice", &alice.public()).unwrap();
    assert_eq!(hex(from_alice.qr()), SAFETY_QR_VECTORS[0]);
    assert_eq!(hex(from_bob.qr()), SAFETY_QR_VECTORS[1]);
    assert_eq!(from_alice.qr_text(), SAFETY_QR_TEXT_VECTORS[0]);
    assert_eq!(from_bob.qr_text(), SAFETY_QR_TEXT_VECTORS[1]);
    // Each takes the other's as it was shown, and not their own.
    assert!(from_alice.matches_qr(&unhex(SAFETY_QR_VECTORS[1])).unwrap());
    assert!(from_bob.matches_qr_text(SAFETY_QR_TEXT_VECTORS[0]).unwrap());
    assert!(!from_alice.matches_qr(&unhex(SAFETY_QR_VECTORS[0])).unwrap());
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

const BACKUP_CODE: &str = "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789";
const BACKUP_VECTOR: &str = "0100002000000000010121792c4938a5d2b20d2728af4f861faac8f1662cf6c381ebcf4b2b06db5d8bea9a8681deaf2c8bca5865c9fc4506532e00987057c707fe9449a7020544e13eb454b4c9093e2ebf93a24c5cbb389d55443fa281322f086c70d8c36e1a32c688376e27c0411b1239d8bf8e71dd8fb930f2472b82c87cf7ebbc4c3870a668b41f1ec3913047c6950c77dff8540548b3ed53e3c91b9c562f9730e37592211193c5";
const PASSKEY_BACKUP_VECTOR: &str = "023c212efa30b310d233b25c64df147aa15ce4ea4a28ac16dbb9c5118c9f0f4c679e41fd385c7eb83dd8207a5ecdffacd76da7bb3e6833a89df2966859486846913a9948e2ac05fa2052711df5b325dbc7683c4f54543d1477be95602184a50ba9420823b581d3ee375f29de49304aea38040dff66bffb4e9d652db6d9aeb26cf0e739ec5948d68a970a15650c49dbd449886464652b0185c2161e6dfc602262";
/// Alice's with Bob, then Bob's with Alice: the accounts of `vectors`.
const SAFETY_QR_VECTORS: [&str; 2] = [
    "01e500692e63be8b17dd3ebd444a2532e0dc56ca1dce91f5eca86d478dc97f4d23f247db56f4c6886cf1335ad826f4968f66c54b5fd94d2fcf31602232",
    "014d23f247db56f4c6886cf1335ad826f4968f66c54b5fd94d2fcf31602232e500692e63be8b17dd3ebd444a2532e0dc56ca1dce91f5eca86d478dc97f",
];
const SAFETY_QR_TEXT_VECTORS: [&str; 2] = [
    "ZEYTSAFE1-AHUSA4KQNQ9JYF87H48WJUTFGMSP2XYLDZHKD7RNXBYWRDQKR7GUH6UH5PMRKTWJPV2VGYY2E54KPD5G2XFX9YLPF9HVC2BCGJ",
    "ZEYTSAFE1-AFGUH6UH5PMRKTWJPV2VGYY2E54KPD5G2XFX9YLPF9HVC2BCGMUSA4KQNQ9JYF87H48WJUTFGMSP2XYLDZHKD7RNXBYWRDQKR6",
];
