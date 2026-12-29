// SPDX-License-Identifier: Apache-2.0
//! The account keys' structures (zeyt-keys) and their mutations, without libFuzzer: the same seeds as
//! `seeds.rs::keys_and_their_mutations`, runnable on their own.
#![allow(clippy::unwrap_used)]

#[test]
fn keys_and_their_mutations() {
    use zeyt_keys::copy::CopyAddress;
    use zeyt_keys::link::{LinkOffer, LinkRequest};
    use zeyt_keys::{AccountSecret, DeviceCert, DeviceCertFields, DeviceKind, Revocation};

    let account = AccountSecret::from_seed(&[0x11; 32]).expect("a key");
    let cert = DeviceCert::issue(
        &account,
        DeviceCertFields {
            account_id: "acc".to_owned(),
            account_key_version: 1,
            device_id: [7; 16],
            signature_key: [9; 32],
            kind: DeviceKind::Full,
            created_at: 1,
        },
    )
    .expect("a certificate");
    let revocation = Revocation::issue(&account, "acc", 1, [7; 16], 2).expect("a revocation");
    let offer = LinkOffer::new(LinkRequest {
        device_id: [1; 16],
        signature_key: [2; 32],
        kind: DeviceKind::Web,
    })
    .expect("an offer");
    let address = CopyAddress::issue(&account, "acc", 1).expect("an address");
    let long = u16::try_from(cert.to_bytes().len()).expect("a short certificate");
    let inside = [&[5; 64][..], &long.to_be_bytes(), cert.to_bytes(), &[6; 32]].concat();
    let copy = address
        .seal_raw(&zeyt_fuzz::copy_place(), &inside)
        .expect("a copy");
    let own = zeyt_fuzz::archive_cert();
    let long = u16::try_from(own.to_bytes().len()).expect("a short certificate");
    let archived = [
        &[5; 64][..],
        &long.to_be_bytes(),
        own.to_bytes(),
        b"content",
    ]
    .concat();
    let picked = |which: u8, bytes: &[u8]| [&[which][..], bytes].concat();
    let seeds = vec![
        picked(0, cert.to_bytes()),
        picked(1, revocation.to_bytes()),
        picked(2, &offer.qr().to_bytes()),
        picked(3, offer.request_bytes()),
        picked(4, &[0; 80]),
        picked(5, address.to_bytes()),
        picked(6, &copy),
        picked(7, &inside),
        picked(8, &zeyt_fuzz::archive_record(&archived)),
        picked(9, &archived),
    ];
    let mut random: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        random
    };
    for seed in [seeds, zeyt_fuzz::keys_code_seeds()].concat() {
        zeyt_fuzz::keys_input(&seed);
        for _ in 0..300 {
            let mut bytes = seed.clone();
            let at = 1 + usize::try_from(next()).unwrap() % (bytes.len() - 1);
            match next() % 3 {
                0 => bytes[at] ^= 1 << (next() % 8),
                1 => bytes.truncate(at),
                _ => bytes.insert(at, u8::try_from(next() % 256).unwrap()),
            }
            zeyt_fuzz::keys_input(&bytes);
        }
    }
}
