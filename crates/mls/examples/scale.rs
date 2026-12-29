// SPDX-License-Identifier: Apache-2.0
//! What a large group costs: the time of each operation on one device and the size of what travels and is stored.
//! Every account has three devices, every device its own SQLCipher database, as in the apps.
//!
//! `cargo run --release -p zeyt-mls --example scale -- 50 200 500 1000`; `-- group 500 1000` measures group chats: their roster, and the key copies each new version makes for every account.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

use std::path::{Path, PathBuf};
use std::time::Instant;

use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::types::SignatureScheme;
use zeyt_keys::{AccountSecret, DeviceCert, DeviceCertFields, DeviceKind};
use zeyt_mls::{Device, DeviceSigner, Group, Role, RosterEntry};

const GROUP: &[u8] = b"a-group-of-sixteen-bytes-or-more";
const STORAGE_KEY: [u8; 32] = [0x5a; 32];
const DEVICES_EACH: u32 = 3;
/// Devices besides the author that join and follow the group; each also commits, so the tree fills in a little.
const FOLLOWERS: usize = 8;

struct Person {
    id: String,
    account: AccountSecret,
}

impl Person {
    fn new(number: u32) -> Self {
        Self {
            // As long as a real account id.
            id: format!("00000000-0000-4000-8000-{number:012}"),
            account: AccountSecret::generate().unwrap(),
        }
    }

    fn entry(&self, role: Role) -> RosterEntry {
        RosterEntry::new(self.id.clone(), 1, self.account.public(), role)
    }

    fn device(&self, dir: &Path, server_key: &[u8], number: u32) -> Device {
        let signer = DeviceSigner::generate().unwrap();
        let mut device_id = [0u8; 16];
        device_id[12..].copy_from_slice(&number.to_be_bytes());
        let cert = DeviceCert::issue(
            &self.account,
            DeviceCertFields {
                account_id: self.id.clone(),
                account_key_version: 1,
                device_id,
                signature_key: signer.public_key(),
                kind: DeviceKind::Full,
                created_at: 0,
            },
        )
        .unwrap();
        let path = dir.join(format!("{number}.db"));
        Device::create(&path, &STORAGE_KEY, signer, cert.to_bytes(), server_key).unwrap()
    }
}

fn ms(started: Instant) -> f64 {
    started.elapsed().as_secs_f64() * 1000.0
}

fn kb(bytes: usize) -> f64 {
    bytes as f64 / 1024.0
}

fn files(dir: &Path, number: u32) -> usize {
    ["", "-wal", "-shm"]
        .iter()
        .map(|end| dir.join(format!("{number}.db{end}")))
        .filter_map(|path: PathBuf| std::fs::metadata(path).ok())
        .map(|meta| meta.len() as usize)
        .sum()
}

fn run(people: u32, group_chat: bool) {
    let dir = std::env::temp_dir().join(format!("zeyt-scale-{}-{people}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let server = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
    let server_key = server.to_public_vec();
    let kind = if group_chat { "group chat" } else { "folder" };
    println!(
        "\n== {kind}: {people} people, {} devices",
        people * DEVICES_EACH
    );
    let role = if group_chat {
        Role::Member
    } else {
        Role::Admin
    };
    let mut addresses = Vec::new();

    let owner = Person::new(0);
    let author = owner.device(&dir, &server_key, 0);
    let mut entries = Vec::new();
    let mut packages = Vec::new();
    let mut followers = Vec::new();
    // Followers are spread over the whole tree, not its first leaves.
    let total = (people - 1) * DEVICES_EACH;
    let step = (total / FOLLOWERS as u32).max(1);
    let mut number = 0;
    for each in 1..people {
        let person = Person::new(each);
        entries.push(person.entry(role));
        addresses
            .push(zeyt_keys::copy::CopyAddress::issue(&person.account, &person.id, 1).unwrap());
        for _ in 0..DEVICES_EACH {
            number += 1;
            let device = person.device(&dir, &server_key, number);
            packages.push(device.key_package(false).unwrap());
            if number % step == 0 && followers.len() < FOLLOWERS {
                followers.push((number, device));
            }
        }
    }
    println!("key package          {:8.1} KB", kb(packages[0].len()));

    addresses.push(zeyt_keys::copy::CopyAddress::issue(&owner.account, &owner.id, 1).unwrap());
    let (mut group, _) = if group_chat {
        Group::create_group(&author, GROUP, owner.entry(Role::Owner)).unwrap()
    } else {
        Group::create(&author, GROUP, owner.entry(Role::Owner)).unwrap()
    };
    let at = Instant::now();
    let out = group.add_people(&author, entries, &packages).unwrap();
    let made = ms(at);
    let at = Instant::now();
    group.confirm(&author).unwrap();
    let welcome = out.welcome.unwrap();
    let ring = out.ring.unwrap();
    println!(
        "everyone added       {made:8.0} ms + {:.0} ms to confirm; commit {:.0} KB, welcome {:.0} KB, group info {:.0} KB",
        ms(at),
        kb(out.commit.len()),
        kb(welcome.len()),
        kb(out.group_info.len())
    );
    println!(
        "welcomes stored      {:8.1} MB as now (a copy for each device), {:.1} MB as one shared copy",
        kb(welcome.len()) * f64::from(total) / 1024.0,
        kb(welcome.len()) / 1024.0
    );

    let mut joined = Vec::new();
    let mut times = Vec::new();
    for (number, device) in followers {
        let at = Instant::now();
        let member = Group::join_welcome(&device, &welcome, Some(&ring)).unwrap();
        times.push(ms(at));
        joined.push((number, device, member));
    }
    println!("join by welcome      {:8.0} ms", median(&mut times));

    let at = Instant::now();
    drop(Group::load(&joined[0].1, GROUP).unwrap());
    println!(
        "load from database   {:8.0} ms; database {:.1} MB",
        ms(at),
        kb(files(&dir, joined[0].0)) / 1024.0
    );

    // The first refresh after everyone came in is the worst: the tree is still empty above the leaves.
    let follow = |label: &str,
                  out: zeyt_mls::Outgoing,
                  made: f64,
                  skip: Option<usize>,
                  joined: &mut Vec<(u32, Device, Group)>| {
        let mut times = Vec::new();
        for (index, (_, device, member)) in joined.iter_mut().enumerate() {
            if Some(index) == skip {
                continue;
            }
            let at = Instant::now();
            member.process(device, &out.commit).unwrap();
            if let Some(ring) = &out.ring {
                member.install_ring(device, ring).unwrap();
            }
            times.push(ms(at));
        }
        println!(
            "{label:20} {made:8.0} ms to make, {:.0} ms to follow; commit {:.1} KB, group info {:.0} KB, welcome {:.0} KB",
            median(&mut times),
            kb(out.commit.len()),
            kb(out.group_info.len()),
            kb(out.welcome.map_or(0, |w| w.len()))
        );
    };

    let at = Instant::now();
    let out = group.rotate(&author).unwrap();
    let made = ms(at);
    group.confirm(&author).unwrap();
    follow("first refresh", out, made, None, &mut joined);

    for turn in 0..joined.len() {
        let (_, device, member) = &mut joined[turn];
        let at = Instant::now();
        let out = member.rotate(device).unwrap();
        let made = ms(at);
        member.confirm(device).unwrap();
        group.process(&author, &out.commit).unwrap();
        group
            .install_ring(&author, out.ring.as_ref().unwrap())
            .unwrap();
        if turn + 1 == joined.len() {
            follow("refresh, 9th", out, made, Some(turn), &mut joined);
        } else {
            for (index, (_, device, member)) in joined.iter_mut().enumerate() {
                if index != turn {
                    member.process(device, &out.commit).unwrap();
                    member
                        .install_ring(device, out.ring.as_ref().unwrap())
                        .unwrap();
                }
            }
        }
    }

    let newcomer = Person::new(people);
    let packages: Vec<Vec<u8>> = (1..=DEVICES_EACH)
        .map(|n| {
            newcomer
                .device(&dir, &server_key, number + n)
                .key_package(false)
                .unwrap()
        })
        .collect();
    let at = Instant::now();
    let out = group
        .add_people(&author, vec![newcomer.entry(Role::Member)], &packages)
        .unwrap();
    let made = ms(at);
    // The new version goes to every account's copy in the same request as the commit.
    addresses
        .push(zeyt_keys::copy::CopyAddress::issue(&newcomer.account, &newcomer.id, 1).unwrap());
    let at = Instant::now();
    let copies = group
        .key_copies(&author, &addresses, group.ring_version())
        .unwrap();
    let sealed: usize = copies.iter().map(|copy| copy.sealed.len()).sum();
    println!(
        "key copies           {:8.0} ms for {} accounts; {:.1} KB in all, {} B each",
        ms(at),
        copies.len(),
        kb(sealed),
        copies.first().map_or(0, |copy| copy.sealed.len())
    );
    group.confirm(&author).unwrap();
    println!(
        "roster               {:8.1} KB in the group context",
        kb(group.roster().unwrap().to_bytes().len())
    );
    follow("one person added", out, made, None, &mut joined);

    let at = Instant::now();
    let out = group
        .remove_people(&author, &[newcomer.id.as_str()])
        .unwrap();
    let made = ms(at);
    group.confirm(&author).unwrap();
    follow("one person removed", out, made, None, &mut joined);

    println!(
        "database at the end  {:8.1} MB",
        kb(files(&dir, joined[0].0)) / 1024.0
    );
    drop(joined);
    let _ = std::fs::remove_dir_all(&dir);
}

fn median(times: &mut [f64]) -> f64 {
    times.sort_by(f64::total_cmp);
    times[times.len() / 2]
}

fn main() {
    let mut group_chat = false;
    for arg in std::env::args().skip(1) {
        if arg == "group" {
            group_chat = true;
            continue;
        }
        run(arg.parse().expect("a number of people"), group_chat);
    }
}
