// SPDX-License-Identifier: Apache-2.0
//! A call's MLS messages (zeyt-calls) and their mutations, without libFuzzer: each input builds the call anew.
#![allow(clippy::unwrap_used)]

#[test]
fn call_messages_and_their_mutations() {
    let mut random: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        random
    };
    for seed in zeyt_fuzz::call_seeds() {
        zeyt_fuzz::call_input(&seed);
        for _ in 0..400 {
            let mut bytes = seed.clone();
            let at = 1 + usize::try_from(next()).unwrap() % (bytes.len() - 1);
            match next() % 3 {
                0 => bytes[at] ^= 1 << (next() % 8),
                1 => bytes.truncate(at),
                _ => bytes.insert(at, u8::try_from(next() % 256).unwrap()),
            }
            zeyt_fuzz::call_input(&bytes);
        }
    }
}
