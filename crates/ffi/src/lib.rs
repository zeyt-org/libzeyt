// SPDX-License-Identifier: Apache-2.0
//! The cryptography of Zeyt's apps for Swift and Kotlin through UniFFI: the files of the media storage (`media`), the
//! keys of calls (`calls`) the account and device keys of end-to-end encryption (`keys`) and its MLS groups (`mls`) with those of earlier account keys (`past`), and what a device keeps of its protected chats (`vault`). A thin layer: plain values
//! and typed errors cross the boundary, the work stays in the crates below. The bindings are generated from this crate
//! (`cargo xtask bindings`).
#![forbid(unsafe_code)]

mod calls;
// Open to Rust too: the desktop client calls these very functions directly, with no boundary in between, so every
// app goes through one layer of the protocol's steps.
pub mod keys;
mod media;
pub mod mls;
pub mod past;
pub mod vault;

uniffi::setup_scaffolding!("zeyt_crypto");

// Zeyt Docs and Tables (drive/crates/docs): in the apps' one library, with bindings of their own — the Swift module
// ZeytDocs and the Kotlin package org.zeyt.docs — so that what does not import them (the notification extension) does
// not link their code.
pub use zeyt_docs_bridge;
