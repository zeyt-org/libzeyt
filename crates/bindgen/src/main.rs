// SPDX-License-Identifier: Apache-2.0
//! UniFFI's generator at the version libzeyt is built with, so the bindings always match the scaffolding.
#![forbid(unsafe_code)]

fn main() {
    uniffi::uniffi_bindgen_main();
}
