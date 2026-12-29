<div align="center">

<img src=".github/icon.svg" width="96" alt="">

# libzeyt

The cryptography of the [Zeyt](https://zeyt.org) messenger,<br>in Rust, with bindings for Swift and Kotlin.

<a href="LICENSE"><img src="https://img.shields.io/badge/licence-Apache--2.0-0969da?style=flat-square" alt="Licence: Apache-2.0"></a>
<a href="rust-toolchain.toml"><img src="https://img.shields.io/badge/Rust-1.97-0969da?style=flat-square" alt="Rust 1.97"></a>
<a href="#build"><img src="https://img.shields.io/badge/bindings-Swift,_Kotlin-0969da?style=flat-square" alt="Bindings: Swift, Kotlin"></a>

[What's inside](#whats-inside) · [Build](#build) · [Security](#security) · [Contributing](#contributing) · [Licence](#licence)

</div>

## What's inside

**Chats and calls**

| Crate | What it does |
| --- | --- |
| [`mls`](crates/mls), [`mls-rules`](crates/mls-rules) | end-to-end encrypted chats on Messaging Layer Security (RFC 9420), over [OpenMLS](https://github.com/openmls/openmls), and the rules of who may change a group |
| [`content`](crates/content), [`vault`](crates/vault) | the sealed records of protected chats, and the encrypted database a device keeps them in |
| [`media`](crates/media) | encrypted files: AES-GCM-HKDF streaming, compatible with Google Tink |
| [`calls`](crates/calls) | keys of an encrypted call and the emoji people compare |

**Accounts, files and documents**

| Crate | What it does |
| --- | --- |
| [`keys`](crates/keys) | keys of an account and its devices, linking a device, recovery |
| [`drive`](crates/drive), [`doc`](crates/doc) | keys and signed records of the file storage and of shared documents |
| [`doc-model`](crates/doc-model), [`sheet-model`](crates/sheet-model), [`sheet-calc`](crates/sheet-calc) | the documents and tables themselves |

**For the apps**

| Crate | What it does |
| --- | --- |
| [`ffi`](crates/ffi), [`docs-bridge`](crates/docs-bridge) | what the apps call, through [UniFFI](https://mozilla.github.io/uniffi-rs/) |
| [`bindgen`](crates/bindgen) | generates the Swift and Kotlin bindings |
| [`thread-qos`](crates/thread-qos) | the priority of a thread on Apple's systems |

## Build

[rustup](https://rustup.rs) takes the right version of Rust from `rust-toolchain.toml` by itself.

```sh
git clone https://github.com/zeyt-org/libzeyt.git
cd libzeyt
cargo test --locked                # the tests
cargo xtask ios --release          # on a Mac: the xcframework and Swift bindings, in target/ios
cargo xtask android --release      # the .so of each ABI and Kotlin bindings; needs the Android NDK
```

## Security

The library has not had an independent security audit, and its interfaces may change. To report a vulnerability, see
[SECURITY.md](SECURITY.md).

## Contributing

Bug reports, ideas and fixes are welcome: [CONTRIBUTING.md](CONTRIBUTING.md) says how. Before we accept your first pull request,
we ask you to agree to a short [agreement](CLA.md). Your code stays yours.

## The Zeyt repositories

| Repository | What it is | Licence |
| --- | --- | --- |
| [Zeyt-iOS](https://github.com/zeyt-org/Zeyt-iOS) | the app for iPhone | AGPL-3.0 |
| [isomorph](https://github.com/zeyt-org/isomorph) | the engine of Files, the encrypted storage | AGPL-3.0 |
| **libzeyt** (this one) | the cryptography | Apache-2.0 |

The server is not published. Each repository is a copy of what we build the apps from, updated with releases.

## Licence

[Apache License 2.0](LICENSE). Other people's work in it is listed in [NOTICE](NOTICE). The Zeyt and Pairx names and logos are
not covered by the licence.
