// SPDX-License-Identifier: Apache-2.0
//! With the `schema` feature: compiles proto/content.proto into Rust types. protox is the compiler, so the build needs
//! no protoc on the machine.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(feature = "schema")]
    {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../proto");
        let file = root.join("content.proto");
        println!("cargo:rerun-if-changed={}", file.display());
        let descriptors = protox::compile([&file], [&root])?;
        prost_build::Config::new().compile_fds(descriptors)?;
    }
    Ok(())
}
