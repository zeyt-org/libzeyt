// SPDX-License-Identifier: Apache-2.0
//! Encrypts a file for `interop/run.sh`, which gives it to Tink Java: `seal <in> <out>` prints the key in hex.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let (Some(input), Some(output)) = (args.next(), args.next()) else {
        return Err("seal <in> <out>".into());
    };
    let encrypted = zeyt_media::encrypt_file(input.as_ref(), output.as_ref())?;
    let key: String = encrypted
        .key
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    println!("{key}");
    Ok(())
}
