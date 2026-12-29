// SPDX-License-Identifier: Apache-2.0
//! Builds libzeyt for the apps. Only the standard library, so it compiles in seconds.
//!
//!   cargo xtask ios [--release] ZeytCrypto: ZeytCryptoFFI.xcframework and the Swift bindings (ZeytCrypto,
//!                                      ZeytDocs)
//!   cargo xtask android [--release] [--abi <abi>]… [--jni-libs <dir>] [--kotlin <dir>]
//!                                      the .so of each ABI and the Kotlin bindings
//!   cargo xtask host-lib --host-lib <dir> the host's library for the JVM tests of the server's code
//!   cargo xtask bindings Swift and Kotlin bindings in target/bindings
//!   cargo xtask size release sizes against the budget
//!   cargo xtask check what CI checks: fmt, clippy, tests, the fuzz targets on their seeds, cargo-deny
//!
//! One of them at a time on a machine: a second one, from another working copy or session, waits for the first.
//! Every cargo call that compiles is `--locked`: a Cargo.lock that no longer matches a Cargo.toml stops the build
//! instead of being resolved anew, so the apps get the versions that were committed.
#![forbid(unsafe_code)]

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

type Result<T = ()> = std::result::Result<T, String>;

const IOS_DEPLOYMENT_TARGET: &str = "16.4";
const MACOS_DEPLOYMENT_TARGET: &str = "13.0";
const ANDROID_MIN_SDK: &str = "24";
const ANDROID_ABIS: [&str; 3] = ["arm64-v8a", "armeabi-v7a", "x86_64"];
/// The library in the app, per architecture, after the store's compression.
const SIZE_BUDGET: u64 = 10 * 1024 * 1024;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let task = match args.first().map(String::as_str) {
        Some(task @ ("ios" | "android" | "host-lib" | "bindings" | "size" | "check")) => task,
        _ => {
            eprintln!(
                "usage: cargo xtask ios | android | host-lib | bindings | size | check (see libzeyt/xtask/src/main.rs)"
            );
            return ExitCode::from(2);
        }
    };
    // Read before the wait, so a mistyped flag is reported at once.
    let options = match Options::parse(task, &args[1..]) {
        Ok(options) => options,
        Err(error) => {
            eprintln!("xtask: {error}");
            return ExitCode::from(2);
        }
    };
    // Held until the task is over.
    let _turn = wait_for_turn(task);
    let result = match task {
        "ios" => ios(&options),
        "android" => android(&options),
        "host-lib" => host_lib(&options),
        "bindings" => bindings(&Profile::Dev).map(|_| ()),
        "size" => size(),
        _ => check(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("xtask: {error}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Debug, Default)]
struct Options {
    release: bool,
    abis: Vec<String>,
    jni_libs: Option<PathBuf>,
    kotlin: Option<PathBuf>,
    host_lib: Option<PathBuf>,
}

impl Options {
    /// The flags `task` takes. Anything else, or a flag without its value, is an error: were it only skipped, a
    /// mistyped `--release` would build the debug library and still end with 0.
    fn parse(task: &str, args: &[String]) -> Result<Self> {
        let mut options = Options::default();
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            let mut value = || {
                args.next()
                    .cloned()
                    .ok_or_else(|| format!("{arg} needs a value"))
            };
            match (task, arg.as_str()) {
                ("ios" | "android", "--release") => options.release = true,
                ("android", "--abi") => options.abis.push(value()?),
                ("android", "--jni-libs") => options.jni_libs = Some(PathBuf::from(value()?)),
                ("android", "--kotlin") => options.kotlin = Some(PathBuf::from(value()?)),
                ("host-lib", "--host-lib") => options.host_lib = Some(PathBuf::from(value()?)),
                (_, other) => return Err(format!("{task} does not take {other}")),
            }
        }
        Ok(options)
    }

    fn profile(&self) -> Profile {
        if self.release {
            Profile::Release
        } else {
            Profile::Dev
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Profile {
    Dev,
    Release,
}

impl Profile {
    /// The folder under target/ cargo builds this profile into.
    fn dir(self) -> &'static str {
        match self {
            Profile::Dev => "debug",
            Profile::Release => "release",
        }
    }

    fn args(self) -> &'static [&'static str] {
        match self {
            Profile::Dev => &[],
            Profile::Release => &["--release"],
        }
    }
}

/// libzeyt/, from the folder cargo names when it runs xtask. The one compiled in can be another working copy's: cargo's
/// fingerprints leave out the absolute path, so a target directory copied from there keeps that copy's xtask.
fn workspace() -> PathBuf {
    env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")))
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default()
}

/// Waits until no other xtask builds the library on this machine. Every working copy has its own target directory, so
/// side by side each would build the whole library and keep every processor busy. The lock is the operating system's: it
/// goes with the process however that ends. It lives in cargo's home, which every working copy and session shares (a
/// sandbox can give each session a temporary folder of its own); next to it, who holds it, for the one who waits.
/// Without the lock the build still goes on, only not in turn.
fn wait_for_turn(task: &str) -> Option<fs::File> {
    let home = env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("HOME")
                .or_else(|| env::var_os("USERPROFILE"))
                .map(|home| PathBuf::from(home).join(".cargo"))
        })
        .unwrap_or_else(env::temp_dir);
    let lock = home.join("zeyt-crypto-build.lock");
    let holder = home.join("zeyt-crypto-build.holder");
    let taken = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock)
        .and_then(|file| match file.try_lock() {
            Ok(()) => Ok(file),
            Err(fs::TryLockError::WouldBlock) => {
                let who = fs::read_to_string(&holder).unwrap_or_default();
                eprintln!(
                    "xtask: waiting for another build of libzeyt on this machine: {}",
                    who.trim()
                );
                file.lock().map(|()| file)
            }
            Err(fs::TryLockError::Error(e)) => Err(e),
        });
    match taken {
        Ok(file) => {
            let who = format!(
                "{task} in {}, process {}",
                workspace().display(),
                std::process::id()
            );
            // Only a hint for the one who waits.
            let _ = fs::write(&holder, who);
            Some(file)
        }
        Err(e) => {
            eprintln!(
                "xtask: {}: {e}; building without waiting for others",
                lock.display()
            );
            None
        }
    }
}

fn repository() -> PathBuf {
    workspace()
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default()
}

fn target_dir() -> PathBuf {
    env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace().join("target"))
}

fn run(command: &mut Command) -> Result {
    let shown = format!("{command:?}");
    let status = command
        .current_dir(workspace())
        .status()
        .map_err(|e| format!("{shown}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{shown} failed: {status}"))
    }
}

fn cargo() -> Command {
    Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
}

fn copy(from: &Path, to: &Path) -> Result {
    if let Some(parent) = to.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    fs::copy(from, to)
        .map(|_| ())
        .map_err(|e| format!("{} → {}: {e}", from.display(), to.display()))
}

fn fresh_dir(dir: &Path) -> Result {
    if dir.exists() {
        fs::remove_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))
}

/// The host's dynamic library of `crate_name` as cargo names it.
fn host_dylib(dir: &Path, crate_name: &str) -> PathBuf {
    let (prefix, suffix) = match env::consts::OS {
        "macos" => ("lib", "dylib"),
        "windows" => ("", "dll"),
        _ => ("lib", "so"),
    };
    dir.join(format!("{prefix}{crate_name}.{suffix}"))
}

/// Generates the Swift and Kotlin bindings from a built zeyt-ffi library (UniFFI's library mode reads the metadata
/// the scaffolding embedded in it).
fn generate(library: &Path, language: &str, out: &Path) -> Result {
    generate_in(&target_dir(), library, language, out)
}

/// `generate` with the bindings generator built in `target`.
fn generate_in(target: &Path, library: &Path, language: &str, out: &Path) -> Result {
    fresh_dir(out)?;
    run(cargo()
        .env("CARGO_TARGET_DIR", target)
        .args([
            "run",
            "--quiet",
            "--locked",
            "--package",
            "zeyt-bindgen",
            "--bin",
            "uniffi-bindgen",
            "--",
            "generate",
            "--library",
        ])
        .arg(library)
        .args(["--language", language, "--no-format", "--out-dir"])
        .arg(out))
}

/// Builds zeyt-ffi for the host and generates both languages' bindings into target/bindings.
fn bindings(profile: &Profile) -> Result<PathBuf> {
    run(cargo()
        .args(["build", "--locked", "--package", "zeyt-ffi", "--lib"])
        .args(profile.args()))?;
    let library = host_dylib(&target_dir().join(profile.dir()), "zeyt_ffi");
    let out = target_dir().join("bindings");
    generate(&library, "swift", &out.join("swift"))?;
    generate(&library, "kotlin", &out.join("kotlin"))?;
    Ok(library)
}

fn ios(options: &Options) -> Result {
    if env::consts::OS != "macos" {
        return Err("the iOS library is built on a Mac".to_owned());
    }
    let profile = options.profile();
    // Inside a checkout of the app, its package; on its own, target/ios.
    let package = match repository().join("ZeytCrypto") {
        app if app.is_dir() => app,
        _ => target_dir().join("ios"),
    };
    let cache = IosCache::new(profile);
    if let Some(cache) = &cache
        && let Some(entry) = cache.entry()
    {
        cache.install(&entry, &package)?;
        println!(
            "xtask: {} ({profile:?}) from the cache {}",
            package.join(XCFRAMEWORK).display(),
            entry.display()
        );
        return Ok(());
    }
    let target = cache
        .as_ref()
        .and_then(IosCache::shared_target)
        .unwrap_or_else(target_dir);
    build_ios(profile, &target, &package)?;
    if let Some(cache) = cache.as_ref().filter(|_| matches!(profile, Profile::Dev)) {
        // The key was read before the build. What changed in libzeyt/ since then (another session's edit, a commit, a
        // checkout) may be in what was built: kept under that key, it would go to every working copy on that commit.
        // So the key is read again, and only a build whose tree is still clean and still the same is kept.
        if IosCache::new(profile).is_none_or(|now| now.key != cache.key) {
            eprintln!(
                "xtask: libzeyt/ is not the tree the build began with: not kept in the cache"
            );
            return Ok(());
        }
        // A cache that cannot be written only costs the next working copy a build.
        match cache.store(&package) {
            Ok(entry) => println!("xtask: kept in the cache {}", entry.display()),
            Err(e) => eprintln!("xtask: not kept in the cache: {e}"),
        }
    }
    Ok(())
}

const XCFRAMEWORK: &str = "ZeytCryptoFFI.xcframework";
/// The Swift bindings: every UniFFI module zeyt-ffi links, its generated file and where it goes in ZeytCrypto. Each
/// module is a target of its own there, so an app target links the code of only the modules it imports: the
/// notification extension imports ZeytCrypto, not ZeytDocs (Loro, IronCalc), and stays within its memory.
const SWIFT_BINDINGS: [(&str, &str); 2] = [
    ("ZeytCrypto.swift", "Sources/ZeytCrypto/ZeytCrypto.swift"),
    ("ZeytDocs.swift", "Sources/ZeytDocs/ZeytDocs.swift"),
];
/// The C side of those modules: a header and a module map each (the uniffi.toml of zeyt-ffi and of the docs bridge).
const FFI_MODULES: [&str; 2] = ["ZeytCryptoFFI", "ZeytDocsFFI"];
/// What zeyt-ffi links from outside libzeyt/, from the repository's root: the cache follows these trees too.
const LINKED_FROM_OUTSIDE: [&str; 0] = [];
/// Beside the xcframework in ZeytCrypto: the cache key it was installed from, so an unchanged one is left alone.
const INSTALLED_KEY: &str = ".libzeyt-cache-key";
/// The phone, the Simulator on Apple silicon, and the Mac — Apple silicon and Intel, one universal library for the Mac
/// app (macos/) and for `swift test` of ZeytCrypto.
const IOS_TARGETS: [&str; 4] = [
    "aarch64-apple-ios",
    "aarch64-apple-ios-sim",
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
];
/// Cache entries kept: about 3.5 GB each for development (a debug build with its symbols).
const CACHE_ENTRIES: usize = 4;

/// The finished iOS build of libzeyt, shared by every working copy on the machine, in
/// `ZEYT_LIBZEYT_CACHE` or `~/Library/Caches/zeyt-libzeyt` (`ZEYT_LIBZEYT_CACHE=off` turns it off). Only a committed
/// libzeyt/ is cached: its key is the git tree of libzeyt/ (which holds the sources, Cargo.lock, rust-toolchain.toml and
/// this tool) with the trees of what it links from outside (the docs bridge in drive/crates/docs), the profile and what
/// else changes the output. Uncommitted changes there build in the working copy as
/// before. A release build is never read from the cache: archives build their library themselves.
#[derive(Debug)]
struct IosCache {
    root: PathBuf,
    key: String,
    profile: Profile,
}

impl IosCache {
    fn new(profile: Profile) -> Option<Self> {
        let root = match env::var_os("ZEYT_LIBZEYT_CACHE") {
            Some(value) if value == "off" || value == "0" || value.is_empty() => return None,
            Some(value) => PathBuf::from(value),
            None => PathBuf::from(env::var_os("HOME")?).join("Library/Caches/zeyt-libzeyt"),
        };
        let tree = committed_tree()?;
        // Outside libzeyt/: the targets and what cargo and rustup take from the environment.
        let mut extra = IOS_TARGETS.join(",");
        for name in [
            "RUSTUP_TOOLCHAIN",
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_BUILD_RUSTFLAGS",
        ] {
            extra.push_str(&format!(";{name}={}", env::var(name).unwrap_or_default()));
        }
        // The flags cargo takes for one target alone (`CARGO_TARGET_<TRIPLE>_RUSTFLAGS`).
        for triple in IOS_TARGETS {
            let name = format!(
                "CARGO_TARGET_{}_RUSTFLAGS",
                triple.to_uppercase().replace('-', "_")
            );
            extra.push_str(&format!(";{name}={}", env::var(&name).unwrap_or_default()));
        }
        let key = format!("{tree}-{}-{:016x}", profile.dir(), fnv1a(&extra));
        Some(IosCache { root, key, profile })
    }

    fn entries(&self) -> PathBuf {
        self.root.join("ios")
    }

    /// The entry of this key, when it is there and may be used. Entries appear only whole (see `store`).
    fn entry(&self) -> Option<PathBuf> {
        if matches!(self.profile, Profile::Release) {
            return None;
        }
        let entry = self.entries().join(&self.key);
        (entry.join(XCFRAMEWORK).is_dir()
            && SWIFT_BINDINGS
                .iter()
                .all(|(file, _)| entry.join(file).is_file()))
        .then_some(entry)
    }

    /// Copies an entry into ZeytCrypto; APFS clones the files, so it takes no time and no space.
    fn install(&self, entry: &Path, package: &Path) -> Result {
        // Marks the entry as used, for `prune`.
        let _ = fs::write(entry.join("used"), "");
        let xcframework = package.join(XCFRAMEWORK);
        let stamp = package.join(INSTALLED_KEY);
        if xcframework.is_dir()
            && SWIFT_BINDINGS
                .iter()
                .all(|(_, path)| package.join(path).is_file())
            && fs::read_to_string(&stamp).is_ok_and(|key| key == self.key)
        {
            return Ok(());
        }
        let _ = fs::remove_file(&stamp);
        if xcframework.exists() {
            fs::remove_dir_all(&xcframework)
                .map_err(|e| format!("{}: {e}", xcframework.display()))?;
        }
        copy_tree(&entry.join(XCFRAMEWORK), &xcframework)?;
        for (file, path) in SWIFT_BINDINGS {
            copy(&entry.join(file), &package.join(path))?;
        }
        fs::write(&stamp, &self.key).map_err(|e| format!("{}: {e}", stamp.display()))
    }

    /// A target directory every working copy shares, so a build of a new libzeyt/ compiles only libzeyt's own crates and
    /// reuses ring, curve25519-dalek, UniFFI and the rest. None when CARGO_TARGET_DIR names one.
    ///
    /// Cargo judges libzeyt's own crates by the time their files changed, not by what they hold, and each working copy
    /// has its own files: one checked out before the last build elsewhere would look built already. So the files of this
    /// libzeyt/, and of what it links from outside, are marked as changed now first, and those crates are always rebuilt here.
    fn shared_target(&self) -> Option<PathBuf> {
        if env::var_os("CARGO_TARGET_DIR").is_some() {
            return None;
        }
        let files = Command::new("git")
            .args(["ls-files", "-z", "--", "libzeyt"])
            .args(LINKED_FROM_OUTSIDE)
            .current_dir(repository())
            .output()
            .ok()
            .filter(|output| output.status.success())?;
        let now = std::time::SystemTime::now();
        for file in files.stdout.split(|&b| b == 0).filter(|f| !f.is_empty()) {
            let path = repository().join(String::from_utf8_lossy(file).as_ref());
            let touched = fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .and_then(|f| f.set_modified(now));
            if let Err(e) = touched {
                eprintln!(
                    "xtask: {}: {e}; building in this working copy's target directory",
                    path.display()
                );
                return None;
            }
        }
        Some(self.root.join("target"))
    }

    /// Keeps what was just built as the entry of this key: copied whole into a temporary folder, then renamed into
    /// place, so a half-written entry is never seen.
    fn store(&self, package: &Path) -> Result<PathBuf> {
        let entries = self.entries();
        let entry = entries.join(&self.key);
        fs::create_dir_all(&entries).map_err(|e| format!("{}: {e}", entries.display()))?;
        let temporary = entries.join(format!(".tmp-{}-{}", std::process::id(), self.key));
        fresh_dir(&temporary)?;
        let stored = copy_tree(&package.join(XCFRAMEWORK), &temporary.join(XCFRAMEWORK))
            .and_then(|()| {
                SWIFT_BINDINGS
                    .iter()
                    .try_for_each(|(file, path)| copy(&package.join(path), &temporary.join(file)))
            })
            .and_then(|()| {
                if entry.exists() {
                    // Kept meanwhile by a build that ran without the lock: that one stays.
                    return Ok(());
                }
                fs::rename(&temporary, &entry)
                    .map_err(|e| format!("{} → {}: {e}", temporary.display(), entry.display()))
            });
        if temporary.exists() {
            let _ = fs::remove_dir_all(&temporary);
        }
        stored?;
        let _ = fs::write(entry.join("used"), "");
        let stamp = package.join(INSTALLED_KEY);
        fs::write(&stamp, &self.key).map_err(|e| format!("{}: {e}", stamp.display()))?;
        self.prune();
        Ok(entry)
    }

    /// Leaves the most recently used entries and removes the rest, with any temporary folder a stopped build left.
    fn prune(&self) {
        let Ok(dir) = fs::read_dir(self.entries()) else {
            return;
        };
        let mut entries = Vec::new();
        for entry in dir.filter_map(|entry| entry.ok()) {
            let path = entry.path();
            if entry.file_name().to_string_lossy().starts_with(".tmp-") {
                let _ = fs::remove_dir_all(&path);
                continue;
            }
            let used = fs::metadata(path.join("used"))
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            entries.push((used, path));
        }
        entries.sort_by_key(|entry| std::cmp::Reverse(entry.0));
        for (_, path) in entries.into_iter().skip(CACHE_ENTRIES) {
            let _ = fs::remove_dir_all(path);
        }
    }
}

/// The git trees at HEAD of libzeyt/ and of what it links from outside ([`LINKED_FROM_OUTSIDE`]), joined, when nothing
/// in them differs from HEAD (untracked files included), else None.
fn committed_tree() -> Option<String> {
    let git = |args: &[&str]| {
        Command::new("git")
            .args(args)
            .current_dir(repository())
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
    };
    let mut trees = Vec::new();
    for dir in std::iter::once("libzeyt").chain(LINKED_FROM_OUTSIDE) {
        let changes = git(&["status", "--porcelain", "--untracked-files=all", "--", dir])?;
        if !changes.is_empty() {
            eprintln!("xtask: {dir}/ has uncommitted changes: the cache is not used");
            return None;
        }
        trees.push(git(&["rev-parse", &format!("HEAD:{dir}")]).filter(|tree| !tree.is_empty())?);
    }
    Some(trees.join("+"))
}

/// FNV-1a: a hash that stays the same from one Rust to the next, unlike the standard library's.
fn fnv1a(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// Copies a folder with `cp`: as APFS clones where it can (`-c`), else as plain copies.
fn copy_tree(from: &Path, to: &Path) -> Result {
    if let Some(parent) = to.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let cloned = Command::new("cp")
        .arg("-cR")
        .arg(from)
        .arg(to)
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    if cloned {
        return Ok(());
    }
    if to.exists() {
        fs::remove_dir_all(to).map_err(|e| format!("{}: {e}", to.display()))?;
    }
    run(Command::new("cp").arg("-R").arg(from).arg(to))
}

/// Builds the iOS library and bindings with cargo in `target` and writes them into ZeytCrypto.
fn build_ios(profile: Profile, target: &Path, package: &Path) -> Result {
    let _ = fs::remove_file(package.join(INSTALLED_KEY));
    for triple in IOS_TARGETS {
        run(cargo()
            .args([
                "build",
                "--locked",
                "--package",
                "zeyt-ffi",
                "--lib",
                "--target",
                triple,
            ])
            .args(profile.args())
            .env("CARGO_TARGET_DIR", target)
            .env("IPHONEOS_DEPLOYMENT_TARGET", IOS_DEPLOYMENT_TARGET)
            .env("MACOSX_DEPLOYMENT_TARGET", MACOS_DEPLOYMENT_TARGET))?;
    }
    let built = |triple: &str| {
        target
            .join(triple)
            .join(profile.dir())
            .join("libzeyt_ffi.a")
    };
    let mac = target.join("aarch64-apple-darwin").join(profile.dir());
    let swift = target.join("bindings/ios");
    generate_in(target, &mac.join("libzeyt_ffi.dylib"), "swift", &swift)?;

    // The C side of the bindings: every module's header, and one module map clang finds as `module.modulemap` with
    // every module in it (an xcframework has one headers folder per library).
    let headers = target.join("ios-headers");
    fresh_dir(&headers)?;
    let mut module_map = String::new();
    for module in FFI_MODULES {
        copy(
            &swift.join(format!("{module}.h")),
            &headers.join(format!("{module}.h")),
        )?;
        let map = swift.join(format!("{module}.modulemap"));
        module_map
            .push_str(&fs::read_to_string(&map).map_err(|e| format!("{}: {e}", map.display()))?);
        module_map.push('\n');
    }
    let map = headers.join("module.modulemap");
    fs::write(&map, module_map).map_err(|e| format!("{}: {e}", map.display()))?;

    let xcframework = package.join(XCFRAMEWORK);
    if xcframework.exists() {
        fs::remove_dir_all(&xcframework).map_err(|e| format!("{}: {e}", xcframework.display()))?;
    }
    // An xcframework takes one library per platform: the Mac's two are joined into one first.
    let universal = target.join("macos-universal").join(profile.dir());
    fs::create_dir_all(&universal).map_err(|e| format!("{}: {e}", universal.display()))?;
    let mac_library = universal.join("libzeyt_ffi.a");
    run(Command::new("lipo")
        .arg("-create")
        .arg(built("aarch64-apple-darwin"))
        .arg(built("x86_64-apple-darwin"))
        .arg("-output")
        .arg(&mac_library))?;
    let libraries = [
        built("aarch64-apple-ios"),
        built("aarch64-apple-ios-sim"),
        mac_library,
    ];
    let mut command = Command::new("xcodebuild");
    command.arg("-create-xcframework");
    for library in &libraries {
        command.arg("-library").arg(library);
        command.arg("-headers").arg(&headers);
    }
    command.arg("-output").arg(&xcframework);
    run(&mut command)?;
    for (file, path) in SWIFT_BINDINGS {
        copy(&swift.join(file), &package.join(path))?;
    }
    println!("xtask: {} ({profile:?})", xcframework.display());
    Ok(())
}

/// The NDK the Android Gradle plugin uses (it passes ANDROID_NDK_HOME), else the newest one of the SDK.
fn ndk() -> Result<PathBuf> {
    if let Some(home) = env::var_os("ANDROID_NDK_HOME") {
        return Ok(PathBuf::from(home));
    }
    let sdk = env::var_os("ANDROID_HOME")
        .or_else(|| env::var_os("ANDROID_SDK_ROOT"))
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join("Library/Android/sdk")))
        .ok_or("no Android SDK: set ANDROID_HOME")?;
    let mut versions: Vec<PathBuf> = fs::read_dir(sdk.join("ndk"))
        .map_err(|e| format!("{}: {e}", sdk.join("ndk").display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .collect();
    versions.sort();
    versions
        .pop()
        .ok_or_else(|| "no NDK in the Android SDK".to_owned())
}

fn android(options: &Options) -> Result {
    let profile = options.profile();
    let abis: Vec<&str> = if options.abis.is_empty() {
        ANDROID_ABIS.to_vec()
    } else {
        options.abis.iter().map(String::as_str).collect()
    };
    let ndk = ndk()?;
    let jni_libs = options
        .jni_libs
        .clone()
        .unwrap_or_else(|| target_dir().join("android/jniLibs"));
    fresh_dir(&jni_libs)?;
    let mut command = cargo();
    command.arg("ndk").args(["--platform", ANDROID_MIN_SDK]);
    for abi in &abis {
        command.args(["--target", abi]);
    }
    command
        .arg("--output-dir")
        .arg(&jni_libs)
        .args(["build", "--locked", "--package", "zeyt-ffi", "--lib"])
        .args(profile.args());
    run(command.env("ANDROID_NDK_HOME", &ndk))?;

    // UniFFI reads the bindings' metadata from the Android library itself, so no build for the host is needed (on
    // Windows that would need Visual Studio's linker).
    let kotlin = options
        .kotlin
        .clone()
        .unwrap_or_else(|| target_dir().join("android/kotlin"));
    generate(
        &jni_libs.join(abis[0]).join("libzeyt_ffi.so"),
        "kotlin",
        &kotlin,
    )?;
    println!(
        "xtask: {} ({profile:?}, {})",
        jni_libs.display(),
        abis.join(", ")
    );
    Ok(())
}

/// The host's build of zeyt-ffi in `dir`, which the JVM tests of the server's code load through JNA.
fn host_lib(options: &Options) -> Result {
    let dir = options
        .host_lib
        .clone()
        .ok_or("host-lib needs --host-lib <dir>")?;
    run(cargo()
        .args(["build", "--locked", "--package", "zeyt-ffi", "--lib"])
        .env("MACOSX_DEPLOYMENT_TARGET", MACOS_DEPLOYMENT_TARGET))?;
    let library = host_dylib(&target_dir().join(Profile::Dev.dir()), "zeyt_ffi");
    fresh_dir(&dir)?;
    copy(
        &library,
        &dir.join(library.file_name().unwrap_or(OsStr::new("libzeyt_ffi"))),
    )
}

/// Builds every app's release library and prints its size stripped and compressed, as a store ships it.
fn size() -> Result {
    let mut rows = Vec::new();
    if env::consts::OS == "macos" {
        // The phone's library as a dynamic one: close to what linking the static one adds to the app.
        run(cargo()
            .args([
                "build",
                "--release",
                "--locked",
                "--package",
                "zeyt-ffi",
                "--lib",
                "--target",
                "aarch64-apple-ios",
            ])
            .env("IPHONEOS_DEPLOYMENT_TARGET", IOS_DEPLOYMENT_TARGET))?;
        let dylib = target_dir().join("aarch64-apple-ios/release/libzeyt_ffi.dylib");
        rows.push((
            "iOS arm64".to_owned(),
            stripped(&dylib, Command::new("xcrun").args(["strip", "-x"]))?,
        ));
    }
    let jni_libs = target_dir().join("size/jniLibs");
    android(&Options {
        release: true,
        jni_libs: Some(jni_libs.clone()),
        ..Options::default()
    })?;
    let strip = ndk()?.join(format!(
        "toolchains/llvm/prebuilt/{}-x86_64/bin/llvm-strip",
        match env::consts::OS {
            "macos" => "darwin",
            "windows" => "windows",
            _ => "linux",
        }
    ));
    for abi in ANDROID_ABIS {
        rows.push((
            format!("Android {abi}"),
            stripped(
                &jni_libs.join(abi).join("libzeyt_ffi.so"),
                &mut Command::new(&strip),
            )?,
        ));
    }

    println!("\n{:<22} {:>12} {:>12}", "", "stripped", "compressed");
    let mut over = false;
    for (name, (raw, compressed)) in &rows {
        over |= *compressed > SIZE_BUDGET;
        println!("{name:<22} {:>12} {:>12}", kib(*raw), kib(*compressed));
    }
    println!("budget: {} compressed per architecture", kib(SIZE_BUDGET));
    if over {
        Err("over the size budget".to_owned())
    } else {
        Ok(())
    }
}

/// Strips a copy of `library` with `strip` and measures it raw and gzip -9 compressed.
fn stripped(library: &Path, strip: &mut Command) -> Result<(u64, u64)> {
    let copy_path = target_dir()
        .join("size")
        .join(library.file_name().unwrap_or_default());
    copy(library, &copy_path)?;
    run(strip.arg(&copy_path))?;
    let raw = fs::metadata(&copy_path).map_err(|e| e.to_string())?.len();
    let output = Command::new("gzip")
        .args(["-9", "-c"])
        .arg(&copy_path)
        .output()
        .map_err(|e| format!("gzip: {e}"))?;
    Ok((raw, output.stdout.len() as u64))
}

fn kib(bytes: u64) -> String {
    format!("{:.1} KiB", bytes as f64 / 1024.0)
}

/// Every step runs whatever the ones before it did, and the ones that failed are named at the end: one failure does not
/// hide the rest.
fn check() -> Result {
    let mut failed = Vec::new();
    let mut step = |name: &'static str, result: Result| {
        if let Err(error) = result {
            eprintln!("xtask: {error}");
            failed.push(name);
        }
    };
    step("fmt", run(cargo().args(["fmt", "--all", "--check"])));
    step(
        "clippy",
        run(cargo().args([
            "clippy",
            "--workspace",
            "--all-targets",
            "--locked",
            "--",
            "--deny",
            "warnings",
        ])),
    );
    // --no-fail-fast: a crate whose tests fail does not keep the crates after it from running theirs.
    step(
        "tests",
        run(cargo().args(["test", "--workspace", "--locked", "--no-fail-fast"])),
    );
    // The schema's Rust types are a feature the phones' library builds without: its tests run here.
    step(
        "tests of the schema",
        run(cargo().args([
            "test",
            "--package",
            "zeyt-content",
            "--features",
            "schema",
            "--locked",
            "--no-fail-fast",
        ])),
    );
    // The fuzz targets on their seeds and the seeds' mutations (fuzz/tests), as CI's fuzz job runs them. fuzz/ is a
    // workspace of its own, with its own Cargo.lock, and builds into fuzz/target unless CARGO_TARGET_DIR names another.
    step(
        "tests of the fuzz targets",
        run(cargo().args([
            "test",
            "--release",
            "--locked",
            "--manifest-path",
            "fuzz/Cargo.toml",
        ])),
    );
    step("cargo-deny", deny());
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("check failed: {}", failed.join(", ")))
    }
}

/// `cargo deny check` (deny.toml). cargo-deny is installed apart from the toolchain: without it the step fails and says
/// what was left unchecked, it is never passed over.
fn deny() -> Result {
    let installed = cargo()
        .args(["deny", "--version"])
        .current_dir(workspace())
        .output()
        .is_ok_and(|output| output.status.success());
    if !installed {
        return Err(
            "cargo-deny is not installed, so licences, advisories and sources of the dependencies were not checked: \
             `cargo install --locked cargo-deny`, then `cargo deny check` in libzeyt/"
                .to_owned(),
        );
    }
    run(cargo().args(["deny", "check"]))
}
