//! Locates `libdislmdb` for the Rust binding.
//!
//! Resolution order:
//!  1. `DISLMDB_LIB_DIR` — directory containing `libdislmdb.{so,dylib}`
//!     (e.g. `/usr/local/lib` after `make install`).
//!  2. `<repo>/build/lib`, running `make lib` first if it is missing
//!     (source checkouts / `git` dependencies). Set `DISLMDB_NO_AUTOBUILD=1`
//!     to forbid the automatic build.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn lib_present(dir: &Path) -> bool {
    ["libdislmdb.dylib", "libdislmdb.so"]
        .iter()
        .any(|n| dir.join(n).is_file())
}

fn main() {
    println!("cargo:rerun-if-env-changed=DISLMDB_LIB_DIR");
    println!("cargo:rerun-if-env-changed=DISLMDB_NO_AUTOBUILD");

    let libdir = match env::var_os("DISLMDB_LIB_DIR") {
        Some(dir) => {
            let dir = PathBuf::from(dir);
            assert!(
                lib_present(&dir),
                "DISLMDB_LIB_DIR={} does not contain libdislmdb.{{so,dylib}}",
                dir.display()
            );
            dir
        }
        None => {
            let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
            let root = manifest
                .parent()
                .and_then(Path::parent)
                .expect("bindings/rust -> repo root");
            let dir = root.join("build/lib");
            if !lib_present(&dir) {
                assert!(
                    env::var_os("DISLMDB_NO_AUTOBUILD").is_none(),
                    "libdislmdb not found in {} (run `make lib`, or set DISLMDB_LIB_DIR)",
                    dir.display()
                );
                let status = Command::new("make")
                    .arg("-C")
                    .arg(root)
                    .arg("lib")
                    .status()
                    .expect("failed to run `make lib` (is make installed?)");
                assert!(
                    status.success() && lib_present(&dir),
                    "`make lib` failed; build libdislmdb manually or set DISLMDB_LIB_DIR"
                );
            }
            println!(
                "cargo:rerun-if-changed={}",
                root.join("include/dislmdb.h").display()
            );
            dir
        }
    };

    println!("cargo:rustc-link-search=native={}", libdir.display());
    println!("cargo:rustc-link-lib=dylib=dislmdb");
    // The shared library carries its own dependencies; rpath lets test/bench
    // binaries find it without DYLD_/LD_LIBRARY_PATH.
    println!("cargo:rustc-link-arg=-Wl,-rpath,{}", libdir.display());
    println!("cargo:rerun-if-changed={}", libdir.join("libdislmdb.dylib").display());
    println!("cargo:rerun-if-changed={}", libdir.join("libdislmdb.so").display());
}
