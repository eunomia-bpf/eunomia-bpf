//!  SPDX-License-Identifier: MIT
//!
//! Copyright (c) 2023, eunomia-bpf
//! All rights reserved.
//!
use std::{
    fs,
    process::{Command, Output},
};

use tempfile::TempDir;

/// Run `ecc` where no libclang can be found: `clang-sys` searches only
/// `LIBCLANG_PATH` when it is set, and this one is an empty directory.
fn ecc_without_libclang(args: &[&str]) -> Output {
    let empty_dir = TempDir::new().unwrap();
    Command::new(env!("CARGO_BIN_EXE_ecc-rs"))
        .args(args)
        .env("LIBCLANG_PATH", empty_dir.path())
        .env_remove("EUNOMIA_APPIMAGE_DEFINED_LD_LIBRARY_PATH")
        .output()
        .unwrap()
}

#[test]
fn help_and_version_do_not_need_libclang() {
    for flag in ["--help", "--version"] {
        let output = ecc_without_libclang(&[flag]);
        assert!(
            output.status.success(),
            "ecc {flag}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn compiling_without_libclang_fails_cleanly() {
    let dir = TempDir::new().unwrap();
    let source = dir.path().join("minimal.bpf.c");
    fs::write(
        &source,
        r#"#include <vmlinux.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

SEC("tp/syscalls/sys_enter_write")
int handle_write(void *ctx) { return 0; }
"#,
    )
    .unwrap();

    let output = ecc_without_libclang(&[source.to_str().unwrap()]);
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(!output.status.success(), "{log}");
    assert!(log.contains("Failed to load libclang"), "{log}");
    assert!(!log.contains("panicked"), "{log}");
    assert!(!dir.path().join("minimal.bpf.o").exists());
    assert!(!dir.path().join("package.json").exists());
}
