//! Builds zigil and Zydis from the `third_party` submodules, on Windows and
//! with the `build` feature only:
//! zigil reads PE headers through `windows.h`. Elsewhere the crate compiles
//! to stubs that report zigil as unavailable.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") || env::var_os("CARGO_FEATURE_BUILD").is_none() {
        return;
    }
    let third = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../third_party");
    let zydis = third.join("zydis");
    let zycore = zydis.join("dependencies/zycore");
    let zigil = third.join("zigil");
    for f in [zydis.join("src/Decoder.c"), zycore.join("src/Zycore.c"), zigil.join("src/zigil/zigil_c.cc")] {
        if !f.exists() {
            panic!(
                "{} is missing. zigil is built from git submodules; run\n  git submodule update --init --recursive",
                f.display()
            );
        }
    }
    println!("cargo:rerun-if-changed={}", zigil.join("src").display());
    println!("cargo:rerun-if-changed={}", zigil.join("include").display());

    let includes = [zydis.join("include"), zycore.join("include"), zydis.join("src")];
    let mut cpp = cc::Build::new();
    cpp.cpp(true)
        .std("c++20")
        .files(
            ["src/zigil/zigil_c.cc", "src/zigil/scanner.cc", "src/zigil/analyzer/pe_analyzer.cc"]
                .map(|f| zigil.join(f)),
        )
        .include(zigil.join("include"))
        .includes(&includes)
        .define("ZYDIS_STATIC_BUILD", None)
        .define("ZYCORE_STATIC_BUILD", None)
        .warnings(false);
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu") {
        // Link libstdc++ statically, so zidro.exe needs no MinGW DLLs next to it.
        cpp.cpp_link_stdlib(None);
        cpp.compile("zigil");
        let compiler = cpp.get_compiler();
        for lib in ["libstdc++.a", "libwinpthread.a"] {
            let out = Command::new(compiler.path()).arg(format!("-print-file-name={lib}")).output();
            let path = out.map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim())).unwrap_or_default();
            if let Some(dir) = path.parent().filter(|_| path.is_absolute()) {
                println!("cargo:rustc-link-search=native={}", dir.display());
            }
        }
        println!("cargo:rustc-link-lib=static=stdc++");
        println!("cargo:rustc-link-lib=static=winpthread");
    } else {
        cpp.compile("zigil");
    }
    // After zigil, so the linker sees zigil's references to Zydis first.
    let mut c = cc::Build::new();
    c.files(c_files(&zydis.join("src")))
        .files(c_files(&zycore.join("src")))
        .files(c_files(&zycore.join("src/API")))
        .includes(&includes)
        .define("ZYDIS_STATIC_BUILD", None)
        .define("ZYCORE_STATIC_BUILD", None)
        .warnings(false)
        .compile("zydis");
}

fn c_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "c"))
        .collect();
    files.sort();
    files
}
