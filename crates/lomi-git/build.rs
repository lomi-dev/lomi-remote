//! Precompiles the embedded Git WASI worker so the Host only deserializes it at runtime.
//!
//! Only debug builds (`PROFILE=debug`) or `LOMI_GIT_AOT=1` precompile: the artifact adds about
//! 7 MB, release compiles in ~1.7 s hidden by the Host warm-up, a debug compile takes 1-2 min.
//! AOT targets: macOS (Pulley bytecode, any host) and any target equal to the build host
//! (native code). Every other cross target gets an empty artifact and compiles at runtime.
//! Any failure here also degrades to the runtime compile; it never fails the build.
use std::{env, fs, path::PathBuf};

#[path = "src/engine_config.rs"]
mod engine_config;

fn precompile(pulley: bool) -> Result<Vec<u8>, wasmtime::Error> {
    let wasm = fs::read("assets/lomi-git-read-worker.wasm")?;
    let engine = wasmtime::Engine::new(&engine_config::engine_config(pulley)?)?;
    engine.precompile_module(&wasm)
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=LOMI_GIT_AOT");
    println!("cargo:rerun-if-changed=src/engine_config.rs");
    println!("cargo:rerun-if-changed=assets/lomi-git-read-worker.wasm");
    let pulley = env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "macos");
    let native = env::var("TARGET").ok() == env::var("HOST").ok();
    let wanted = env::var("PROFILE").is_ok_and(|p| p == "debug")
        || env::var("LOMI_GIT_AOT").is_ok_and(|v| v == "1");
    let artifact = if wanted && (pulley || native) {
        precompile(pulley).unwrap_or_else(|error| {
            println!("cargo:warning=Git worker precompile failed, falling back to runtime compile: {error}");
            Vec::new()
        })
    } else {
        Vec::new()
    };
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    fs::write(out.join("lomi-git-read-worker.cwasm"), artifact).expect("write cwasm");
}
