//! Shared Lomi Remote client core. Pure logic only: no sockets, threads or clocks.
//!
//! * [`frame`]: relay link frame codec, pinned by `test-vectors/relay-frames.json`.
//! * [`link`]: link client state machine for role `device` (sans-I/O).
//! * [`session`]: the `POST /remote/session` startup request and response.
//! * [`bridge`]: the one handle-based byte/JSON boundary every platform binds (WASM, C ABI in
//!   [`ffi`], JNI).
//! * [`terminal`]: renderer-ready decoding of `terminal` stream messages (flat typed-array buffers).
//! * [`tunnel`]: client tunnel (Noise handshake, streams, resume cursors) over a link circuit.
//! * [`direct`], [`race`]: the direct TCP path next to the relay and the choice between them.
//! * [`directory`]: on-device Host directory, merged with server data, sealed at rest.

pub mod bridge;
pub mod direct;
pub mod directory;
#[cfg(not(target_arch = "wasm32"))]
pub mod ffi;
pub mod frame;
pub mod json;
pub mod link;
pub mod race;
pub mod session;
pub mod terminal;
pub mod tunnel;

/// Core version, identical to the crate version.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(all(target_arch = "wasm32", feature = "browser"))]
mod browser {
    use wasm_bindgen::prelude::*;

    /// See [`crate::bridge::call`]; `args` is a JSON object, `payload` raw bytes. Both are taken
    /// by value so that the copies the glue made in linear memory (they can hold a seed, a
    /// pairing code or directory keys) are wiped before they are freed.
    #[wasm_bindgen]
    pub fn call(handle: u32, op: &str, args: Vec<u8>, payload: Vec<u8>) -> Vec<u8> {
        let args = zeroize::Zeroizing::new(args);
        let payload = zeroize::Zeroizing::new(payload);
        crate::bridge::call(handle, op, &args, &payload)
    }

    #[wasm_bindgen]
    pub fn free(handle: u32) {
        crate::bridge::free(handle);
    }
}
