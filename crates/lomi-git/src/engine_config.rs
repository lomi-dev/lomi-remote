//! The one Wasmtime `Config` of the Git worker. `build.rs` includes this file to precompile the
//! module, and the runtime uses it to build the `Engine`; a serialized module only loads into an
//! engine whose config matches, so the two must never diverge.
use wasmtime::Config;

pub(crate) fn engine_config(pulley: bool) -> Result<Config, wasmtime::Error> {
    let mut config = Config::new();
    if pulley {
        // Hardened Runtime cannot use Wasmtime's native JIT mappings.
        config.target("pulley64")?;
    }
    config
        .consume_fuel(true)
        .epoch_interruption(true)
        .max_wasm_stack(512 * 1024);
    Ok(config)
}
