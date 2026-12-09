//! Descriptor-relative filesystem operations for native project files.
//!
//! This crate contains no application protocol, GUI, or host-service types.

mod types;
pub use types::*;

/// True for names the project-file policy never exposes (see `lomi_fs_policy::is_denied_name`).
pub(crate) fn is_denied_component(part: &str) -> bool {
    lomi_fs_policy::is_denied_name(part.as_bytes())
}

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::{
    open_absolute_directory, open_file_at, rename_exclusive, snapshot_file, stamp_file,
    validate_relative,
};
#[cfg(unix)]
mod trash;
#[cfg(unix)]
pub use trash::from_ticket;

#[cfg(not(unix))]
mod unsupported;
#[cfg(not(unix))]
pub use unsupported::from_ticket;
#[cfg(not(unix))]
pub use unsupported::{
    open_absolute_directory, open_file_at, rename_exclusive, snapshot_file, stamp_file,
    validate_relative,
};

#[cfg(test)]
mod tests {
    use super::is_denied_component as denied;

    #[test]
    fn folding_and_extra_names_are_denied() {
        for name in [
            ".\u{17f}sh",
            "server.\u{212a}ey",
            "credential\u{17f}.json",
            ".SSH",
            "id_ecdsa",
            ".git-credentials",
            ".pgpass",
            ".docker",
            ".kube",
            "Agent-Control-Preferences.json",
            ".g\u{200c}it",
        ] {
            assert!(denied(name), "{name}");
        }
        for name in [".g\u{130}t", "main.rs"] {
            assert!(!denied(name), "{name}");
        }
    }
}
