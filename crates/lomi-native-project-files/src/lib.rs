//! Descriptor-relative filesystem operations for native project files.
//!
//! This crate contains no application protocol, GUI, or host-service types.

mod types;
pub use types::*;

/// True for names the project-file policy never exposes. The comparison uses a
/// full Unicode case fold because APFS/NTFS open `.\u{17f}sh` as `.ssh`.
pub(crate) fn is_denied_component(part: &str) -> bool {
    let lower: String = part
        .chars()
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect();
    lower.starts_with(".env")
        || lomi_fs_policy::is_private_staging_name(part.as_bytes())
        || matches!(
            lower.as_str(),
            ".git"
                | ".ssh"
                | ".aws"
                | ".azure"
                | ".gnupg"
                | ".codex"
                | ".docker"
                | ".kube"
                // Desktop Agent control trust bits (YOLO, auto-start); see X2-5.
                | "agent-control-preferences.json"
                | ".netrc"
                | ".npmrc"
                | ".pypirc"
                | ".pgpass"
                | ".git-credentials"
                | "credentials"
                | "credentials.json"
                | "id_rsa"
                | "id_dsa"
                | "id_ecdsa"
                | "id_ed25519"
        )
        || [".pem", ".key", ".p12", ".pfx", ".keystore", ".jks"]
            .iter()
            .any(|suffix| lower.ends_with(suffix))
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
        ] {
            assert!(denied(name), "{name}");
        }
        for name in [".g\u{130}t", ".g\u{200c}it", "main.rs"] {
            assert!(!denied(name), "{name}");
        }
    }
}
