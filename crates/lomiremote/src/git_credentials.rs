//! Explicit local setup; secrets are read without echo, never command arguments.
use clap::ArgMatches;
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    terminal,
};
use lomi_host::{GitCredentials, git_credentials::HostGitCredentials};
use lomi_remote_protocol::ipc::LocalAuthConfiguration;
use std::{
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
};

struct RawInput;
impl Drop for RawInput {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
    }
}

fn read_field(prompt: &str, target: &mut Vec<u8>) -> Result<(), &'static str> {
    eprint!("{prompt}");
    io::stderr()
        .flush()
        .map_err(|_| "GIT_CREDENTIAL_INPUT_UNAVAILABLE")?;
    terminal::enable_raw_mode().map_err(|_| "GIT_CREDENTIAL_INPUT_UNAVAILABLE")?;
    let _raw = RawInput;
    loop {
        match event::read().map_err(|_| "GIT_CREDENTIAL_INPUT_UNAVAILABLE")? {
            Event::Key(key) if key.kind == KeyEventKind::Press => match key.code {
                KeyCode::Char('c' | 'd') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    return Err("GIT_CREDENTIAL_INPUT_CANCELLED");
                }
                KeyCode::Esc => return Err("GIT_CREDENTIAL_INPUT_CANCELLED"),
                KeyCode::Enter if !target.is_empty() => break,
                KeyCode::Backspace => {
                    if !target.is_empty() {
                        let mut end = target.len() - 1;
                        while end > 0 && target[end] & 0xc0 == 0x80 {
                            end -= 1;
                        }
                        target[end..].fill(0);
                        target.truncate(end);
                    }
                }
                KeyCode::Char(character)
                    if !character.is_control()
                        && !key
                            .modifiers
                            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
                {
                    let mut buffer = [0u8; 4];
                    let bytes = character.encode_utf8(&mut buffer).as_bytes();
                    if target.len() + bytes.len() > 8192 {
                        return Err("GIT_CREDENTIAL_INPUT_TOO_LARGE");
                    }
                    target.extend_from_slice(bytes);
                    buffer.fill(0);
                }
                _ => (),
            },
            Event::Paste(value) => {
                let mut bytes = value.into_bytes();
                let valid = target.len() + bytes.len() <= 8192
                    && !bytes.iter().any(|byte| matches!(byte, 0 | b'\r' | b'\n'));
                if valid {
                    target.extend_from_slice(&bytes);
                }
                bytes.fill(0);
                if !valid {
                    return Err("GIT_CREDENTIAL_INPUT_INVALID");
                }
            }
            _ => (),
        }
    }
    drop(_raw);
    eprintln!();
    Ok(())
}

/// The secret storage must be the one the Host itself uses, so it is read from
/// the Host's stored configuration; the flags only describe a first choice and
/// may not contradict it (audit X3-7). A running Host's store is not readable
/// here, so only then (or when nothing is stored) the flags decide.
fn host_auth_configuration(profile: &Path, args: &ArgMatches) -> Result<LocalAuthConfiguration, String> {
    let stored = match lomi_host::inspect_setup(profile) {
        lomi_host::SetupInspection::Ready(observation) => observation.auth_configuration,
        _ => None,
    };
    let keychain = args.get_one::<PathBuf>("keychain-path").map(PathBuf::as_path);
    let acknowledged = args.get_flag("ack-os-permissions-only");
    choose_configuration(stored, keychain.is_some() || acknowledged, || {
        crate::bootstrap::default_auth_configuration(keychain, acknowledged)
            .map_err(|error| error.to_string())
    })
}

fn choose_configuration(
    stored: Option<LocalAuthConfiguration>,
    flags_given: bool,
    requested: impl FnOnce() -> Result<LocalAuthConfiguration, String>,
) -> Result<LocalAuthConfiguration, String> {
    let Some(stored) = stored else {
        return requested();
    };
    if flags_given {
        let requested = requested()?;
        if requested.provider != stored.provider || requested.keychain_path != stored.keychain_path {
            return Err("AUTH_CONFIGURATION_MISMATCH".into());
        }
    }
    Ok(stored)
}

pub fn run(profile: &Path, args: &ArgMatches) -> u8 {
    let result = (|| -> Result<(), String> {
        let (command, args) = args.subcommand().ok_or("INVALID_ARGUMENT")?;
        if !matches!(command, "set" | "clear") {
            return Err("INVALID_ARGUMENT".into());
        }
        if !args.get_flag("confirm") {
            return Err("CONFIRMATION_REQUIRED".into());
        }
        let url = args.get_one::<String>("url").ok_or("INVALID_ARGUMENT")?;
        let configuration = host_auth_configuration(profile, args)?;
        let storage = HostGitCredentials::new(profile.to_owned(), configuration)
            .map_err(|error| error.to_string())?;
        let credentials = if command == "set" {
            if !(io::stdin().is_terminal() && io::stderr().is_terminal()) {
                return Err("INTERACTIVE_TERMINAL_REQUIRED".into());
            }
            let mut credentials = GitCredentials {
                username: Vec::new().into(),
                password: Vec::new().into(),
            };
            read_field("Git username (hidden): ", &mut credentials.username)?;
            read_field(
                "Git password or access token (hidden): ",
                &mut credentials.password,
            )?;
            Some(credentials)
        } else {
            None
        };
        storage
            .replace(url, credentials)
            .map_err(|error| error.to_string())?;
        Ok(())
    })();
    match result {
        Ok(()) => {
            println!("Git credential storage updated.");
            0
        }
        Err(code) => {
            eprintln!("{code}");
            4
        }
    }
}

/// `lomiremote chat-key set|clear --provider <id>`: the API key of a chat provider, read from the
/// terminal without echo and stored where Git credentials are. Never a remote operation.
pub fn run_chat_key(profile: &Path, args: &ArgMatches) -> u8 {
    let result = (|| -> Result<(), String> {
        let (command, args) = args.subcommand().ok_or("INVALID_ARGUMENT")?;
        if !matches!(command, "set" | "clear") {
            return Err("INVALID_ARGUMENT".into());
        }
        if !args.get_flag("confirm") {
            return Err("CONFIRMATION_REQUIRED".into());
        }
        let provider = args
            .get_one::<String>("provider")
            .ok_or("INVALID_ARGUMENT")?;
        let configuration = host_auth_configuration(profile, args)?;
        let storage = HostGitCredentials::new(profile.to_owned(), configuration)
            .map_err(|error| error.to_string())?;
        let mut key = GitCredentials {
            username: Vec::new().into(),
            password: Vec::new().into(),
        };
        if command == "set" {
            if !(io::stdin().is_terminal() && io::stderr().is_terminal()) {
                return Err("INTERACTIVE_TERMINAL_REQUIRED".into());
            }
            read_field("API key (hidden): ", &mut key.password)?;
        }
        storage
            .replace_chat_key(provider, (command == "set").then_some(&key.password[..]))
            .map_err(|error| error.to_string())
    })();
    match result {
        Ok(()) => {
            println!("Chat provider key storage updated.");
            0
        }
        Err(code) => {
            eprintln!("{code}");
            4
        }
    }
}

#[cfg(test)]
mod configuration_tests {
    use super::*;

    fn configuration(provider: &str, acknowledgement: Option<&str>) -> LocalAuthConfiguration {
        serde_json::from_value(serde_json::json!({
            "version": 1,
            "origin": "https://auth.example.test",
            "clientId": "lomi-host",
            "provider": provider,
            "keychainPath": null,
            "protectedFileAcknowledgement": acknowledgement,
        }))
        .unwrap()
    }

    #[test]
    fn the_hosts_stored_provider_wins_and_conflicting_flags_are_rejected() {
        let file = configuration("protectedFile", Some("osPermissionsOnly"));
        let keyring = configuration("linuxSecretService", None);
        // No flags: the stored configuration is used, whatever the CLI would pick.
        assert_eq!(
            choose_configuration(Some(file.clone()), false, || Ok(keyring.clone())).unwrap(),
            file
        );
        // Flags that select another store than the Host uses are refused.
        assert_eq!(
            choose_configuration(Some(file.clone()), true, || Ok(keyring.clone())).unwrap_err(),
            "AUTH_CONFIGURATION_MISMATCH"
        );
        // Matching flags are fine; nothing stored: the flags decide.
        assert!(choose_configuration(Some(file.clone()), true, || Ok(file.clone())).is_ok());
        assert_eq!(
            choose_configuration(None, false, || Ok(keyring.clone())).unwrap(),
            keyring
        );
    }
}
