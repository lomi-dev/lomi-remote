//! Non-interactive reads of CLI credentials from the system credential store.
#[cfg(target_os = "macos")]
use security_framework::{
    base::Error,
    os::macos::keychain::{KeychainUserInteractionLock, SecKeychain},
};
#[cfg(target_os = "macos")]
use std::sync::OnceLock;

// Keychain interaction is process-global. Retain the guard for the entire process
// so overlapping operations cannot reenable password or access-control dialogs.
#[cfg(target_os = "macos")]
static NO_KEYCHAIN_UI: OnceLock<Result<KeychainUserInteractionLock, Error>> = OnceLock::new();

#[cfg(target_os = "macos")]
fn disable_keychain_ui() -> keyring::Result<()> {
    if let Err(error) = NO_KEYCHAIN_UI.get_or_init(SecKeychain::disable_user_interaction) {
        return Err(keyring::Error::NoStorageAccess(Box::new(*error)));
    }
    Ok(())
}

/// Whether this process has already turned Keychain dialogs off for good.
#[cfg(target_os = "macos")]
pub fn keychain_ui_disabled() -> bool {
    NO_KEYCHAIN_UI.get().is_some()
}

pub const CURSOR_SERVICE: &str = "cursor-access-token";
pub const CURSOR_ACCOUNT: &str = "cursor-user";
pub fn is_keychain_permission_denied(error: &keyring::Error) -> bool {
    #[cfg(target_os = "macos")]
    if let keyring::Error::PlatformFailure(cause) | keyring::Error::NoStorageAccess(cause) = error {
        return cause
            .downcast_ref::<Error>()
            .is_some_and(|error| matches!(error.code(), -25293 | -25308));
    }
    let _ = error;
    false
}

pub fn entry(service: &str, account: &str) -> keyring::Result<keyring::Entry> {
    #[cfg(target_os = "macos")]
    disable_keychain_ui()?;
    keyring::Entry::new(service, account)
}

pub fn get_password(service: &str, account: &str, max_bytes: usize) -> keyring::Result<String> {
    #[cfg(target_os = "macos")]
    {
        disable_keychain_ui()?;
        let worker = CLI_READER.get_or_init(|| start_reader(native_cli_password, 128));
        let worker = worker.as_ref().map_err(|_| reader_unavailable())?;
        read_with_worker(
            worker,
            service,
            account,
            max_bytes,
            std::time::Duration::from_secs(3),
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = max_bytes;
        entry(service, account)?.get_password()
    }
}

#[cfg(target_os = "macos")]
struct ReadRequest {
    service: String,
    account: String,
    max_bytes: usize,
    deadline: std::time::Instant,
    response: std::sync::mpsc::Sender<keyring::Result<String>>,
}

#[cfg(target_os = "macos")]
static CLI_READER: OnceLock<Result<std::sync::mpsc::SyncSender<ReadRequest>, std::io::Error>> =
    OnceLock::new();

#[cfg(target_os = "macos")]
fn reader_unavailable() -> keyring::Error {
    keyring::Error::NoStorageAccess(Box::new(std::io::Error::other(
        "The system credential store is busy or unavailable.",
    )))
}

#[cfg(target_os = "macos")]
fn start_reader(
    read: impl Fn(&str, &str, usize) -> keyring::Result<String> + Send + 'static,
    capacity: usize,
) -> Result<std::sync::mpsc::SyncSender<ReadRequest>, std::io::Error> {
    // A stalled Security framework call owns the only worker. The bounded queue
    // covers the maximum CLI batch; saturation never spawns additional threads.
    let (sender, receiver) = std::sync::mpsc::sync_channel::<ReadRequest>(capacity);
    std::thread::Builder::new()
        .name("lomi-cli-keychain".into())
        .spawn(move || {
            while let Ok(request) = receiver.recv() {
                if std::time::Instant::now() >= request.deadline {
                    continue;
                }
                let result = read(&request.service, &request.account, request.max_bytes);
                let _ = request.response.send(result);
            }
        })?;
    Ok(sender)
}

#[cfg(target_os = "macos")]
fn read_with_worker(
    worker: &std::sync::mpsc::SyncSender<ReadRequest>,
    service: &str,
    account: &str,
    max_bytes: usize,
    timeout: std::time::Duration,
) -> keyring::Result<String> {
    let (response, receiver) = std::sync::mpsc::channel();
    worker
        .try_send(ReadRequest {
            service: service.into(),
            account: account.into(),
            max_bytes,
            deadline: std::time::Instant::now() + timeout,
            response,
        })
        .map_err(|_| reader_unavailable())?;
    receiver
        .recv_timeout(timeout)
        .map_err(|_| reader_unavailable())?
}

#[cfg(target_os = "macos")]
fn native_cli_password(service: &str, account: &str, max_bytes: usize) -> keyring::Result<String> {
    disable_keychain_ui()?;
    // Preserve the CLI reader's default search list, rather than limiting it
    // to the user-domain default keychain selected by keyring's Entry.
    let (password, _item) =
        security_framework::os::macos::passwords::find_generic_password(None, service, account)
            .map_err(keyring::macos::decode_error)?;
    if password.len() > max_bytes {
        return Err(keyring::Error::TooLong(
            "CLI credential".into(),
            max_bytes as u32,
        ));
    }
    keyring::error::decode_password(password.to_owned())
}
