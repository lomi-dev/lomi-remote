//! `lomiremote pair|access|unpair` (pairing.md §10, E1C): connect one phone, browser or desktop to
//! this computer with a one-time code, over the Host's owner-local `pair.*` calls. There is no
//! command to type a code: the CLI cannot view.
use lomi_remote_protocol::{
    AccessPreset, DeviceDisplayName, LocalHostEvent, LocalPairAccessSet, LocalPairCode,
    LocalPairCodeCreate, LocalPairConfirm, PairAccess, PairCode, PairStatus,
    ipc::{LocalCall, LocalOperatorIntent, LocalResult, LocalStreamEvent},
    rpc::Confirmed,
};
use std::{fmt::Write as _, time::Duration};

pub const PAIR_URL: &str = "https://remote.lomi.dev/pair#";

/// The link the QR code and the "open this" line carry (pairing.md §5.2).
pub fn pair_link(code: &PairCode) -> String {
    format!("{PAIR_URL}{}", code.as_str())
}

/// `gethostname()` without `.local`, lowercase, valid as a device name (1-40 characters).
pub fn device_name() -> DeviceDisplayName {
    let host = lomi_host::suggested_host_display_name(None);
    name_from(host.as_str())
}
fn name_from(host: &str) -> DeviceDisplayName {
    let lower = host.to_lowercase();
    let base = lower.strip_suffix(".local").unwrap_or(&lower);
    let clean: String = base.chars().filter(|c| !c.is_control()).take(40).collect();
    DeviceDisplayName::try_from(clean.trim().to_owned())
        .or_else(|_| DeviceDisplayName::try_from("lomi-host".to_owned()))
        .expect("fixed fallback device name is valid")
}

pub fn create_call(preset: AccessPreset) -> LocalCall {
    LocalCall::PairCodeCreate(LocalPairCodeCreate {
        access: PairAccess::preset(preset).expect("named presets have capabilities"),
        name: device_name(),
        device: None,
        operator_intent: Confirmed::Confirmed,
    })
}
/// `off` is `None`.
pub fn access_set_call(level: &str) -> Option<LocalCall> {
    let access = match level {
        "off" => None,
        _ => Some(PairAccess::preset(preset_of(level)?)?),
    };
    Some(LocalCall::PairAccessSet(LocalPairAccessSet {
        access,
        operator_intent: Confirmed::Confirmed,
    }))
}
fn confirm_call(pair_id: lomi_remote_protocol::PairId) -> LocalCall {
    LocalCall::PairConfirm(LocalPairConfirm {
        pair_id,
        operator_intent: Confirmed::Confirmed,
    })
}
pub fn preset_of(name: &str) -> Option<AccessPreset> {
    match name {
        "view" => Some(AccessPreset::View),
        "work" => Some(AccessPreset::Work),
        "full" => Some(AccessPreset::Full),
        _ => None,
    }
}

/// The wire name (`work`, `terminal.control`) of an enum value, from `serde_json::to_value`.
fn wire(value: serde_json::Result<serde_json::Value>) -> String {
    value
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}
fn access_line(access: &Option<PairAccess>) -> String {
    match access {
        None => "off".to_owned(),
        Some(a) => {
            let caps: Vec<_> = Vec::from(a.capabilities().clone())
                .iter()
                .map(|c| wire(serde_json::to_value(c)))
                .collect();
            format!(
                "{} ({})",
                wire(serde_json::to_value(a.kind())),
                caps.join(" ")
            )
        }
    }
}
/// `XXXX-XXXX` for the 8-symbol check value.
pub fn check_text(check: &str) -> String {
    match (check.get(..4), check.get(4..)) {
        (Some(a), Some(b)) => format!("{a}-{b}"),
        _ => check.to_owned(),
    }
}
fn label(s: &str) -> String {
    crate::ui::safe_label(s)
}

/// The text of `lomiremote access` and the status block of the TUI screen.
pub fn render(status: &PairStatus) -> String {
    let Some(p) = &status.pair else {
        return "Not paired\n".to_owned();
    };
    let mut out = format!(
        "Paired with: {} ({})\nThis computer: {}\nYou share with it: {}\nIt shares with you: {}\n",
        label(p.partner.name.as_str()),
        wire(serde_json::to_value(p.partner.kind)),
        label(p.me.name.as_str()),
        access_line(&p.outgoing),
        access_line(&p.incoming),
    );
    if let Some(check) = &p.check {
        let _ = writeln!(out, "Check value: {}", check_text(check.as_str()));
    }
    out
}

/// A QR code as Unicode half blocks, two modules per character row. Light modules are the filled
/// ones (as `qrencode -t UTF8` does) so a light quiet zone surrounds the code on a dark terminal.
pub fn qr_lines(text: &str) -> Vec<String> {
    use qrcodegen::{QrCode, QrCodeEcc};
    let Ok(qr) = QrCode::encode_text(text, QrCodeEcc::Low) else {
        return Vec::new();
    };
    const BORDER: i32 = 2;
    let (lo, hi) = (-BORDER, qr.size() + BORDER);
    let dark = |x: i32, y: i32| y < qr.size() && qr.get_module(x, y);
    (lo..hi)
        .step_by(2)
        .map(|y| {
            (lo..hi)
                .map(|x| match (dark(x, y), dark(x, y + 1)) {
                    (true, true) => ' ',
                    (true, false) => '▄',
                    (false, true) => '▀',
                    (false, false) => '█',
                })
                .collect()
        })
        .collect()
}

pub fn countdown(expires_at_ms: u64, now_ms: u64) -> String {
    let left = expires_at_ms.saturating_sub(now_ms) / 1000;
    format!("{}:{:02}", left / 60, left % 60)
}
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Waiting,
    Connected(String),
    /// Expired or cancelled: neither a pair nor an open code.
    Ended,
}
pub fn outcome(status: &PairStatus) -> Outcome {
    match (&status.pair, &status.code) {
        (Some(p), _) => {
            let mut text = format!(
                "Connected: {} ↔ {}",
                label(p.me.name.as_str()),
                label(p.partner.name.as_str())
            );
            if let Some(check) = &p.check {
                let _ = write!(
                    text,
                    "\nCheck value: {} (the other device shows the same)",
                    check_text(check.as_str())
                );
            }
            Outcome::Connected(text)
        }
        (None, Some(_)) => Outcome::Waiting,
        (None, None) => Outcome::Ended,
    }
}

pub enum CallError {
    Conflict,
    Exit(u8),
}
/// One connection to the Host: requests and, after `host.events`, its events.
pub trait Link {
    fn call(&mut self, call: LocalCall) -> Result<LocalResult, CallError>;
    /// Waits up to `timeout` for the next Host event.
    fn event(&mut self, timeout: Duration) -> Result<Option<PairStatus>, u8>;
}

#[cfg(any(unix, windows))]
mod link {
    use super::*;
    use crate::terminal_commands::{Failure, LocalClient};

    pub struct Client(pub LocalClient);
    impl Link for Client {
        fn call(&mut self, call: LocalCall) -> Result<LocalResult, CallError> {
            use lomi_remote_protocol::ipc::LocalError;
            match self.0.request(call) {
                Ok(response) => response.result.map_err(|error| match error {
                    LocalError::Conflict => CallError::Conflict,
                    other => {
                        eprintln!("{other:?}");
                        CallError::Exit(match other {
                            LocalError::InvalidArgument => 2,
                            LocalError::PermissionDenied => 5,
                            LocalError::VersionMismatch => 6,
                            LocalError::Unavailable => 4,
                            _ => 7,
                        })
                    }
                }),
                Err(error) => {
                    let failure = Failure::connect(error);
                    eprintln!("{}", failure.code);
                    Err(CallError::Exit(failure.exit))
                }
            }
        }
        fn event(&mut self, timeout: Duration) -> Result<Option<PairStatus>, u8> {
            match self.0.next_event(timeout) {
                Ok(Some(LocalStreamEvent::Host(LocalHostEvent::PairChanged(status)))) => {
                    Ok(Some(*status))
                }
                Ok(_) => Ok(None),
                Err(error) => {
                    let failure = Failure::connect(error);
                    eprintln!("{}", failure.code);
                    Err(failure.exit)
                }
            }
        }
    }

    pub fn connect(profile: &std::path::Path) -> Result<Client, u8> {
        #[cfg(target_os = "macos")]
        let client = crate::terminal_commands::connect_installed_macos_host(profile)
            .map_err(|code| Failure::new(code, crate::terminal_commands::host_failure_exit(code)));
        #[cfg(not(target_os = "macos"))]
        let client = LocalClient::connect(profile).map_err(Failure::connect);
        client.map(Client).map_err(|failure| {
            eprintln!("{}", failure.code);
            failure.exit
        })
    }
}

/// Puts the terminal in raw mode so Ctrl-C arrives as a key and can cancel the code first.
struct Raw(bool);
impl Raw {
    fn new() -> Self {
        use std::io::IsTerminal;
        Self(std::io::stdin().is_terminal() && crossterm::terminal::enable_raw_mode().is_ok())
    }
    fn cancelled(&self) -> bool {
        use crossterm::event::{Event, KeyCode, KeyModifiers, poll, read};
        self.0
            && poll(Duration::ZERO).unwrap_or(false)
            && matches!(read(), Ok(Event::Key(k))
                if k.code == KeyCode::Esc
                    || (k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL)))
    }
}
impl Drop for Raw {
    fn drop(&mut self) {
        if self.0 {
            let _ = crossterm::terminal::disable_raw_mode();
        }
    }
}

#[cfg(any(unix, windows))]
pub fn run(profile: &std::path::Path, args: &clap::ArgMatches) -> u8 {
    let json = args.get_flag("json");
    if args.get_flag("confirm") {
        return match link::connect(profile) {
            Ok(mut client) => confirm_pending(&mut client),
            Err(exit) => exit,
        };
    }
    let preset = args
        .get_one::<String>("access")
        .and_then(|a| preset_of(a))
        .unwrap_or(AccessPreset::Work);
    match link::connect(profile) {
        Ok(mut client) => pair(&mut client, preset, json, &mut ask_same_code),
        Err(exit) => exit,
    }
}
#[cfg(not(any(unix, windows)))]
pub fn run(_profile: &std::path::Path, _args: &clap::ArgMatches) -> u8 {
    eprintln!("UNSUPPORTED_LOCAL_OPERATION");
    3
}

/// `Some(answer)` on a terminal, `None` when there is nobody to ask.
fn ask_same_code() -> Option<bool> {
    use std::io::{IsTerminal, Write};
    if !std::io::stdin().is_terminal() {
        return None;
    }
    print!("Does the other device show the same code? [y/N] ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    Some(matches!(line.trim(), "y" | "Y"))
}

/// `pair --confirm`: the owner compared the check value of a pair left pending.
fn confirm_pending(link: &mut dyn Link) -> u8 {
    let pair_id = match link.call(LocalCall::PairStatus {}) {
        Ok(LocalResult::PairStatus(s)) => s.pair.filter(|p| p.awaiting_confirm).map(|p| p.pair_id),
        Ok(_) => None,
        Err(CallError::Exit(exit)) => return exit,
        Err(CallError::Conflict) => None,
    };
    match pair_id {
        Some(id) => confirm_with(link, id),
        None => {
            eprintln!("No pair is waiting for confirmation");
            7
        }
    }
}
fn confirm_with(link: &mut dyn Link, pair_id: lomi_remote_protocol::PairId) -> u8 {
    match link.call(confirm_call(pair_id)) {
        Ok(_) => {
            println!("Confirmed. The other device may now connect.");
            0
        }
        Err(CallError::Conflict) => 7,
        Err(CallError::Exit(exit)) => exit,
    }
}

/// Shows a code and waits for the partner, then asks the owner to compare the check value
/// (`ask` answers `None` without a terminal: the pair stays pending). Exit: 0 connected (and
/// confirmed, or left pending), 7 conflict, expired, cancelled by the Host or codes differ, 130
/// cancelled with Ctrl-C.
pub fn pair(
    link: &mut dyn Link,
    preset: AccessPreset,
    json: bool,
    ask: &mut dyn FnMut() -> Option<bool>,
) -> u8 {
    // Subscribe first so no change between the code and the first event is missed.
    if let Err(CallError::Exit(exit)) = link.call(LocalCall::HostEvents {}) {
        return exit;
    }
    let code = match link.call(create_call(preset)) {
        Ok(LocalResult::PairCode(code)) => code,
        Ok(_) => {
            eprintln!("UNEXPECTED_LOCAL_RESPONSE");
            return 6;
        }
        Err(CallError::Conflict) => {
            eprintln!("This account already has a paired device; run `lomiremote unpair` first");
            return 7;
        }
        Err(CallError::Exit(exit)) => return exit,
    };
    show(&code, json);
    let expires = code.expires_at.0;
    let raw = Raw::new();
    let tty = raw.0;
    let mut last = String::new();
    let end = loop {
        if raw.cancelled() {
            let _ = link.call(LocalCall::PairCodeCancel {});
            break Err(130);
        }
        let status = match link.event(Duration::from_millis(250)) {
            Ok(status) => status,
            Err(exit) => break Err(exit),
        };
        let status = match status {
            Some(status) => Some(status),
            // A missed expiry event must not leave the command waiting for ever.
            None if now_ms() >= expires => match link.call(LocalCall::PairStatus {}) {
                Ok(LocalResult::PairStatus(status)) => Some(*status),
                _ => None,
            },
            None => None,
        };
        match status.as_ref().map(outcome) {
            Some(Outcome::Connected(text)) => {
                break Ok((text, status.unwrap()));
            }
            Some(Outcome::Ended) => break Err(7),
            _ => {}
        }
        if !json && tty {
            let line = format!(
                "Expires in {}  (Ctrl-C cancels)",
                countdown(expires, now_ms())
            );
            if line != last {
                print!("\r{line}\x1b[K");
                let _ = std::io::Write::flush(&mut std::io::stdout());
                last = line;
            }
        }
    };
    drop(raw);
    if tty {
        println!("\r\x1b[K");
    }
    match end {
        Ok((text, status)) => {
            if json {
                let _ = serde_json::to_writer(
                    std::io::stdout().lock(),
                    &LocalResult::PairStatus(Box::new(status.clone())),
                );
                println!();
            } else {
                println!("{text}");
            }
            let Some(id) = status
                .pair
                .as_ref()
                .filter(|p| p.awaiting_confirm)
                .map(|p| p.pair_id)
            else {
                return 0;
            };
            match if json { None } else { ask() } {
                Some(true) => confirm_with(link, id),
                Some(false) => {
                    let intent = LocalOperatorIntent {
                        operator_intent: Confirmed::Confirmed,
                    };
                    match link.call(LocalCall::Unpair(intent)) {
                        Ok(_) => {
                            eprintln!("Disconnected: the codes differ.");
                            7
                        }
                        Err(CallError::Exit(exit)) => exit,
                        Err(CallError::Conflict) => 7,
                    }
                }
                None => {
                    println!(
                        "Waiting for your confirmation. Compare the check value on both devices, then run `lomiremote pair --confirm` (or `lomiremote unpair --confirm`). The pair dissolves after 10 minutes."
                    );
                    0
                }
            }
        }
        Err(130) => {
            eprintln!("Cancelled; the code no longer works.");
            130
        }
        Err(7) => {
            eprintln!("The code expired or was cancelled. Run `lomiremote pair` for a new one.");
            7
        }
        Err(exit) => exit,
    }
}

fn show(code: &LocalPairCode, json: bool) {
    if json {
        let _ = serde_json::to_writer(
            std::io::stdout().lock(),
            &serde_json::json!({"version": 1, "code": code.code.as_str(),
                "link": pair_link(&code.code), "expiresAt": code.expires_at}),
        );
        println!();
        return;
    }
    let link = pair_link(&code.code);
    println!(
        "Code: {}\nOpen on the other device: {link}\nOr scan:\n",
        code.code.display()
    );
    for line in qr_lines(&link) {
        println!("{line}");
    }
    println!(
        "\nAccess for the other device: {}\n",
        access_line(&Some(code.access.clone()))
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli;
    use lomi_remote_protocol::{DecimalU64, PairPeer, PairSlot, PairView};
    use std::collections::VecDeque;

    fn code() -> PairCode {
        PairCode::try_from("K7Q4M2XD".to_owned()).unwrap()
    }
    fn peer(slot: u8, kind: &str, name: &str) -> PairPeer {
        serde_json::from_value(serde_json::json!(
            {"slot": slot, "kind": kind, "name": name, "lastSeenAt": null}
        ))
        .unwrap()
    }
    fn status(pair: bool, open_code: bool) -> PairStatus {
        let _ = PairSlot::CREATOR;
        PairStatus {
            pair: pair.then(|| {
                serde_json::from_value::<PairView>(serde_json::json!({
                    "pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60", "epoch": "2",
                    "me": peer(1, "host", "woro-server"),
                    "partner": peer(2, "mobile", "iPhone"),
                    "outgoing": PairAccess::preset(AccessPreset::Work),
                    "incoming": null,
                    "partnerDeviceFingerprint": null, "partnerHostFingerprint": null,
                    "check": "QS0TWNFM", "awaitingConfirm": false
                }))
                .unwrap()
            }),
            code: open_code.then(|| LocalPairCode {
                code: code(),
                expires_at: DecimalU64(u64::MAX),
                access: PairAccess::preset(AccessPreset::Work).unwrap(),
            }),
        }
    }

    #[test]
    fn qr_is_square_nonempty_and_deterministic() {
        let a = qr_lines(&pair_link(&code()));
        assert!(!a.is_empty());
        assert_eq!(a, qr_lines(&pair_link(&code())));
        let width = a[0].chars().count();
        assert!(a.iter().all(|l| l.chars().count() == width));
        // Two modules per row; the quiet zone makes the symbol square in modules.
        assert!((a.len() * 2).abs_diff(width) <= 1);
    }

    #[test]
    fn names_follow_the_device_name_rules() {
        assert_eq!(name_from("Woro-MacBook.local").as_str(), "woro-macbook");
        assert_eq!(name_from(&"A".repeat(60)).as_str().len(), 40);
        assert_eq!(name_from("  \n").as_str(), "lomi-host");
    }

    #[test]
    fn presets_and_off_map_to_the_access_calls() {
        assert!(matches!(
            access_set_call("off"),
            Some(LocalCall::PairAccessSet(s)) if s.access.is_none()
        ));
        assert!(matches!(
            access_set_call("view"),
            Some(LocalCall::PairAccessSet(s)) if s.access.as_ref().is_some_and(|a| a.kind() == AccessPreset::View)
        ));
        assert!(access_set_call("custom").is_none());
        assert!(matches!(
            create_call(AccessPreset::Full),
            LocalCall::PairCodeCreate(c) if c.device.is_none() && c.access.kind() == AccessPreset::Full
        ));
    }

    #[test]
    fn commands_parse_and_removed_ones_are_gone() {
        let parse = |a: &[&str]| cli::command().try_get_matches_from([&["lomiremote"], a].concat());
        for ok in [
            &["pair"][..],
            &["pair", "--access", "full"],
            &["pair", "--confirm"],
            &["access"],
            &["access", "set", "off"],
            &["unpair", "--confirm"],
        ] {
            assert!(parse(ok).is_ok(), "{ok:?}");
        }
        for bad in [
            &["pair", "--access", "off"][..],
            &["access", "set", "custom"],
            &["devices", "list"],
            &["workspace", "share", "x"],
            &["workspace", "unshare", "x"],
            &["chat", "enable", "x"],
            &["chat", "disable", "x"],
            &["chat", "ceiling", "x", "full"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn status_text_and_outcomes() {
        assert_eq!(render(&status(false, false)), "Not paired\n");
        let text = render(&status(true, false));
        assert!(text.contains("Paired with: iPhone (mobile)") && text.contains("work ("));
        assert!(text.contains("It shares with you: off") && text.contains("QS0T-WNFM"));
        assert_eq!(outcome(&status(false, true)), Outcome::Waiting);
        assert_eq!(outcome(&status(false, false)), Outcome::Ended);
        assert!(matches!(outcome(&status(true, false)),
            Outcome::Connected(t) if t.starts_with("Connected: woro-server ↔ iPhone") && t.contains("QS0T-WNFM")));
        assert_eq!(countdown(61_000, 0), "1:01");
    }

    struct Fake {
        calls: Vec<LocalCall>,
        create: Result<LocalResult, u8>,
        events: VecDeque<PairStatus>,
    }
    impl Link for Fake {
        fn call(&mut self, call: LocalCall) -> Result<LocalResult, CallError> {
            self.calls.push(call.clone());
            match call {
                LocalCall::PairCodeCreate(_) => self.create.clone().map_err(|e| {
                    if e == 7 {
                        CallError::Conflict
                    } else {
                        CallError::Exit(e)
                    }
                }),
                _ => Ok(LocalResult::PairStatus(Box::new(status(false, false)))),
            }
        }
        fn event(&mut self, _: Duration) -> Result<Option<PairStatus>, u8> {
            Ok(self.events.pop_front())
        }
    }
    fn fake(create: Result<LocalResult, u8>, events: Vec<PairStatus>) -> Fake {
        Fake {
            calls: Vec::new(),
            create,
            events: events.into(),
        }
    }
    fn created() -> Result<LocalResult, u8> {
        Ok(LocalResult::PairCode(status(false, true).code.unwrap()))
    }

    #[test]
    fn pair_waits_then_ends_on_connect_expiry_or_conflict() {
        let mut ok = fake(created(), vec![status(false, true), status(true, false)]);
        assert_eq!(pair(&mut ok, AccessPreset::Work, true, &mut || None), 0);
        assert!(matches!(ok.calls[0], LocalCall::HostEvents {}));
        assert!(matches!(ok.calls[1], LocalCall::PairCodeCreate(_)));
        let mut expired = fake(created(), vec![status(false, true), status(false, false)]);
        assert_eq!(
            pair(&mut expired, AccessPreset::Work, true, &mut || None),
            7
        );
        let mut conflict = fake(Err(7), vec![]);
        assert_eq!(
            pair(&mut conflict, AccessPreset::Work, true, &mut || None),
            7
        );
        assert_eq!(conflict.calls.len(), 2);
    }

    fn awaiting() -> PairStatus {
        let mut s = status(true, false);
        s.pair.as_mut().unwrap().awaiting_confirm = true;
        s
    }

    #[test]
    fn the_owner_confirms_or_the_pair_is_dropped() {
        let confirmed = |c: &Fake| {
            c.calls
                .iter()
                .any(|c| matches!(c, LocalCall::PairConfirm(_)))
        };
        let unpaired = |c: &Fake| c.calls.iter().any(|c| matches!(c, LocalCall::Unpair(_)));
        let mut yes = fake(created(), vec![awaiting()]);
        assert_eq!(
            pair(&mut yes, AccessPreset::Work, false, &mut || Some(true)),
            0
        );
        assert!(confirmed(&yes) && !unpaired(&yes));
        let mut no = fake(created(), vec![awaiting()]);
        assert_eq!(
            pair(&mut no, AccessPreset::Work, false, &mut || Some(false)),
            7
        );
        assert!(unpaired(&no) && !confirmed(&no));
        // No terminal: left pending, nothing sent.
        let mut quiet = fake(created(), vec![awaiting()]);
        assert_eq!(pair(&mut quiet, AccessPreset::Work, false, &mut || None), 0);
        assert!(!confirmed(&quiet) && !unpaired(&quiet));
    }

    #[test]
    fn pair_confirm_needs_a_pending_pair() {
        let mut none = fake(created(), vec![]);
        assert_eq!(confirm_pending(&mut none), 7, "status() has no pair");
        assert!(
            !none
                .calls
                .iter()
                .any(|c| matches!(c, LocalCall::PairConfirm(_)))
        );
    }
}
