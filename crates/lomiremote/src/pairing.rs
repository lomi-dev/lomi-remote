//! `lomiremote pair|access|unpair` (pairing.md §10): this computer shares with one phone,
//! browser or desktop. The other device shows a code; `pair <CODE> --access ...` redeems it over
//! the Host's owner-local `pair.*` calls and the owner confirms the check value.
use lomi_remote_protocol::{
    AccessPreset, DeviceDisplayName, LocalPairAccessSet, LocalPairConfirm, LocalPairRedeem,
    PairAccess, PairCode, PairStatus,
    ipc::{LocalCall, LocalOperatorIntent, LocalResult},
    rpc::Confirmed,
};
use std::fmt::Write as _;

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

pub fn redeem_call(code: PairCode, preset: AccessPreset) -> LocalCall {
    LocalCall::PairRedeem(LocalPairRedeem {
        code,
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

/// "Connected: me ↔ partner" and the check value, once the pair exists.
pub fn connected(status: &PairStatus) -> Option<String> {
    let p = status.pair.as_ref()?;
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
    Some(text)
}

pub enum CallError {
    Conflict,
    Exit(u8),
}
/// One connection to the Host: requests and, after `host.events`, its events.
pub trait Link {
    fn call(&mut self, call: LocalCall) -> Result<LocalResult, CallError>;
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

#[cfg(any(unix, windows))]
pub fn run(profile: &std::path::Path, args: &clap::ArgMatches) -> u8 {
    let json = args.get_flag("json");
    if args.get_flag("confirm") {
        return match link::connect(profile) {
            Ok(mut client) => confirm_pending(&mut client),
            Err(exit) => exit,
        };
    }
    // clap requires both unless `--confirm`.
    let (Some(code), Some(preset)) = (
        args.get_one::<String>("code")
            .and_then(|c| lomi_remote_crypto::pairing::parse_code(c)),
        args.get_one::<String>("access").and_then(|a| preset_of(a)),
    ) else {
        eprintln!("The code is not valid: it has 8 letters and digits, like K7Q4-M2XD");
        return 2;
    };
    match link::connect(profile) {
        Ok(mut client) => pair(&mut client, code, preset, json, &mut ask_same_code),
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

/// Redeems the other device's code and asks the owner to compare the check value (`ask`
/// answers `None` without a terminal: the pair stays pending). Exit: 0 connected (and confirmed,
/// or left pending), 2 the code did not match, 7 conflict or codes differ.
pub fn pair(
    link: &mut dyn Link,
    code: PairCode,
    preset: AccessPreset,
    json: bool,
    ask: &mut dyn FnMut() -> Option<bool>,
) -> u8 {
    let status = match link.call(redeem_call(code, preset)) {
        Ok(LocalResult::PairStatus(status)) => *status,
        Ok(_) => {
            eprintln!("UNEXPECTED_LOCAL_RESPONSE");
            return 6;
        }
        Err(CallError::Conflict) => {
            eprintln!("This account already has a paired device; run `lomiremote unpair` first");
            return 7;
        }
        Err(CallError::Exit(2)) => {
            eprintln!("The code did not match or has expired. Ask the other device for a new one.");
            return 2;
        }
        Err(CallError::Exit(exit)) => return exit,
    };
    if json {
        let _ = serde_json::to_writer(
            std::io::stdout().lock(),
            &LocalResult::PairStatus(Box::new(status.clone())),
        );
        println!();
    } else if let Some(text) = connected(&status) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli;
    use lomi_remote_protocol::{PairPeer, PairView};

    fn code() -> PairCode {
        PairCode::try_from("K7Q4M2XD".to_owned()).unwrap()
    }
    fn peer(slot: u8, kind: &str, name: &str) -> PairPeer {
        serde_json::from_value(serde_json::json!(
            {"slot": slot, "kind": kind, "name": name, "lastSeenAt": null}
        ))
        .unwrap()
    }
    fn status(pair: bool, awaiting: bool) -> PairStatus {
        PairStatus {
            pair: pair.then(|| {
                serde_json::from_value::<PairView>(serde_json::json!({
                    "pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60", "epoch": "2",
                    "me": peer(1, "host", "woro-server"),
                    "partner": peer(2, "mobile", "iPhone"),
                    "outgoing": if awaiting { None } else { PairAccess::preset(AccessPreset::Work) },
                    "incoming": null,
                    "partnerDeviceFingerprint": null, "partnerHostFingerprint": null,
                    "check": "QS0TWNFM", "awaitingConfirm": awaiting
                }))
                .unwrap()
            }),
            host: None,
        }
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
            redeem_call(code(), AccessPreset::Full),
            LocalCall::PairRedeem(c) if c.device.is_none() && c.access.kind() == AccessPreset::Full
                && c.code.as_str() == "K7Q4M2XD"
        ));
    }

    #[test]
    fn commands_parse_and_removed_ones_are_gone() {
        let parse = |a: &[&str]| cli::command().try_get_matches_from([&["lomiremote"], a].concat());
        for ok in [
            &["pair", "K7Q4-M2XD", "--access", "full"][..],
            &["pair", "k7q4m2xd", "--access", "view", "--json"],
            &["pair", "--confirm"],
            &["access"],
            &["access", "set", "off"],
            &["unpair", "--confirm"],
        ] {
            assert!(parse(ok).is_ok(), "{ok:?}");
        }
        for bad in [
            &["pair"][..],
            &["pair", "K7Q4-M2XD"],
            &["pair", "--access", "work"],
            &["pair", "K7Q4-M2XD", "--access", "off"],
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
    fn status_text_and_connected_line() {
        assert_eq!(render(&status(false, false)), "Not paired\n");
        let text = render(&status(true, false));
        assert!(text.contains("Paired with: iPhone (mobile)") && text.contains("work ("));
        assert!(text.contains("It shares with you: off") && text.contains("QS0T-WNFM"));
        assert!(connected(&status(false, false)).is_none());
        assert!(connected(&status(true, true)).is_some_and(|t| {
            t.starts_with("Connected: woro-server ↔ iPhone") && t.contains("QS0T-WNFM")
        }));
    }

    struct Fake {
        calls: Vec<LocalCall>,
        redeem: Result<LocalResult, CallError>,
    }
    impl Link for Fake {
        fn call(&mut self, call: LocalCall) -> Result<LocalResult, CallError> {
            self.calls.push(call.clone());
            match call {
                LocalCall::PairRedeem(_) => match &self.redeem {
                    Ok(r) => Ok(r.clone()),
                    Err(CallError::Conflict) => Err(CallError::Conflict),
                    Err(CallError::Exit(e)) => Err(CallError::Exit(*e)),
                },
                _ => Ok(LocalResult::PairStatus(Box::new(status(false, false)))),
            }
        }
    }
    fn fake(awaiting: bool) -> Fake {
        Fake {
            calls: Vec::new(),
            redeem: Ok(LocalResult::PairStatus(Box::new(status(true, awaiting)))),
        }
    }
    fn sent(c: &Fake, f: impl Fn(&LocalCall) -> bool) -> bool {
        c.calls.iter().any(f)
    }

    #[test]
    fn the_owner_confirms_or_the_pair_is_dropped() {
        let confirmed = |c: &Fake| sent(c, |c| matches!(c, LocalCall::PairConfirm(_)));
        let unpaired = |c: &Fake| sent(c, |c| matches!(c, LocalCall::Unpair(_)));
        let mut yes = fake(true);
        assert_eq!(
            pair(&mut yes, code(), AccessPreset::Work, false, &mut || Some(
                true
            )),
            0
        );
        assert!(matches!(yes.calls[0], LocalCall::PairRedeem(_)));
        assert!(confirmed(&yes) && !unpaired(&yes));
        let mut no = fake(true);
        assert_eq!(
            pair(&mut no, code(), AccessPreset::Work, false, &mut || Some(
                false
            )),
            7
        );
        assert!(unpaired(&no) && !confirmed(&no));
        // No terminal, or `--json`: left pending, nothing sent.
        let mut quiet = fake(true);
        assert_eq!(
            pair(&mut quiet, code(), AccessPreset::Work, false, &mut || None),
            0
        );
        assert!(!confirmed(&quiet) && !unpaired(&quiet));
        let mut json = fake(true);
        assert_eq!(
            pair(&mut json, code(), AccessPreset::Work, true, &mut || Some(
                true
            )),
            0
        );
        assert!(!confirmed(&json) && !unpaired(&json));
    }

    #[test]
    fn refusals_end_the_command_with_their_exit_code() {
        let run = |redeem| {
            let mut c = Fake {
                calls: Vec::new(),
                redeem,
            };
            pair(&mut c, code(), AccessPreset::Work, true, &mut || None)
        };
        assert_eq!(run(Err(CallError::Conflict)), 7);
        assert_eq!(run(Err(CallError::Exit(2))), 2, "wrong or expired code");
        assert_eq!(run(Err(CallError::Exit(4))), 4, "server unreachable");
    }

    #[test]
    fn pair_confirm_needs_a_pending_pair() {
        let mut none = fake(false);
        assert_eq!(confirm_pending(&mut none), 7, "status() has no pair");
        assert!(!sent(&none, |c| matches!(c, LocalCall::PairConfirm(_))));
    }
}
