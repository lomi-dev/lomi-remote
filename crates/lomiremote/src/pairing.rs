//! `lomiremote pair|access|unpair` (pairing.md §10): this computer shares with one phone,
//! browser or desktop. The other device shows a code; `pair <CODE> --access ...` redeems it over
//! the Host's owner-local `pair.*` calls (CPace with key confirmation, no comparing of values).
use lomi_remote_protocol::{
    AccessPreset, DeviceDisplayName, LocalPairAccessSet, LocalPairRedeem, PairAccess, PairCode,
    PairStatus,
    ipc::{LocalCall, LocalResult},
    rpc::Confirmed,
};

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
fn label(s: &str) -> String {
    crate::ui::safe_label(s)
}

/// The text of `lomiremote access` and the status block of the TUI screen.
pub fn render(status: &PairStatus) -> String {
    let Some(p) = &status.pair else {
        return "Not paired\n".to_owned();
    };
    format!(
        "Paired with: {} ({})\nThis computer: {}\nYou share with it: {}\nIt shares with you: {}\n",
        label(p.partner.name.as_str()),
        wire(serde_json::to_value(p.partner.kind)),
        label(p.me.name.as_str()),
        access_line(&p.outgoing),
        access_line(&p.incoming),
    )
}

/// "Connected: me ↔ partner" once the viewer's key confirmation verified.
pub fn connected(status: &PairStatus) -> Option<String> {
    let p = status.pair.as_ref().filter(|p| !p.awaiting_confirm)?;
    Some(format!(
        "Connected: {} ↔ {}",
        label(p.me.name.as_str()),
        label(p.partner.name.as_str())
    ))
}

/// Exit code of `pair` when the other device cancelled its code (2 is a wrong code, 7 a conflict).
pub const CANCELLED_EXIT: u8 = 8;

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
                            LocalError::Cancelled => CANCELLED_EXIT,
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
    // clap requires both.
    let (Some(code), Some(preset)) = (
        args.get_one::<String>("code")
            .and_then(|c| lomi_remote_crypto::pairing::parse_code(c)),
        args.get_one::<String>("access").and_then(|a| preset_of(a)),
    ) else {
        eprintln!("The code is not valid: it has 8 letters and digits, like K7Q4-M2XD");
        return 2;
    };
    match link::connect(profile) {
        Ok(mut client) => pair(&mut client, code, preset, json),
        Err(exit) => exit,
    }
}
#[cfg(not(any(unix, windows)))]
pub fn run(_profile: &std::path::Path, _args: &clap::ArgMatches) -> u8 {
    eprintln!("UNSUPPORTED_LOCAL_OPERATION");
    3
}

/// Redeems the other device's code. Exit: 0 connected (or still waiting for the other device),
/// 2 the code did not match or expired, 7 a pair exists, 8 the other device cancelled its code.
pub fn pair(link: &mut dyn Link, code: PairCode, preset: AccessPreset, json: bool) -> u8 {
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
            eprintln!("The code did not match or has expired; check the code shown on the other device");
            return 2;
        }
        Err(CallError::Exit(CANCELLED_EXIT)) => {
            eprintln!("The other device cancelled the code");
            return CANCELLED_EXIT;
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
    } else if let Some(p) = &status.pair {
        println!(
            "Waiting for {} to confirm. The pair completes or dissolves on its own within 10 minutes.",
            label(p.partner.name.as_str())
        );
    }
    0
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
                    "awaitingConfirm": awaiting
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
            &["access"],
            &["access", "set", "off"],
            &["unpair", "--confirm"],
        ] {
            assert!(parse(ok).is_ok(), "{ok:?}");
        }
        for bad in [
            &["pair"][..],
            &["pair", "K7Q4-M2XD"],
            &["pair", "--confirm"],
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
        assert!(text.contains("It shares with you: off") && !text.contains("Check"));
        assert!(connected(&status(false, false)).is_none());
        assert_eq!(
            connected(&status(true, false)).as_deref(),
            Some("Connected: woro-server ↔ iPhone")
        );
        assert!(connected(&status(true, true)).is_none(), "still waiting");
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
    #[test]
    fn a_redeem_is_a_single_call_and_no_confirmation_is_sent() {
        for (awaiting, json) in [(false, false), (true, false), (false, true)] {
            let mut c = fake(awaiting);
            assert_eq!(pair(&mut c, code(), AccessPreset::Work, json), 0);
            assert_eq!(c.calls.len(), 1);
            assert!(matches!(c.calls[0], LocalCall::PairRedeem(_)));
        }
    }

    #[test]
    fn refusals_end_the_command_with_their_exit_code() {
        let run = |redeem| {
            let mut c = Fake {
                calls: Vec::new(),
                redeem,
            };
            pair(&mut c, code(), AccessPreset::Work, true)
        };
        assert_eq!(run(Err(CallError::Conflict)), 7);
        assert_eq!(run(Err(CallError::Exit(2))), 2, "wrong code");
        assert_eq!(run(Err(CallError::Exit(CANCELLED_EXIT))), 8, "cancelled");
        assert_eq!(run(Err(CallError::Exit(4))), 4, "server unreachable");
    }
}
