//! `lomiremote direct status|enable|disable` (P6.4): the owner's switch for the Host's direct
//! listener and a look at what it serves, over the Host's owner-local `direct.*` calls. The
//! listener is on by default for private and Tailscale addresses only (decision D6); the switch is
//! stored with the Host, so it survives a restart.
use clap::ArgMatches;
use lomi_remote_protocol::ipc::{LocalCall, LocalDirectState, LocalDirectStatus, LocalResult};
use std::fmt::Write;

pub fn render(s: &LocalDirectStatus) -> String {
    let mut out = format!(
        "Direct connections: {}\n",
        if s.enabled { "enabled" } else { "disabled" }
    );
    match (s.listening, s.port) {
        (true, Some(port)) => {
            let _ = writeln!(
                out,
                "Listening on port {port} ({} connected)",
                s.connections
            );
            for a in &s.addresses.0 {
                let _ = writeln!(out, "  {a}");
            }
        }
        _ if s.enabled => out
            .push_str("Not listening: no private or Tailscale address, or the Host is offline.\n"),
        _ => {}
    }
    out
}

/// Runs one `direct` subcommand. `call` performs a local IPC call and reports its own failures
/// (returning the exit code).
pub fn run(
    args: &ArgMatches,
    json: bool,
    call: &mut dyn FnMut(LocalCall) -> Result<LocalResult, u8>,
) -> u8 {
    let request = match args.subcommand_name() {
        Some("status") | None => LocalCall::DirectStatus {},
        Some("enable") => LocalCall::DirectSet(LocalDirectState { enabled: true }),
        Some("disable") => LocalCall::DirectSet(LocalDirectState { enabled: false }),
        _ => return 2,
    };
    match call(request) {
        Ok(LocalResult::Direct(s)) => {
            if json {
                if serde_json::to_writer(std::io::stdout().lock(), &LocalResult::Direct(s)).is_err()
                {
                    return 4;
                }
                println!();
            } else {
                print!("{}", render(&s));
            }
            0
        }
        Ok(_) => 6,
        Err(code) => code,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli;
    use lomi_remote_protocol::rpc::BoundedList;

    fn status(enabled: bool, port: Option<u16>) -> LocalDirectStatus {
        LocalDirectStatus {
            enabled,
            listening: port.is_some(),
            port,
            addresses: BoundedList(
                port.map(|_| vec!["192.168.1.5".to_owned(), "100.64.0.9".to_owned()])
                    .unwrap_or_default(),
            ),
            connections: 1,
        }
    }
    fn parse(sub: &str) -> ArgMatches {
        cli::command()
            .try_get_matches_from(["lomiremote", "direct", sub])
            .unwrap()
            .subcommand_matches("direct")
            .unwrap()
            .clone()
    }

    #[test]
    fn subcommands_map_to_the_host_calls() {
        let mut calls = Vec::new();
        let mut host = |c: LocalCall| {
            calls.push(c);
            Ok(LocalResult::Direct(status(true, Some(47615))))
        };
        for sub in ["status", "enable", "disable"] {
            assert_eq!(run(&parse(sub), true, &mut host), 0);
        }
        assert!(matches!(calls[0], LocalCall::DirectStatus {}));
        assert!(matches!(&calls[1], LocalCall::DirectSet(s) if s.enabled));
        assert!(matches!(&calls[2], LocalCall::DirectSet(s) if !s.enabled));
        let mut refuse = |_: LocalCall| Err(7);
        assert_eq!(run(&parse("status"), false, &mut refuse), 7);
        let mut wrong = |_: LocalCall| Ok(LocalResult::ChatDeleted {});
        assert_eq!(run(&parse("status"), false, &mut wrong), 6);
        assert!(
            cli::command()
                .try_get_matches_from(["lomiremote", "direct", "sideways"])
                .is_err()
        );
    }

    #[test]
    fn the_text_says_what_is_served_and_why_not() {
        let on = render(&status(true, Some(47615)));
        assert!(on.contains("enabled") && on.contains("port 47615") && on.contains("192.168.1.5"));
        assert!(render(&status(true, None)).contains("Not listening"));
        let off = render(&status(false, None));
        assert!(off.contains("disabled") && !off.contains("Not listening"));
    }
}
