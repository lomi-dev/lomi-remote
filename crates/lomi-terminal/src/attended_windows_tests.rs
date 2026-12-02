use super::*;

fn ids(n: u8) -> (TerminalSessionId, SessionEpoch) {
    (
        TerminalSessionId::from_bytes([n; 16]).unwrap(),
        SessionEpoch::from_bytes([n; 16]).unwrap(),
    )
}
fn cmd(args: &[&str]) -> SpawnProfile {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    SpawnProfile {
        executable: format!(r"{root}\System32\cmd.exe").into(),
        args: args.iter().map(|a| a.to_string()).collect(),
        cwd: std::env::temp_dir(),
        environment: std::env::vars().collect(),
        shell_integration: None,
        rows: 24,
        cols: 80,
        history: 0,
    }
}
/// Receives until `done` accepts the text so far, acking everything; fails after 15 s.
fn read_until(
    service: &TerminalService,
    id: TerminalSessionId,
    out: &OwnerOutput,
    mut done: impl FnMut(&[u8], Option<Option<i32>>) -> bool,
) {
    let mut all = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        match out.recv_timeout(Some(Duration::from_millis(100))) {
            Some(OwnerEvent::Data(d)) => {
                let _ = service.owner_ack(id, d.len());
                all.extend(d);
                if done(&all, None) {
                    return;
                }
            }
            Some(OwnerEvent::Exit(code)) => {
                assert!(
                    done(&all, Some(code)),
                    "exit {code:?}; got {:?}",
                    String::from_utf8_lossy(&all)
                );
                return;
            }
            None => {}
        }
    }
    panic!("timed out; got {:?}", String::from_utf8_lossy(&all));
}

#[test]
fn attended_conpty_echoes_owner_input_and_resizes() {
    let service = TerminalService::attended();
    let (id, epoch) = ids(1);
    service.spawn(id, epoch, &cmd(&["/Q", "/D"])).unwrap();
    let out = service.owner_output(id, epoch).unwrap();
    assert!(service.child_pid(id).unwrap().is_some());
    service.owner_resize(id, epoch, 300, 900).unwrap();
    service.owner_input(id, epoch, b"echo hi42\r\n").unwrap();
    read_until(&service, id, &out, |b, _| {
        String::from_utf8_lossy(b).matches("hi42").count() >= 2
    });
    service.stop(id).unwrap();
}

#[test]
fn attended_conpty_reports_the_exit_code() {
    let service = TerminalService::attended();
    let (id, epoch) = ids(2);
    service.spawn(id, epoch, &cmd(&["/Q", "/D"])).unwrap();
    let out = service.owner_output(id, epoch).unwrap();
    // cmd.exe keeps quotes around a `/C` command name, and every argument is quoted.
    service.owner_input(id, epoch, b"exit 3\r\n").unwrap();
    read_until(&service, id, &out, |_, code| code == Some(Some(3)));
}
