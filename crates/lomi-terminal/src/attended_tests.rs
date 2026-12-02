use super::*;

fn ids(n: u8) -> (TerminalSessionId, SessionEpoch) {
    (
        TerminalSessionId::from_bytes([n; 16]).unwrap(),
        SessionEpoch::from_bytes([n; 16]).unwrap(),
    )
}
fn sh(script: &str, rows: u16, cols: u16) -> SpawnProfile {
    SpawnProfile {
        executable: "/bin/sh".into(),
        args: if script.is_empty() {
            vec![]
        } else {
            vec!["-c".into(), script.into()]
        },
        cwd: std::env::temp_dir().canonicalize().unwrap(),
        environment: vec![("PATH".into(), "/usr/bin:/bin".into())],
        shell_integration: None,
        rows,
        cols,
        history: 0,
    }
}
/// Receives until `done` accepts the text so far, acking everything; fails after 10 s.
fn read_until(
    service: &TerminalService,
    id: TerminalSessionId,
    out: &OwnerOutput,
    mut done: impl FnMut(&[u8]) -> bool,
) -> (Vec<u8>, Option<Option<i32>>) {
    let mut all = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        match out.recv_timeout(Some(Duration::from_millis(100))) {
            Some(OwnerEvent::Data(d)) => {
                service.owner_ack(id, d.len()).unwrap();
                all.extend(d);
                if done(&all) {
                    return (all, None);
                }
            }
            Some(OwnerEvent::Exit(code)) => return (all, Some(code)),
            None => {}
        }
    }
    panic!("timed out; got {:?}", String::from_utf8_lossy(&all));
}

#[test]
fn attended_spawns_a_shell_without_a_worker_and_echoes_owner_input() {
    let service = TerminalService::attended();
    let (id, epoch) = ids(1);
    service.spawn(id, epoch, &sh("", 24, 80)).unwrap();
    let out = service.owner_output(id, epoch).unwrap();
    assert!(service.child_pid(id).unwrap().is_some());
    service
        .owner_input(id, epoch, b"echo hi$((40+2))\n")
        .unwrap();
    read_until(&service, id, &out, |b| {
        String::from_utf8_lossy(b).contains("hi42\r\n")
    });
    assert_eq!(
        service.owner_output(id, epoch).err(),
        Some(Error::InvalidArgument)
    );
    service.stop(id).unwrap();
}

#[test]
fn pump_pauses_without_acks_and_loses_nothing() {
    let service = TerminalService::attended();
    let (id, epoch) = ids(2);
    service
        .spawn(
            id,
            epoch,
            &sh("head -c 1000000 /dev/zero | tr '\\0' a", 24, 80),
        )
        .unwrap();
    let out = service.owner_output(id, epoch).unwrap();
    // Take without acking: the pump must stop near the high-water mark.
    let mut held = 0;
    let mut chunks = Vec::new();
    // Read until the pump has been quiet for 300 ms (slow under parallel test load).
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        match out.recv_timeout(Some(Duration::from_millis(300))) {
            Some(OwnerEvent::Data(d)) => {
                held += d.len();
                chunks.push(d);
            }
            _ if held > OWNER_HIGH_WATER => break,
            _ => {}
        }
    }
    assert!(held > OWNER_HIGH_WATER, "held {held}");
    assert!(held <= OWNER_HIGH_WATER + 8192, "pump kept reading: {held}");
    service.owner_ack(id, held).unwrap();
    let mut total: usize = chunks.iter().flatten().filter(|b| **b == b'a').count();
    let (rest, exit) = read_until(&service, id, &out, |_| false);
    total += rest.iter().filter(|b| **b == b'a').count();
    assert_eq!(exit, Some(Some(0)));
    assert_eq!(total, 1_000_000);
}

#[test]
fn owner_resize_is_accepted_when_attended_and_rejected_in_host_mode() {
    let service = TerminalService::attended();
    let (id, epoch) = ids(3);
    service.spawn(id, epoch, &sh("", 24, 80)).unwrap();
    service.owner_resize(id, epoch, 300, 900).unwrap();
    assert_eq!(service.state(id, epoch).unwrap().rows, 300);
    assert_eq!(
        service.owner_resize(id, epoch, 1001, 80),
        Err(Error::InvalidArgument)
    );
    service.stop(id).unwrap();

    let host = TerminalService::new();
    assert_eq!(
        host.owner_resize(id, epoch, 300, 900),
        Err(Error::InvalidArgument)
    );
    assert!(matches!(
        host.prepare_spawn(id, epoch, &sh("", 300, 900)),
        Err(Error::InvalidArgument)
    ));
}

#[test]
fn exit_code_reaches_the_tap_and_the_event() {
    let service = TerminalService::attended();
    let (id, epoch) = ids(4);
    service.spawn(id, epoch, &sh("exit 3", 24, 80)).unwrap();
    let out = service.owner_output(id, epoch).unwrap();
    let (_, exit) = read_until(&service, id, &out, |_| false);
    assert_eq!(exit, Some(Some(3)));
    assert_eq!(out.recv_timeout(Some(Duration::from_millis(10))), None);
}

#[test]
fn owner_input_revokes_a_remote_lease() {
    let service = TerminalService::attended();
    let (id, epoch) = ids(5);
    service.spawn(id, epoch, &sh("cat", 24, 80)).unwrap();
    let connection =
        AuthenticatedConnection::new(ConsumerAuthorizationId::from_bytes([5; 16]).unwrap());
    let attachment = service.attach(id, epoch, &connection).unwrap();
    attachment
        .acknowledge(&connection, attachment.snapshot.through_seq)
        .unwrap();
    let lease = service.claim(id, epoch, &connection).unwrap();
    service.owner_input(id, epoch, b"x").unwrap();
    let denied = service.input(id, epoch, &connection, &lease, 1, 1, b"y", || true);
    assert_eq!(denied.err(), Some(Error::ControlRequired));
    service.stop(id).unwrap();
}

#[test]
fn bounded_owner_input_stops_at_the_deadline_or_when_not_allowed() {
    let service = TerminalService::attended();
    let (id, epoch) = ids(7);
    service
        .spawn(
            id,
            epoch,
            &sh("stty raw -echo; echo ready; sleep 20", 24, 80),
        )
        .unwrap();
    let out = service.owner_output(id, epoch).unwrap();
    read_until(&service, id, &out, |b| {
        String::from_utf8_lossy(b).contains("ready")
    });
    let far = Instant::now() + Duration::from_secs(5);
    assert_eq!(
        service.owner_input_until(id, epoch, b"hi", far, &|| true),
        Ok(2)
    );
    assert_eq!(
        service.owner_input_until(id, epoch, b"hi", far, &|| false),
        Ok(0)
    );
    // The child never reads and the line is raw, so the PTY buffer fills and the deadline ends the write.
    let big = vec![b'x'; 4 * 1024 * 1024];
    let started = Instant::now();
    let written = service
        .owner_input_until(
            id,
            epoch,
            &big,
            started + Duration::from_millis(300),
            &|| true,
        )
        .unwrap();
    assert!(written < big.len());
    assert!(started.elapsed() < Duration::from_secs(3));
    service.stop(id).unwrap();
}

#[test]
fn non_attended_service_rejects_owner_calls() {
    let service = TerminalService::new();
    let (id, epoch) = ids(6);
    assert_eq!(
        service.owner_input(id, epoch, b"x"),
        Err(Error::InvalidArgument)
    );
    assert_eq!(service.owner_ack(id, 1), Err(Error::InvalidArgument));
    assert!(matches!(
        service.owner_output(id, epoch),
        Err(Error::InvalidArgument)
    ));
}

/// The desktop's async runtime installs a SIGCHLD handler once it spawns a chat CLI; terminals
/// must still open (only an ignored SIGCHLD auto-reaps and breaks the process-group pin).
#[test]
fn a_sigchld_handler_does_not_block_new_terminals() {
    extern "C" fn noop(_: libc::c_int) {}
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = noop as usize;
    action.sa_flags = libc::SA_RESTART;
    let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::sigaction(libc::SIGCHLD, &action, &mut old) },
        0
    );
    let service = TerminalService::attended();
    let (id, epoch) = ids(9);
    let spawned = service.spawn(id, epoch, &sh("sleep 5", 24, 80));
    let pid = service.child_pid(id).ok().flatten();
    let stopped = service.stop(id);
    unsafe { libc::sigaction(libc::SIGCHLD, &old, std::ptr::null_mut()) };
    spawned.unwrap();
    stopped.unwrap();
    // The group was still pinned, so stopping killed the shell.
    let pid = pid.unwrap() as libc::pid_t;
    let deadline = Instant::now() + Duration::from_secs(5);
    while unsafe { libc::kill(pid, 0) } == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_ne!(unsafe { libc::kill(pid, 0) }, 0);
}
