use super::*;
use serde_json::json;

const HOST: &str = "11111111-1111-4111-8111-111111111111";
const RUNTIME: &str = "22222222-2222-4222-8222-222222222222";
const HASH: &str = "ab00000000000000000000000000000000000000000000000000000000000001";
const TOKEN: &str = "tok_AAAAAAAAAAAAAAAAAAAAAAAA";
const TOKEN2: &str = "tok_BBBBBBBBBBBBBBBBBBBBBBBB";

fn binding() -> Binding {
    Binding {
        host: HOST.into(),
        runtime_id: RUNTIME.into(),
        generation: 5,
        epoch: 6,
    }
}
fn runtime_binding() -> RuntimeBinding {
    serde_json::from_value(
        json!({"runtimeId": RUNTIME, "runtimeGeneration": "5", "hostAccessEpoch": "6"}),
    )
    .unwrap()
}
fn host_id() -> HostId {
    HostId::try_from(HOST.to_owned()).unwrap()
}
fn access(token: &str) -> HostAccessCredential {
    HostAccessCredential::try_from(token.to_owned()).unwrap()
}
fn relay_frame(frame: &Frame) -> Vec<u8> {
    encode_frame(frame, MAX_FRAME_BYTES).unwrap()
}
fn reply_ok(call_id: u32, data: Value) -> Frame {
    let Value::Object(data) = data else { panic!() };
    Frame::ReplyOk { call_id, data }
}
fn event(name: &str) -> Frame {
    Frame::Event {
        name: name.into(),
        data: Object::new(),
    }
}
fn uuid(n: u64) -> String {
    format!("{:08x}-0000-4000-8000-{:012x}", n, n)
}
fn params(workspaces: usize, terminals: usize) -> PublicationParams {
    let mut n = 1000u64;
    let workspaces: Vec<Value> = (0..workspaces)
        .map(|_| {
            n += 1;
            let w = uuid(n);
            let e = uuid(n + 5_000_000);
            let terminals: Vec<Value> = (0..terminals)
                .map(|_| {
                    n += 1;
                    json!({"paneId": uuid(n), "sessionId": uuid(n + 1_000_000), "sessionEpoch": uuid(n + 2_000_000)})
                })
                .collect();
            json!({"workspaceId": w, "workspaceEpoch": e, "terminals": terminals})
        })
        .collect();
    serde_json::from_value(json!({
        "runtime": {"runtimeId": RUNTIME, "runtimeGeneration": "5", "hostAccessEpoch": "6"},
        "expectedPublicationSeq": "9", "publicationSeq": "10", "workspaces": workspaces
    }))
    .unwrap()
}
fn leaked() -> &'static Shared {
    Box::leak(Box::new(Shared::new(HASH.into())))
}
fn go_live(sh: &Shared, token: &str) {
    let mut st = lock(&sh.state);
    st.desired = Some(Desired {
        binding: binding(),
        token: Zeroizing::new(token.into()),
        offered_at: Instant::now(),
        origin: None,
    });
    st.live = Some(Live {
        binding: binding(),
        last_fresh: Instant::now(),
        lease_until: Instant::now() + Duration::from_secs(30),
        token_current: true,
        publication_seq: Some(9),
    });
}

#[test]
fn auth_frame_is_the_canonical_recorded_bytes() {
    let bytes = auth_frame(HASH, TOKEN, &binding()).unwrap();
    let expected = format!(
        "\u{1}{{\"role\":\"host\",\"token\":\"{TOKEN}\",\"contractHash\":\"{HASH}\",\"claim\":{{\"hostId\":\"{HOST}\",\"runtimeId\":\"{RUNTIME}\",\"expectedGeneration\":\"4\"}}}}"
    );
    assert_eq!(bytes.as_slice(), expected.as_bytes());
    // generation 0 has no predecessor to claim from
    assert!(
        auth_frame(
            HASH,
            TOKEN,
            &Binding {
                generation: 0,
                ..binding()
            }
        )
        .is_none()
    );
}

#[test]
fn ready_must_match_the_actor_binding() {
    let ready = |runtime_generation: &str| {
        relay_frame(&Frame::ReadyOk {
            role: Role::Host,
            expires_at: 1_900_000_000_000,
            state: match json!({"hostId": HOST, "runtime": {"runtimeId": RUNTIME, "runtimeGeneration": runtime_generation, "hostAccessEpoch": "6"}, "leaseMs": "29988", "publicationSeq": "9"})
            {
                Value::Object(o) => o,
                _ => unreachable!(),
            },
        })
    };
    let ok = parse_ready(&ready("5"), &binding()).unwrap();
    assert_eq!(ok.publication_seq, 9);
    assert_eq!(
        parse_ready(&ready("6"), &binding()).err(),
        Some(Refusal::Invalid)
    );
    assert_eq!(
        parse_ready(
            &ready("5"),
            &Binding {
                host: uuid(7),
                ..binding()
            }
        )
        .err(),
        Some(Refusal::Invalid)
    );
    for (code, refusal) in [
        (ReadyErrorCode::HostBusy, Refusal::Busy),
        (ReadyErrorCode::StaleEpoch, Refusal::StaleEpoch),
        (ReadyErrorCode::AuthFailed, Refusal::AuthFailed),
        (ReadyErrorCode::UpdateRequired, Refusal::UpdateRequired),
        (ReadyErrorCode::Busy, Refusal::Unavailable),
    ] {
        let bytes = relay_frame(&Frame::ReadyErr { code, older: None });
        assert_eq!(parse_ready(&bytes, &binding()).err(), Some(refusal));
    }
}

#[test]
fn events_map_to_effects_and_close() {
    let mut s = Session::new(Zeroizing::new(TOKEN.into()));
    assert!(matches!(
        s.on_frame(event("authority.fresh"))[..],
        [Effect::Fresh(None)]
    ));
    assert!(matches!(
        s.on_frame(event("host.revoked"))[..],
        [
            Effect::Device(tunnels::DeviceEvent::HostRevoked),
            Effect::Close
        ]
    ));
    // the older `devices.changed {seq}` (from grant.changed) says nothing we can act on
    assert!(s.on_frame(event("devices.changed")).is_empty());
    // a revocation we cannot read is not ignored: reconnect, READY reconciles
    assert!(matches!(
        s.on_frame(event("device.revoked"))[..],
        [Effect::Close]
    ));
    // a reply nobody asked for is a protocol violation
    assert!(matches!(
        s.on_frame(reply_ok(77, json!({})))[..],
        [Effect::Close]
    ));
}

#[test]
fn pair_events_reach_the_roster_and_malformed_ones_are_dropped() {
    let mut s = Session::new(Zeroizing::new(TOKEN.into()));
    let data = json!({"seq": "9180", "pairId": uuid(7), "epoch": "4", "revokedBy": "account"});
    let Value::Object(data) = data else { panic!() };
    let frame = Frame::Event {
        name: "pair.revoked".into(),
        data,
    };
    assert!(matches!(
        s.on_frame(frame)[..],
        [Effect::Device(tunnels::DeviceEvent::Pair(
            tunnels::PairEvent::Revoked(_)
        ))]
    ));
    let Value::Object(data) =
        json!({"seq": "9121", "pairId": uuid(7), "deviceConfirm": "ab".repeat(32)})
    else {
        panic!()
    };
    assert!(matches!(
        s.on_frame(Frame::Event {
            name: "pair.confirmed".into(),
            data
        })[..],
        [Effect::Device(tunnels::DeviceEvent::Pair(
            tunnels::PairEvent::Confirmed(_)
        ))]
    ));
    let Value::Object(data) =
        json!({"seq": "9121", "pairId": uuid(7), "deviceConfirm": "ab".repeat(32)})
    else {
        panic!()
    };
    assert!(matches!(
        s.on_frame(Frame::Event {
            name: "pair.confirmed".into(),
            data
        })[..],
        [Effect::Device(tunnels::DeviceEvent::Pair(
            tunnels::PairEvent::Confirmed(_)
        ))]
    ));
    // unknown fields and empty data are dropped without closing the link
    let Value::Object(extra) =
        json!({"seq": "1", "pairId": uuid(7), "epoch": "4", "revokedBy": "account", "x": 1})
    else {
        panic!()
    };
    for frame in [
        Frame::Event {
            name: "pair.revoked".into(),
            data: extra,
        },
        event("pair.created"),
        event("pair.confirmed"),
        event("pair.access.changed"),
    ] {
        assert!(s.on_frame(frame).is_empty());
    }
}

#[test]
fn pairing_transport_exists_only_after_an_offer_and_an_origin() {
    let sh = leaked();
    assert!(pairing_transport_on(sh).is_none());
    offer(sh, host_id(), &runtime_binding(), &access(TOKEN));
    assert!(pairing_transport_on(sh).is_none(), "no origin yet");
    lock(&sh.state).desired.as_mut().unwrap().origin = Some("https://localhost:8444".into());
    let (_, token) = pairing_transport_on(sh).unwrap();
    assert_eq!(token.expose_wire(), TOKEN);
}

#[test]
fn rotation_sends_token_update_without_closing_the_link() {
    let mut s = Session::new(Zeroizing::new(TOKEN.into()));
    let mut queue = VecDeque::new();
    assert!(s.next_send(TOKEN, &binding(), &mut queue).is_none());
    let bytes = s
        .next_send(TOKEN2, &binding(), &mut queue)
        .expect("token.update");
    let Frame::Call {
        call_id,
        name,
        args,
    } = decode_frame(&bytes, Direction::Client, MAX_FRAME_BYTES).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        (name.as_str(), args.get("token").and_then(Value::as_str)),
        ("token.update", Some(TOKEN2))
    );
    // one call at a time: nothing else goes out until the ack
    assert!(s.next_send(TOKEN2, &binding(), &mut queue).is_none());
    assert!(matches!(
        s.on_frame(reply_ok(
            call_id,
            json!({"expiresAt": 1_900_000_000_000u64})
        ))[..],
        [Effect::TokenAcked]
    ));
    assert_eq!(s.sent_token.as_str(), TOKEN2);
    assert!(s.next_send(TOKEN2, &binding(), &mut queue).is_none());
}

#[test]
fn a_refused_token_update_ends_the_link_so_it_reconnects_with_the_new_token() {
    let mut s = Session::new(Zeroizing::new(TOKEN.into()));
    let mut queue = VecDeque::new();
    let bytes = s.next_send(TOKEN2, &binding(), &mut queue).unwrap();
    let Frame::Call { call_id, .. } =
        decode_frame(&bytes, Direction::Client, MAX_FRAME_BYTES).unwrap()
    else {
        panic!()
    };
    assert!(matches!(
        s.on_frame(Frame::ReplyErr {
            call_id,
            code: "AUTH_FAILED".into()
        })[..],
        [Effect::Close]
    ));
}

#[test]
fn chunks_respect_the_size_bound_and_the_relays_continuation_rule() {
    let p = params(3, 700);
    let chunks = publication_chunks(&p).unwrap();
    assert!(chunks.len() > 1 && chunks.len() <= MAX_CHUNKS);
    let mut terminals = 0;
    let mut last: Option<Object> = None;
    for (i, args) in chunks.iter().enumerate() {
        let frame = relay_frame(&Frame::Call {
            call_id: 1,
            name: "publication.put".into(),
            args: args.clone(),
        });
        assert!(
            frame.len() <= MAX_FRAME_BYTES,
            "chunk {i} is {} bytes",
            frame.len()
        );
        assert_eq!(args["chunk"], json!({"index": i, "count": chunks.len()}));
        assert_eq!(
            (&args["expectedPublicationSeq"], &args["publicationSeq"]),
            (&json!("9"), &json!("10"))
        );
        let entries = args["workspaces"].as_array().unwrap();
        for (j, entry) in entries.iter().enumerate() {
            let entry = entry.as_object().unwrap();
            terminals += entry["terminals"].as_array().unwrap().len();
            // only the first entry of a later chunk may repeat the previous chunk's last workspace
            if let Some(prev) = last
                .as_ref()
                .filter(|p| j == 0 && p["workspaceId"] == entry["workspaceId"])
            {
                assert!(i > 0);
                assert_eq!(prev["workspaceEpoch"], entry["workspaceEpoch"]);
            }
            if j > 0 {
                assert_ne!(entries[j - 1]["workspaceId"], entry["workspaceId"]);
            }
        }
        last = entries.last().and_then(Value::as_object).cloned();
    }
    assert_eq!(terminals, 2100);
    // a publication that cannot fit 32 chunks is refused (there is no HTTP fallback)
    assert!(publication_chunks(&params(1, 4000)).is_some());
    assert_eq!(publication_chunks(&params(0, 0)).unwrap().len(), 1);
}

#[test]
fn heartbeat_is_served_only_for_the_admitted_runtime_and_a_fresh_link() {
    let sh = leaked();
    // no link yet: HTTP
    assert!(heartbeat_on(sh, host_id(), &runtime_binding(), &access(TOKEN)).is_none());
    go_live(sh, TOKEN);
    let r = heartbeat_on(sh, host_id(), &runtime_binding(), &access(TOKEN)).unwrap();
    assert!((29_000..=30_000).contains(&r.lease_ms.0));
    assert_eq!(
        (r.freshness_ms.0, r.runtime.clone()),
        (5_000, runtime_binding())
    );
    let other: RuntimeBinding = serde_json::from_value(
        json!({"runtimeId": RUNTIME, "runtimeGeneration": "6", "hostAccessEpoch": "6"}),
    )
    .unwrap();
    assert!(heartbeat_on(sh, host_id(), &other, &access(TOKEN)).is_none());
    // authority.fresh stopped: the relay is not confirmed, so the heartbeat goes to HTTP again
    go_live(sh, TOKEN);
    lock(&sh.state).live.as_mut().unwrap().last_fresh =
        Instant::now() - FRESH_MAX_AGE - Duration::from_millis(50);
    assert!(heartbeat_on(sh, host_id(), &runtime_binding(), &access(TOKEN)).is_none());
}

#[test]
fn publication_over_the_link_maps_relay_outcomes() {
    let run = |reply: fn(u32, usize, usize) -> Frame, p: PublicationParams| {
        let sh = leaked();
        go_live(sh, TOKEN);
        let relay = std::thread::spawn(move || {
            // plays the relay against the real Session, like the uplink thread does
            let mut s = Session::new(Zeroizing::new(TOKEN.into()));
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut sent = 0;
            while Instant::now() < deadline {
                let bytes = {
                    let mut st = lock(&sh.state);
                    s.next_send(TOKEN, &binding(), &mut st.jobs)
                };
                match bytes {
                    Some(b) => {
                        let Frame::Call { call_id, args, .. } =
                            decode_frame(&b, Direction::Client, MAX_FRAME_BYTES).unwrap()
                        else {
                            panic!()
                        };
                        let count = args["chunk"]["count"].as_u64().unwrap() as usize;
                        sent += 1;
                        s.on_frame(reply(call_id, sent, count));
                        if sent == count {
                            return;
                        }
                    }
                    None => std::thread::sleep(Duration::from_millis(2)),
                }
            }
            panic!("publication never reached the relay");
        });
        let result = publication_on(sh, host_id(), &p, &access(TOKEN), None);
        relay.join().unwrap();
        result
    };
    let ok = |id, sent, count| {
        if sent == count {
            reply_ok(id, json!({"publicationSeq": "10"}))
        } else {
            reply_ok(id, json!({"received": sent - 1}))
        }
    };
    let r = run(ok, params(2, 600)).unwrap();
    assert_eq!((r.publication_seq.0, r.runtime), (10, runtime_binding()));
    let stale = |id, _, _| Frame::ReplyErr {
        call_id: id,
        code: "STALE_EPOCH".into(),
    };
    assert_eq!(
        run(stale, params(1, 1)).unwrap_err(),
        Error::DataRemote(DataFailure::StaleEpoch)
    );
    let unavailable = |id, _, _| Frame::ReplyErr {
        call_id: id,
        code: "UNAVAILABLE".into(),
    };
    assert_eq!(
        run(unavailable, params(1, 1)).unwrap_err(),
        Error::DataRemote(DataFailure::OutcomeUnknown)
    );
    let wrong_seq = |id, _, _| reply_ok(id, json!({"publicationSeq": "11"}));
    assert_eq!(
        run(wrong_seq, params(1, 1)).unwrap_err(),
        Error::DataRemote(DataFailure::OutcomeUnknown)
    );
}

#[test]
fn publication_is_refused_while_a_token_update_is_pending() {
    let sh = leaked();
    go_live(sh, TOKEN);
    lock(&sh.state).live.as_mut().unwrap().token_current = false;
    assert_eq!(
        publication_on(sh, host_id(), &params(1, 1), &access(TOKEN), None),
        Err(Error::Network)
    );
    // no link at all
    lock(&sh.state).live = None;
    assert_eq!(
        publication_on(sh, host_id(), &params(1, 1), &access(TOKEN), None),
        Err(Error::Network)
    );
}

#[test]
fn a_dropped_link_fails_jobs_by_whether_the_final_chunk_went_out() {
    let mut s = Session::new(Zeroizing::new(TOKEN.into()));
    let job = |p| {
        Arc::new(Job {
            binding: binding(),
            next: 10,
            chunks: publication_chunks(&p).unwrap(),
            out: Mutex::new(JobOut::Pending {
                final_sent: false,
                abandoned: false,
            }),
            cv: Condvar::new(),
        })
    };
    let (a, b) = (job(params(1, 1)), job(params(1, 1)));
    let mut queue: VecDeque<_> = [a.clone(), b.clone()].into();
    assert!(s.next_send(TOKEN, &binding(), &mut queue).is_some());
    s.fail_jobs(&mut queue);
    let outcome = |j: &Job| match &*lock(&j.out) {
        JobOut::Done(r) => r.unwrap_err(),
        _ => panic!("pending"),
    };
    assert_eq!(outcome(&a), Error::DataRemote(DataFailure::OutcomeUnknown));
    assert_eq!(
        outcome(&b),
        Error::DataRemote(DataFailure::ServiceUnavailable)
    );
}

#[test]
fn backoff_grows_to_thirty_seconds_with_jitter() {
    assert!(backoff(1) >= Duration::from_millis(250) && backoff(1) <= Duration::from_millis(500));
    assert!(backoff(3) >= Duration::from_secs(1) && backoff(3) <= Duration::from_secs(2));
    assert!(backoff(40) >= Duration::from_secs(15) && backoff(40) <= Duration::from_secs(30));
}

#[test]
fn runtime_reads_are_served_by_the_link_until_a_publication_is_uncertain() {
    let sh = leaked();
    assert!(runtime_get_on(sh, host_id()).is_none(), "no link: HTTP");
    go_live(sh, TOKEN);
    let r = runtime_get_on(sh, host_id()).unwrap();
    assert_eq!(
        (r.publication_seq.0, r.runtime),
        (9, Some(runtime_binding()))
    );
    assert!((29_000..=30_000).contains(&r.lease_ms.0));
    assert_eq!(r.freshness_ms.0, 5_000);
    // our own acknowledged publication moves the sequence; an uncertain one loses track of it
    let mut s = Session::new(Zeroizing::new(TOKEN.into()));
    let job = |p| {
        Arc::new(Job {
            binding: binding(),
            next: 10,
            chunks: publication_chunks(&p).unwrap(),
            out: Mutex::new(JobOut::Pending {
                final_sent: false,
                abandoned: false,
            }),
            cv: Condvar::new(),
        })
    };
    let mut queue: VecDeque<_> = [job(params(1, 1))].into();
    let bytes = s.next_send(TOKEN, &binding(), &mut queue).unwrap();
    let Frame::Call { call_id, .. } =
        decode_frame(&bytes, Direction::Client, MAX_FRAME_BYTES).unwrap()
    else {
        panic!()
    };
    let effects = s.on_frame(Frame::ReplyErr {
        call_id,
        code: "UNAVAILABLE".into(),
    });
    assert!(matches!(effects[..], [Effect::Published(None)]));
    lock(&sh.state).live.as_mut().unwrap().publication_seq = None;
    assert!(
        runtime_get_on(sh, host_id()).is_none(),
        "sequence unknown: ask the server"
    );
    // a different binding than the actor last used is never answered locally
    go_live(sh, TOKEN);
    lock(&sh.state).desired.as_mut().unwrap().binding.generation = 6;
    assert!(runtime_get_on(sh, host_id()).is_none());
}

fn job_for(p: PublicationParams) -> Arc<Job> {
    Arc::new(Job {
        binding: binding(),
        next: 10,
        chunks: publication_chunks(&p).unwrap(),
        out: Mutex::new(JobOut::Pending {
            final_sent: false,
            abandoned: false,
        }),
        cv: Condvar::new(),
    })
}

#[test]
fn lease_comes_only_from_relay_confirmation() {
    let sh = leaked();
    go_live(sh, TOKEN);
    let hb = |sh| heartbeat_on(sh, host_id(), &runtime_binding(), &access(TOKEN));
    let r = hb(sh).unwrap();
    assert!(
        (29_000..=30_000).contains(&r.lease_ms.0),
        "READY lease, counted down"
    );
    // an authority.fresh without a lease field leaves the confirmed lease as it was
    lock(&sh.state).live.as_mut().unwrap().lease_until = Instant::now() + Duration::from_secs(4);
    assert!(
        hb(sh).is_none(),
        "less than the 5 s a heartbeat grants: HTTP"
    );
    assert!(runtime_get_on(sh, host_id()).is_none());
    // a relay write confirmation brings it back
    lock(&sh.state).live.as_mut().unwrap().lease_until =
        Instant::now() + Duration::from_millis(20_000);
    assert!(hb(sh).is_some());
    // a real HTTP heartbeat (30 s lease) extends it, never shortens
    let mut st = lock(&sh.state);
    let live = st.live.as_mut().unwrap();
    let before = live.lease_until;
    live.lease_until = before.min(Instant::now() + Duration::from_secs(1));
    drop(st);
    assert!(hb(sh).is_none());
    // parse of the event field
    let mut s = Session::new(Zeroizing::new(TOKEN.into()));
    let Value::Object(data) = json!({"seq": "5", "leaseRemainingMs": "27000"}) else {
        panic!()
    };
    let effects = s.on_frame(Frame::Event {
        name: "authority.fresh".into(),
        data,
    });
    assert!(matches!(effects[..], [Effect::Fresh(Some(27_000))]));
}

#[test]
fn cached_runtime_read_is_one_shot_and_only_when_granted() {
    let sh = leaked();
    go_live(sh, TOKEN);
    // not granted: the plain read never touches the link
    assert!(
        runtime_get_on(sh, host_id()).is_some(),
        "the link could answer ..."
    );
    let granted = |sh: &Shared| {
        lock(&sh.state)
            .cached_read_until
            .take()
            .is_some_and(|u| Instant::now() < u)
    };
    assert!(!granted(sh), "... but nobody granted it");
    lock(&sh.state).cached_read_until = Some(Instant::now() + CACHED_READ_TTL);
    assert!(granted(sh));
    assert!(!granted(sh), "one shot");
    lock(&sh.state).cached_read_until = Some(Instant::now() - Duration::from_millis(1));
    assert!(!granted(sh), "expired");
}

#[test]
fn publication_results_other_than_ok_forget_the_sequence() {
    let sh = leaked();
    go_live(sh, TOKEN);
    // abandoned after the final chunk went out
    let job = job_for(params(1, 1));
    assert!(job.mark_final_sent());
    assert_eq!(
        job.abandon(Error::Timeout),
        Error::DataRemote(DataFailure::OutcomeUnknown)
    );
    // a link failure through publication_on
    let relay = std::thread::spawn(move || {
        let mut s = Session::new(Zeroizing::new(TOKEN.into()));
        for _ in 0..500 {
            let bytes = {
                let mut st = lock(&sh.state);
                s.next_send(TOKEN, &binding(), &mut st.jobs)
            };
            if let Some(b) = bytes {
                let Frame::Call { call_id, .. } =
                    decode_frame(&b, Direction::Client, MAX_FRAME_BYTES).unwrap()
                else {
                    panic!()
                };
                s.on_frame(Frame::ReplyErr {
                    call_id,
                    code: "STALE_EPOCH".into(),
                });
                return;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    });
    assert!(publication_on(sh, host_id(), &params(1, 1), &access(TOKEN), None).is_err());
    relay.join().unwrap();
    assert_eq!(lock(&sh.state).live.as_ref().unwrap().publication_seq, None);
    // a caller that gives up before anything was sent
    go_live(sh, TOKEN);
    let budget = budget::State::new(Instant::now());
    assert!(publication_on(sh, host_id(), &params(1, 1), &access(TOKEN), Some(&budget)).is_err());
    assert_eq!(lock(&sh.state).live.as_ref().unwrap().publication_seq, None);
}

#[test]
fn abandon_and_final_chunk_cannot_both_win() {
    let job = job_for(params(1, 1));
    assert_eq!(
        job.abandon(Error::Timeout),
        Error::Timeout,
        "nothing sent yet: plain timeout"
    );
    assert!(
        !job.mark_final_sent(),
        "abandoned: the final chunk must not go out"
    );
    let mut s = Session::new(Zeroizing::new(TOKEN.into()));
    let mut queue: VecDeque<_> = [job].into();
    assert!(s.next_send(TOKEN, &binding(), &mut queue).is_none());
    // the other order
    let job = job_for(params(1, 1));
    assert!(job.mark_final_sent());
    assert_eq!(
        job.abandon(Error::Timeout),
        Error::DataRemote(DataFailure::OutcomeUnknown)
    );
}

#[test]
fn publication_over_the_link_requires_the_actors_current_token() {
    let sh = leaked();
    go_live(sh, TOKEN);
    assert!(publication_on(sh, host_id(), &params(1, 1), &access(TOKEN2), None).is_err());
}

#[test]
fn a_token_offer_for_another_host_is_ignored() {
    let sh = leaked();
    go_live(sh, TOKEN);
    offer_token_on(sh, HostId::try_from(uuid(77)).unwrap(), &access(TOKEN2));
    assert_eq!(
        lock(&sh.state).desired.as_ref().unwrap().token.as_str(),
        TOKEN
    );
    offer_token_on(sh, host_id(), &access(TOKEN2));
    assert_eq!(
        lock(&sh.state).desired.as_ref().unwrap().token.as_str(),
        TOKEN2
    );
    assert!(!lock(&sh.state).live.as_ref().unwrap().token_current);
}

#[test]
fn link_reset_drops_the_link_at_once() {
    let sh = leaked();
    go_live(sh, TOKEN);
    assert!(heartbeat_on(sh, host_id(), &runtime_binding(), &access(TOKEN)).is_some());
    {
        let mut st = lock(&sh.state);
        st.reset_gen += 1;
        st.live = None;
    }
    assert!(heartbeat_on(sh, host_id(), &runtime_binding(), &access(TOKEN)).is_none());
}

#[test]
fn half_open_window_is_longer_than_the_relays_two_second_cadence() {
    assert!(HALF_OPEN >= Duration::from_secs(6) && HALF_OPEN > FRESH_MAX_AGE);
}

#[test]
fn circuit_close_replies_are_ignored_but_unknown_replies_still_close() {
    let mut session = Session::new(Zeroizing::new(TOKEN.to_owned()));
    let bytes = session.circuit_close(&[7; 16]).unwrap();
    let Frame::Call {
        call_id,
        name,
        args,
    } = decode_frame(&bytes, Direction::Client, MAX_FRAME_BYTES).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        (name.as_str(), args["circuitId"].as_str()),
        ("circuit.close", Some("07070707070707070707070707070707"))
    );
    let err = Frame::ReplyErr {
        call_id,
        code: "UNKNOWN_CIRCUIT".into(),
    };
    assert!(session.on_frame(err.clone()).is_empty());
    assert!(
        matches!(session.on_frame(err)[..], [Effect::Close]),
        "answered once"
    );
}

const FP: &str = "ab00000000000000000000000000000000000000000000000000000000000001";
fn device_json(n: u64) -> Value {
    json!({"deviceId": uuid(n), "fingerprint": FP, "clientClass": "native",
           "authEpoch": "7", "expiresAt": 1_900_000_000_000u64})
}
fn event_with(name: &str, data: Value) -> Frame {
    let Value::Object(data) = data else { panic!() };
    Frame::Event {
        name: name.into(),
        data,
    }
}
fn entry(n: u64) -> tunnels::DeviceEntry {
    tunnels::DeviceEntry {
        device_id: tunnels::DeviceEntry::parse(device_json(n).as_object().unwrap())
            .unwrap()
            .device_id,
        fingerprint: lomi_remote_core::tunnel::unhex(FP).unwrap(),
        client_class: Some("native".into()),
        auth_epoch: 7,
        expires_at: 1_900_000_000_000,
    }
}

#[test]
fn device_events_become_effects() {
    let mut s = Session::new(Zeroizing::new(TOKEN.into()));
    let changed = s.on_frame(event_with("devices.changed", device_json(5)));
    assert!(
        matches!(&changed[..], [Effect::Device(tunnels::DeviceEvent::Changed(e))] if *e == entry(5))
    );
    let revoked = s.on_frame(event_with("device.revoked", json!({"deviceId": uuid(5)})));
    assert!(matches!(
        &revoked[..],
        [Effect::Device(tunnels::DeviceEvent::Revoked {
            fingerprint: None,
            ..
        })]
    ));
    let revoked = s.on_frame(event_with(
        "device.revoked",
        json!({"deviceId": uuid(5), "fingerprint": FP}),
    ));
    assert!(matches!(
        &revoked[..],
        [Effect::Device(tunnels::DeviceEvent::Revoked {
            fingerprint: Some(_),
            ..
        })]
    ));
    // legacy {seq} only, or unreadable: devices.changed is ignored
    assert!(
        s.on_frame(event_with("devices.changed", json!({"seq": "3"})))
            .is_empty()
    );
    assert!(
        s.on_frame(event_with(
            "devices.changed",
            json!({"deviceId": uuid(5), "fingerprint": "zz"})
        ))
        .is_empty()
    );
}

#[test]
fn ready_carries_the_device_list_only_when_the_server_sent_a_readable_one() {
    let ready = |devices: Option<Value>| {
        let mut state = json!({"hostId": HOST, "runtime": {"runtimeId": RUNTIME, "runtimeGeneration": "5", "hostAccessEpoch": "6"}, "leaseMs": "29988", "publicationSeq": "9"});
        if let Some(d) = devices {
            state["devices"] = d;
        }
        let Value::Object(state) = state else {
            panic!()
        };
        relay_frame(&Frame::ReadyOk {
            role: Role::Host,
            expires_at: 1_900_000_000_000,
            state,
        })
    };
    let devices = |v| parse_ready(&ready(v), &binding()).unwrap().devices;
    assert_eq!(devices(None), None, "flag off: unknown, not empty");
    assert_eq!(
        devices(Some(json!([]))),
        Some(vec![]),
        "an empty list is a list"
    );
    assert_eq!(devices(Some(json!([device_json(1)]))), Some(vec![entry(1)]));
    assert_eq!(
        devices(Some(json!([device_json(1), {"deviceId": "x"}]))),
        None,
        "one unreadable entry makes the list unknown, never shorter"
    );
}

#[test]
fn tunnels_survive_a_three_second_delay_but_not_eight() {
    assert!(tunnels_fresh(Duration::from_secs(3)));
    assert!(tunnels_fresh(Duration::from_secs(8)));
    assert!(!tunnels_fresh(Duration::from_millis(8_001)));
}

/// P6.2: with the listener bound and advertising, nothing the uplink writes to the relay holds
/// an address or the port (they go to devices inside the tunnel only).
#[test]
fn what_the_uplink_sends_the_relay_holds_no_address() {
    use direct::{Config, Direct};
    struct B;
    impl direct::Backend for B {
        fn fresh(&self) -> bool {
            true
        }
        fn devices(&self) -> Vec<tunnels::AttestedDevice> {
            Vec::new()
        }
        fn with_engine(&self, _: &mut dyn FnMut(&mut tunnels::Engine)) {}
        fn wake(&self) {}
        fn now_ms(&self) -> u64 {
            0
        }
    }
    let d = Direct::new(
        Arc::new(B),
        Config {
            addresses: Some(vec!["127.0.0.1".parse().unwrap()]),
            allow_loopback: true,
            port: 0,
            first_frame: Duration::from_secs(1),
        },
        true,
    );
    d.start();
    let end = Instant::now() + Duration::from_secs(5);
    while d.status().port.is_none() {
        assert!(Instant::now() < end, "listener did not bind");
        std::thread::sleep(Duration::from_millis(10));
    }
    let port = d.status().port.unwrap().to_string();
    let mut sent = vec![
        auth_frame(HASH, TOKEN, &binding())
            .unwrap()
            .as_slice()
            .to_vec(),
    ];
    sent.extend(
        publication_chunks(&params(2, 2))
            .unwrap()
            .iter()
            .map(|c| serde_json::to_vec(c).unwrap()),
    );
    let mut session = Session::new(Zeroizing::new(TOKEN.into()));
    sent.push(session.circuit_close(&[7; 16]).unwrap());
    for bytes in sent {
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            !text.contains("127.0.0.1") && !text.contains(&port),
            "{text}"
        );
    }
    d.shutdown();
}

#[test]
fn a_release_configuration_starts_the_uplink_from_the_pin_alone() {
    let pin = "ab".repeat(32);
    // release: no override exists, the build-time pin is enough
    assert_eq!(select_hash(None, Some(&pin)), Some(pin.as_str()));
    // no pin (and no override): off
    assert_eq!(select_hash(None, None), None);
    // a malformed pin or override never starts it
    assert_eq!(select_hash(None, Some("XY")), None);
    assert_eq!(select_hash(Some("XY"), Some(&pin)), None);
    // a debug override replaces the pin
    let other = "cd".repeat(32);
    assert_eq!(select_hash(Some(&other), Some(&pin)), Some(other.as_str()));
}
