//! Owner-local `direct.*` calls: the direct listener's switch (stored in the Host store) and
//! what it serves. Device admission itself is the pairing access (`pairing.rs`).
use super::Coordinator;
use lomi_host_http::uplink;
use lomi_host_store::HostStore;
use lomi_remote_protocol::{
    ipc::{LocalCall, LocalDirectStatus, LocalError, LocalResult},
    rpc::BoundedList,
};
use std::sync::{Mutex, PoisonError};

/// The listener as `direct.*` sees it: the uplink's, or a double in tests.
pub(super) trait DirectListener {
    fn set_enabled(&self, on: bool);
    fn status(&self) -> Option<uplink::direct::Status>;
}
struct UplinkListener;
impl DirectListener for UplinkListener {
    fn set_enabled(&self, on: bool) {
        uplink::direct_set_enabled(on);
    }
    fn status(&self) -> Option<uplink::direct::Status> {
        uplink::direct_status()
    }
}

/// On unless the owner turned it off (D6); a setting that cannot be read is off.
pub(super) fn direct_enabled(store: &Mutex<HostStore>) -> bool {
    store
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .direct_enabled()
        .unwrap_or(false)
}

/// `direct.status` and `direct.set`: the switch is stored first, then applied to the listener
/// (which closes its connections when turned off). A store that cannot write refuses the change.
pub(super) fn direct_reply(
    store: &Mutex<HostStore>,
    call: LocalCall,
    listener: &dyn DirectListener,
) -> Result<LocalResult, LocalError> {
    if let LocalCall::DirectSet(s) = &call {
        store
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .save_direct_enabled(s.enabled)
            .map_err(|_| LocalError::Unavailable)?;
        listener.set_enabled(s.enabled);
    }
    let live = listener.status();
    Ok(LocalResult::Direct(LocalDirectStatus {
        enabled: direct_enabled(store),
        listening: live.as_ref().is_some_and(|s| s.port.is_some()),
        port: live.as_ref().and_then(|s| s.port),
        addresses: BoundedList(
            live.as_ref()
                .map(|s| s.addresses.iter().map(ToString::to_string).collect())
                .unwrap_or_default(),
        ),
        connections: live.map_or(0, |s| s.connections as u16),
    }))
}

impl Coordinator {
    /// `direct.status` and `direct.set`.
    pub(super) fn direct_call(&self, call: LocalCall) -> Result<LocalResult, LocalError> {
        direct_reply(&self.owner.store_handle(), call, &UplinkListener)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lomi_host_http::uplink::{
        direct::{Backend, Config, Direct},
        tunnels::{AttestedDevice, Engine},
    };
    use lomi_host_store::Limits;
    use lomi_remote_protocol::ipc::LocalDirectState;
    use std::{fs, sync::Arc};

    /// A real listener behind a backend that never serves anyone.
    struct Idle;
    impl Backend for Idle {
        fn fresh(&self) -> bool {
            false
        }
        fn devices(&self) -> Vec<AttestedDevice> {
            Vec::new()
        }
        fn with_engine(&self, _: &mut dyn FnMut(&mut Engine)) {}
        fn wake(&self) {}
        fn now_ms(&self) -> u64 {
            0
        }
    }
    impl DirectListener for Arc<Direct> {
        fn set_enabled(&self, on: bool) {
            Direct::set_enabled(self, on);
        }
        fn status(&self) -> Option<uplink::direct::Status> {
            Some(Direct::status(self))
        }
    }

    #[test]
    fn direct_ipc_sets_persists_and_fails_closed() {
        let path = std::env::temp_dir().join(format!("lomi-direct-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let dir = fs::canonicalize(&path).unwrap();
        let store =
            Mutex::new(HostStore::open(&dir.join("host.sqlite3"), Limits::default()).unwrap());
        let listener = Direct::new(
            Arc::new(Idle),
            Config {
                addresses: Some(Vec::new()),
                ..Config::default()
            },
            true,
        );
        let status = |call| match direct_reply(&store, call, &listener) {
            Ok(LocalResult::Direct(s)) => s,
            other => panic!("{other:?}"),
        };
        let set = |on| LocalCall::DirectSet(LocalDirectState { enabled: on });
        assert!(
            status(LocalCall::DirectStatus {}).enabled,
            "on by default (D6)"
        );
        let off = status(set(false));
        assert!(!off.enabled && !listener.enabled(), "the listener is told");
        assert!(!direct_enabled(&store), "and the store keeps it");
        assert!(status(set(true)).enabled && listener.enabled());
        // a switch that cannot be read is off, and says so
        store
            .lock()
            .unwrap()
            .damage_direct_enabled_for_test()
            .unwrap();
        assert!(!direct_enabled(&store), "damaged setting: closed");
        assert!(!status(LocalCall::DirectStatus {}).enabled);
        let _ = fs::remove_dir_all(&dir);
    }
}
