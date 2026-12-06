//! One read for the device tunnel service (P3a.9): the pairing access, the shared projects,
//! and the Host name for the directory.
use super::{Error, Operation, SharedOwner};
use lomi_host_store::{PairState, ProjectRecord};

pub(in super::super) struct TunnelView {
    pub(in super::super) pair: Option<PairState>,
    pub(in super::super) projects: Vec<ProjectRecord>,
    pub(in super::super) host_name: Option<String>,
}

impl SharedOwner {
    /// The same store the owner uses, for pairing (it writes the pair record itself).
    pub(in super::super) fn store_handle(
        &self,
    ) -> std::sync::Arc<std::sync::Mutex<lomi_host_store::HostStore>> {
        self.store.clone()
    }
    pub(in super::super) fn tunnel_view(
        &self,
        operation: &Operation<'_>,
    ) -> Result<TunnelView, Error> {
        self.read(operation, |store| {
            Ok(TunnelView {
                pair: super::super::pairing::live(store.pair_state()?),
                projects: store.list_projects()?,
                host_name: store
                    .host_display_name()?
                    .map(|name| name.as_str().to_owned()),
            })
        })
    }
}

#[cfg(test)]
impl SharedOwner {
    pub(in super::super) fn with_store_for_test<R>(
        &self,
        f: impl FnOnce(&mut lomi_host_store::HostStore) -> R,
    ) -> R {
        f(&mut self.store.lock().unwrap())
    }
}
