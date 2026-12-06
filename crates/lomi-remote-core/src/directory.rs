//! On-device directory (`04-bezpieczenstwo.md`, decision D2): Hosts, workspaces and
//! their availability, kept between launches so the list shows in the first frame.
//! Names only, never content. The core does no I/O: the platform loads and stores
//! the blob, keeps the key in the OS keystore and supplies the nonce.
//!
//! Merge rules: the server is authoritative. A session response or an
//! `inventory.changed` snapshot (a full one: `seq` is ignored) replaces the Host
//! list, but a Host entry never moves back to an older
//! `(accessEpoch, runtimeGeneration)`, and a revoked Host cannot return below its
//! revocation epoch. For an online Host the snapshot's workspaces are exact; an
//! offline Host (listed without workspaces) keeps its last known ones. A workspace
//! `workspaceEpoch` is an opaque UUID compared for equality only: a cached name is
//! kept while the epoch is unchanged and dropped when it changes. `presence`
//! updates one known Host; the READY state lists the published Hosts without
//! workspaces ([`Directory::apply_ready_state`]). `revoked` wipes the directory.
//!
//! Host key pinning (trust on first use): the first fingerprint the server reports for a Host
//! (`hostFingerprint` or `hostBundle`) is pinned. A later different value never replaces the pin:
//! it is kept as the pending value, the Host shows `pinMismatch` and the merge reports `Changed`,
//! until [`Directory::accept_host_key`] (explicit user decision) adopts it. The server reporting
//! the pinned value again clears the mismatch. Pins live apart from the Host list, so a Host that
//! drops out of a snapshot and comes back keeps its pin. `wipe` keeps the pins too (audit H3-2): the
//! platform takes them with [`Directory::retained_pins`] and hands them to the next directory
//! ([`Directory::with_pins`]), so a logout does not give the server a new first contact. Only the
//! sealed blob and its key are destroyed; where the platform has no store that outlives the wipe,
//! the pins last as long as that platform keeps them in memory.
//!
//! Blob format v2 (the optional `pins` plaintext key was added without a version bump: older
//! blobs open with no pins and pin on the next session; v1 had decimal workspace epochs; a v1
//! blob is refused with [`Error::Version`] and must be discarded) (all integers big endian):
//! `"LRDR" | version u8 | key_id u32 | nonce[24] | XChaCha20-Poly1305(plaintext) + tag[16]`.
//! Associated data: header (first 9 bytes) | len u32 | account id | len u32 | device id.
//! Plaintext: strict JSON in a fixed key order with Hosts sorted by id, so equal
//! directories give equal plaintext.
//!
//! Logout, revoke and lock: the platform destroys the key, raises its stored
//! `min_key_id` and calls [`Directory::wipe`]. Without the key the blob cannot be
//! read; with `min_key_id` raised the core also refuses the old blob if a copy of
//! the old key survived somewhere.

use crate::direct::{self, Endpoints, Path};
use crate::json::{self, Object};
use crate::session::{DeviceState, HostEntry, SessionResponse, parse_host};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use lomi_remote_protocol::tunnel::{
    DirectoryChange, DirectoryChat, DirectoryMessage, DirectoryTerminal,
};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use zeroize::{Zeroize, Zeroizing};

pub const FORMAT_VERSION: u8 = 2;
pub const NONCE_LEN: usize = 24;
const MAGIC: &[u8; 4] = b"LRDR";
const HEADER_LEN: usize = 9;
const TAG_LEN: usize = 16;
/// Largest plaintext the core seals or opens.
pub const MAX_PLAINTEXT_BYTES: usize = 1 << 20;

/// A 256-bit key from the OS keystore, tagged with the platform's key id.
/// Wiped from memory on drop.
pub struct Key {
    pub id: u32,
    bytes: [u8; 32],
}

impl Key {
    pub fn new(id: u32, bytes: [u8; 32]) -> Self {
        Key { id, bytes }
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Key({})", self.id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Directory was wiped; nothing to seal.
    Wiped,
    /// Not a directory blob (short, wrong magic).
    BadFormat,
    /// Blob from another format version; discard it and refetch from the server.
    Version(u8),
    /// Key id below the platform's floor: the blob predates a logout or rotation.
    Stale,
    /// No key with the blob's id was supplied.
    NoKey,
    /// Authentication failed: tampered blob, wrong key, account or device.
    Auth,
    /// Data or plaintext is malformed or too large.
    Malformed,
    /// The response belongs to another account or device.
    Mismatch,
}

/// What a merge did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Unchanged,
    /// Store the directory again (and render it).
    Changed,
    /// Access was revoked: the directory is already wiped; destroy the key and the stored blob.
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workspace {
    pub id: String,
    /// Known only from the Host; kept across server snapshots, which carry no names.
    pub name: Option<String>,
    /// Opaque UUID, equality only.
    pub epoch: String,
    /// Chat sessions from the Host's `directory` stream (metadata only), most recent first.
    pub chats: Vec<DirectoryChat>,
    /// Terminals from the same stream (metadata only), in the Host's order.
    pub terminals: Vec<DirectoryTerminal>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    pub id: String,
    /// Known only from the Host; kept across server snapshots, which carry no names.
    pub name: Option<String>,
    pub online: bool,
    pub access_epoch: u64,
    pub runtime_generation: u64,
    pub workspaces: Vec<Workspace>,
    /// Where the Host takes direct connections, as it said so itself inside a tunnel (never from
    /// the server) and only while its listener id matches the pinned key.
    pub direct: Option<Endpoints>,
}

impl Host {
    fn stamp(&self) -> (u64, u64) {
        (self.access_epoch, self.runtime_generation)
    }
}

/// Pinned Host key and the different value the server reported since, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pin {
    fingerprint: [u8; 32],
    pending: Option<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directory {
    account_id: String,
    device_id: String,
    hosts: BTreeMap<String, Host>,
    /// Highest revoked epoch per Host id; entries at or below it are ignored.
    revoked: BTreeMap<String, u64>,
    pins: BTreeMap<String, Pin>,
    /// The path that last completed a tunnel, per `(host id, network)`; the network is an opaque
    /// label from the platform (for example a hash of the Wi-Fi's gateway).
    paths: BTreeMap<(String, String), Path>,
    wiped: bool,
}

/// Remembered paths kept; a new one past it replaces the oldest key.
const MAX_PATHS: usize = 64;
const MAX_NETWORK: usize = 64;

fn dec(s: &str) -> Result<u64, Error> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Malformed);
    }
    s.parse().map_err(|_| Error::Malformed)
}

fn str_of<'a>(o: &'a Object, k: &str) -> Result<&'a str, Error> {
    o.get(k).and_then(Value::as_str).ok_or(Error::Malformed)
}

fn opt_str(o: &Object, k: &str) -> Result<Option<String>, Error> {
    o.get(k)
        .map(|v| v.as_str().map(str::to_owned).ok_or(Error::Malformed))
        .transpose()
}

fn to_host(e: HostEntry) -> Result<Host, Error> {
    let mut ids = std::collections::BTreeSet::new();
    let workspaces = e
        .workspaces
        .into_iter()
        .map(|w| {
            if !ids.insert(w.id.clone()) {
                return Err(Error::Malformed);
            }
            Ok(Workspace {
                epoch: w.epoch,
                id: w.id,
                name: w.name,
                chats: Vec::new(),
                terminals: Vec::new(),
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(Host {
        access_epoch: dec(&e.access_epoch)?,
        runtime_generation: dec(&e.runtime_generation)?,
        id: e.id,
        name: e.name,
        online: e.online,
        workspaces,
        direct: None,
    })
}

impl Directory {
    pub fn new(account_id: impl Into<String>, device_id: impl Into<String>) -> Self {
        Directory {
            account_id: account_id.into(),
            device_id: device_id.into(),
            hosts: BTreeMap::new(),
            revoked: BTreeMap::new(),
            pins: BTreeMap::new(),
            paths: BTreeMap::new(),
            wiped: false,
        }
    }

    /// Hosts sorted by id.
    pub fn hosts(&self) -> impl Iterator<Item = &Host> {
        self.hosts.values()
    }

    pub fn host(&self, id: &str) -> Option<&Host> {
        self.hosts.get(id)
    }

    pub fn is_wiped(&self) -> bool {
        self.wiped
    }

    /// Logout / revoke / lock: drops everything but the pinned Host keys and refuses further
    /// sealing. A pending server value is dropped (never trusted). The platform must also
    /// destroy the key and the stored blob.
    pub fn wipe(&mut self) {
        self.hosts.clear();
        self.revoked.clear();
        self.pins.values_mut().for_each(|p| p.pending = None);
        self.paths.clear();
        self.wiped = true;
    }

    /// The pinned `(host id, fingerprint)` pairs, to carry across a wipe.
    pub fn retained_pins(&self) -> Vec<(String, [u8; 32])> {
        self.pins
            .iter()
            .map(|(id, p)| (id.clone(), p.fingerprint))
            .collect()
    }

    /// Starts from pins kept across a wipe; a different value from the server stays pending.
    pub fn with_pins(mut self, pins: impl IntoIterator<Item = (String, [u8; 32])>) -> Self {
        for (id, fingerprint) in pins {
            self.pins.insert(
                id,
                Pin {
                    fingerprint,
                    pending: None,
                },
            );
        }
        self
    }

    /// Trust on first use for one server report; returns whether the stored state changed.
    fn observe_fingerprint(&mut self, host_id: &str, reported: Option<[u8; 32]>) -> bool {
        let Some(fp) = reported else { return false };
        let Some(pin) = self.pins.get_mut(host_id) else {
            self.pins.insert(
                host_id.to_owned(),
                Pin {
                    fingerprint: fp,
                    pending: None,
                },
            );
            return true;
        };
        let pending = (fp != pin.fingerprint).then_some(fp);
        let changed = pin.pending != pending;
        pin.pending = pending;
        changed
    }

    /// The pinned fingerprint and whether the server now reports another one. The platform gives
    /// the fingerprint to `tunnel.new`, never the server's value.
    pub fn host_pin(&self, host_id: &str) -> (Option<[u8; 32]>, bool) {
        self.pins.get(host_id).map_or((None, false), |p| {
            (Some(p.fingerprint), p.pending.is_some())
        })
    }

    /// What the Host advertised for the direct path, if its listener id matches the pin.
    pub fn direct_endpoints(&self, host_id: &str) -> Option<&Endpoints> {
        self.hosts.get(host_id)?.direct.as_ref()
    }

    /// The path that last completed a tunnel to the Host on this network.
    pub fn path_memory(&self, host_id: &str, network: &str) -> Option<Path> {
        self.paths
            .get(&(host_id.to_owned(), network.to_owned()))
            .copied()
    }

    /// Records the path of a completed tunnel (or restores one the platform stored). False when
    /// nothing changed, the Host is unknown or the label is not usable.
    pub fn remember_path(&mut self, host_id: &str, network: &str, path: Path) -> bool {
        let key = (host_id.to_owned(), network.to_owned());
        if self.live().is_err()
            || network.is_empty()
            || network.len() > MAX_NETWORK
            || !self.hosts.contains_key(host_id)
            || self.paths.get(&key) == Some(&path)
        {
            return false;
        }
        if self.paths.len() >= MAX_PATHS && !self.paths.contains_key(&key) {
            self.paths.pop_first();
        }
        self.paths.insert(key, path);
        true
    }

    /// The server's pending fingerprint for the Host, if it differs from the pin.
    pub fn pending_fingerprint(&self, host_id: &str) -> Option<[u8; 32]> {
        self.pins.get(host_id)?.pending
    }

    /// The user accepts the Host's new key after comparing it with the Host: `shown` is the
    /// [`crate::tunnel::fingerprint_display`] form of the pending value. Pins only on an exact
    /// match, so a value the server swapped since it was displayed changes nothing. `Ok(false)`
    /// when there is nothing to accept, `Err(Mismatch)` when `shown` is not the pending value.
    pub fn accept_host_key(&mut self, host_id: &str, shown: &str) -> Result<bool, Error> {
        self.live()?;
        let Some(p) = self.pins.get_mut(host_id) else {
            return Ok(false);
        };
        let Some(n) = p.pending else {
            return Ok(false);
        };
        let norm: String = shown
            .chars()
            .filter(|c| !c.is_whitespace())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let want: String = crate::tunnel::fingerprint_display(&n).split(' ').collect();
        if norm != want {
            return Err(Error::Mismatch);
        }
        p.fingerprint = n;
        p.pending = None;
        Ok(true)
    }

    fn live(&self) -> Result<(), Error> {
        if self.wiped {
            Err(Error::Wiped)
        } else {
            Ok(())
        }
    }

    fn upsert(&mut self, mut h: Host) -> bool {
        if self
            .revoked
            .get(&h.id)
            .is_some_and(|r| h.access_epoch <= *r)
        {
            return false;
        }
        let old = self.hosts.get(&h.id);
        if let Some(old) = old {
            if h.stamp() < old.stamp() {
                return false;
            }
            h.name = h.name.or_else(|| old.name.clone());
            h.direct = old.direct.clone();
            if !h.online {
                // The server lists no workspaces for an offline Host: keep the last known ones.
                h.workspaces = old.workspaces.clone();
            } else {
                for w in &mut h.workspaces {
                    // A new epoch means a different workspace: its cached name and chats do not
                    // carry over.
                    if let Some(o) = old
                        .workspaces
                        .iter()
                        .find(|o| o.id == w.id && o.epoch == w.epoch)
                    {
                        w.name = w.name.take().or_else(|| o.name.clone());
                        w.chats = o.chats.clone();
                        w.terminals = o.terminals.clone();
                    }
                }
            }
            if *old == h {
                return false;
            }
        }
        self.revoked.remove(&h.id);
        self.hosts.insert(h.id.clone(), h);
        true
    }

    /// Sets names learned from the Host (the server has none). Returns whether anything changed.
    pub fn set_host_name(&mut self, host_id: &str, name: &str) -> bool {
        self.live().is_ok()
            && self.hosts.get_mut(host_id).is_some_and(|h| {
                let c = h.name.as_deref() != Some(name);
                h.name = Some(name.to_owned());
                c
            })
    }

    /// Applies a Host `directory` stream message (postcard) to the chat sessions and terminals of one
    /// Host's workspaces. A snapshot sets every known workspace (those it omits lose their chats); a
    /// change sets or clears one. A workspace whose epoch differs from the cached one is left
    /// alone: the server snapshot has to bring the new epoch first. `seq` is the platform's.
    pub fn apply_host_directory(&mut self, host_id: &str, message: &[u8]) -> Result<bool, Error> {
        self.live()?;
        let message = DirectoryMessage::decode(message).map_err(|_| Error::Malformed)?;
        let Some(host) = self.hosts.get_mut(host_id) else {
            return Ok(false);
        };
        let mut changed = false;
        if let DirectoryMessage::Snapshot(s) = &message {
            // Only a listing bound to the pinned key counts; none (or another key's) clears it.
            let id = crate::tunnel::unhex::<16>(&host_id.replace('-', ""));
            let pin = self.pins.get(host_id).map(|p| p.fingerprint);
            let direct = s
                .host
                .direct
                .as_ref()
                .zip(id)
                .zip(pin)
                .filter(|((d, id), pin)| d.listener == direct::listener_id(id, pin) && d.port != 0)
                .map(|((d, _), _)| Endpoints {
                    port: d.port,
                    addresses: d
                        .addresses
                        .0
                        .iter()
                        .copied()
                        .filter(|a| direct::allowed(*a))
                        .collect(),
                })
                .filter(|e| !e.addresses.is_empty());
            changed |= host.direct != direct;
            host.direct = direct;
        }
        let mut set =
            |w: &mut Workspace, chats: Vec<DirectoryChat>, terminals: Vec<DirectoryTerminal>| {
                // Live agent state stays in the tunnel view; the stored list keeps metadata.
                let terminals: Vec<_> = terminals
                    .into_iter()
                    .map(|t| DirectoryTerminal { agent: None, ..t })
                    .collect();
                changed |= w.chats != chats || w.terminals != terminals;
                w.chats = chats;
                w.terminals = terminals;
            };
        match message {
            DirectoryMessage::Snapshot(s) => {
                for w in &mut host.workspaces {
                    let (chats, terminals) = s
                        .workspaces
                        .iter()
                        .find(|n| String::from(n.id) == w.id && String::from(n.epoch) == w.epoch)
                        .map(|n| (n.chats.clone(), n.terminals.clone()))
                        .unwrap_or_default();
                    set(w, chats, terminals);
                }
            }
            DirectoryMessage::Change(c) => {
                match c.change {
                    DirectoryChange::Workspace(n) => {
                        if let Some(w) = host.workspaces.iter_mut().find(|w| {
                            String::from(n.id) == w.id && String::from(n.epoch) == w.epoch
                        }) {
                            set(w, n.chats, n.terminals);
                        }
                    }
                    DirectoryChange::Removed(id) => {
                        if let Some(w) = host
                            .workspaces
                            .iter_mut()
                            .find(|w| String::from(id) == w.id)
                        {
                            set(w, Vec::new(), Vec::new());
                        }
                    }
                }
            }
            // shortcut: pairing access is not tracked yet; E1D applies it (pairing.md, access.changed).
            DirectoryMessage::AccessChanged(_) => {}
        }
        Ok(changed)
    }

    pub fn set_workspace_name(&mut self, host_id: &str, workspace_id: &str, name: &str) -> bool {
        self.live().is_ok()
            && self
                .hosts
                .get_mut(host_id)
                .and_then(|h| h.workspaces.iter_mut().find(|w| w.id == workspace_id))
                .is_some_and(|w| {
                    let c = w.name.as_deref() != Some(name);
                    w.name = Some(name.to_owned());
                    c
                })
    }

    /// Server snapshot: entries are merged monotonically, Hosts missing from it are removed.
    fn merge_snapshot(&mut self, entries: Vec<HostEntry>) -> Result<Effect, Error> {
        let fps: Vec<_> = entries.iter().map(|e| e.fingerprint).collect();
        let hosts = entries
            .into_iter()
            .map(to_host)
            .collect::<Result<Vec<_>, _>>()?;
        let mut seen = std::collections::BTreeSet::new();
        if !hosts.iter().all(|h| seen.insert(h.id.clone())) {
            return Err(Error::Malformed);
        }
        let before = self.hosts.len();
        self.hosts.retain(|id, _| seen.contains(id));
        let mut changed = self.hosts.len() != before;
        for (h, fp) in hosts.into_iter().zip(fps) {
            let id = h.id.clone();
            changed |= self.upsert(h);
            // A Host refused as revoked is not in the list: its report is not trusted either.
            if self.hosts.contains_key(&id) {
                changed |= self.observe_fingerprint(&id, fp);
            }
        }
        Ok(if changed {
            Effect::Changed
        } else {
            Effect::Unchanged
        })
    }

    /// Merges the startup response. Nothing is changed on error.
    pub fn apply_session(&mut self, r: &SessionResponse) -> Result<Effect, Error> {
        self.live()?;
        if r.account.id != self.account_id {
            return Err(Error::Mismatch);
        }
        match &r.device {
            DeviceState::Revoked => {
                self.wipe();
                return Ok(Effect::Revoked);
            }
            DeviceState::Registered { device_id } if *device_id != self.device_id => {
                return Err(Error::Mismatch);
            }
            _ => {}
        }
        let mut next = self.clone();
        let e = next.merge_snapshot(r.hosts.clone())?;
        *self = next;
        Ok(e)
    }

    /// Merges the link's READY `state` (`{hosts: [{hostId, online, accessEpoch,
    /// runtimeGeneration}]}`): the published Hosts, without workspaces. Hosts missing from it
    /// are removed, known Hosts keep their workspaces and names, new ones start empty until
    /// a session response or `inventory.changed` lists theirs. Nothing is changed on error.
    pub fn apply_ready_state(&mut self, state: &Object) -> Result<Effect, Error> {
        self.live()?;
        let list = state
            .get("hosts")
            .and_then(Value::as_array)
            .ok_or(Error::Malformed)?;
        let mut hosts = Vec::new();
        for v in list {
            let o = v.as_object().ok_or(Error::Malformed)?;
            hosts.push(Host {
                id: str_of(o, "hostId")?.to_owned(),
                name: None,
                online: o
                    .get("online")
                    .and_then(Value::as_bool)
                    .ok_or(Error::Malformed)?,
                access_epoch: dec(str_of(o, "accessEpoch")?)?,
                runtime_generation: dec(str_of(o, "runtimeGeneration")?)?,
                workspaces: Vec::new(),
                direct: None,
            });
        }
        let mut seen = std::collections::BTreeSet::new();
        if !hosts.iter().all(|h| seen.insert(h.id.clone())) {
            return Err(Error::Malformed);
        }
        let mut next = self.clone();
        let before = next.hosts.len();
        next.hosts.retain(|id, _| seen.contains(id));
        let mut changed = next.hosts.len() != before;
        for mut h in hosts {
            // `upsert` keeps names; carry the known workspaces so only availability changes.
            if let Some(old) = next.hosts.get(&h.id) {
                h.workspaces = old.workspaces.clone();
            }
            changed |= next.upsert(h);
        }
        *self = next;
        Ok(if changed {
            Effect::Changed
        } else {
            Effect::Unchanged
        })
    }

    /// Merges a relay EVENT (`LinkEvent::Server`). Unknown events are ignored.
    /// Nothing is changed on error.
    pub fn apply_event(&mut self, name: &str, data: &Object) -> Result<Effect, Error> {
        self.live()?;
        let mut next = self.clone();
        let e = match name {
            "revoked" => {
                self.wipe();
                return Ok(Effect::Revoked);
            }
            "inventory.changed" => {
                let list = data
                    .get("hosts")
                    .and_then(Value::as_array)
                    .ok_or(Error::Malformed)?;
                let entries = list
                    .iter()
                    .map(|v| {
                        let o = v.as_object().ok_or(Error::Malformed)?;
                        parse_host(o).map_err(|_| Error::Malformed)
                    })
                    .collect::<Result<_, _>>()?;
                next.merge_snapshot(entries)?
            }
            "presence" => {
                let id = str_of(data, "hostId")?;
                let online = data
                    .get("online")
                    .and_then(Value::as_bool)
                    .ok_or(Error::Malformed)?;
                let stamp = (
                    dec(str_of(data, "accessEpoch")?)?,
                    dec(str_of(data, "runtimeGeneration")?)?,
                );
                match next.hosts.get_mut(id) {
                    Some(h) if stamp >= h.stamp() && (h.online, h.stamp()) != (online, stamp) => {
                        (h.online, h.access_epoch, h.runtime_generation) =
                            (online, stamp.0, stamp.1);
                        Effect::Changed
                    }
                    // Unknown Host: its name arrives with the next snapshot.
                    _ => Effect::Unchanged,
                }
            }
            "host.revoked" => {
                let id = str_of(data, "hostId")?;
                let epoch = dec(str_of(data, "accessEpoch")?)?;
                // An entry above the revocation epoch is a later enrolment: keep it.
                if next.hosts.get(id).is_some_and(|h| h.access_epoch > epoch) {
                    Effect::Unchanged
                } else {
                    let r = next.revoked.entry(id.to_owned()).or_insert(0);
                    *r = (*r).max(epoch);
                    next.hosts.remove(id);
                    Effect::Changed
                }
            }
            _ => Effect::Unchanged,
        };
        *self = next;
        Ok(e)
    }

    fn plaintext(&self) -> Vec<u8> {
        let hosts = self.hosts.values().map(|h| {
            let mut o = Map::new();
            o.insert("id".into(), h.id.clone().into());
            if let Some(n) = &h.name {
                o.insert("name".into(), n.clone().into());
            }
            o.insert("online".into(), h.online.into());
            o.insert("epoch".into(), h.access_epoch.to_string().into());
            o.insert("generation".into(), h.runtime_generation.to_string().into());
            if let Some(d) = &h.direct {
                o.insert(
                    "direct".into(),
                    serde_json::json!({ "port": d.port, "addresses": d.addresses.iter().map(ToString::to_string).collect::<Vec<_>>() }),
                );
            }
            let ws = h.workspaces.iter().map(|w| {
                let mut o = Map::new();
                o.insert("id".into(), w.id.clone().into());
                if let Some(n) = &w.name {
                    o.insert("name".into(), n.clone().into());
                }
                o.insert("epoch".into(), w.epoch.clone().into());
                if !w.chats.is_empty() {
                    o.insert(
                        "chats".into(),
                        serde_json::to_value(&w.chats).unwrap_or_default(),
                    );
                }
                if !w.terminals.is_empty() {
                    o.insert(
                        "terminals".into(),
                        serde_json::to_value(&w.terminals).unwrap_or_default(),
                    );
                }
                Value::Object(o)
            });
            o.insert("workspaces".into(), ws.collect::<Vec<_>>().into());
            Value::Object(o)
        });
        let revoked = self.revoked.iter().map(|(id, e)| {
            let mut o = Map::new();
            o.insert("id".into(), id.clone().into());
            o.insert("epoch".into(), e.to_string().into());
            Value::Object(o)
        });
        let mut root = Map::new();
        if !self.paths.is_empty() {
            let paths = self.paths.iter().map(
                |((h, n), p)| serde_json::json!({ "host": h, "network": n, "path": p.name() }),
            );
            root.insert("paths".into(), paths.collect::<Vec<_>>().into());
        }
        root.insert("hosts".into(), hosts.collect::<Vec<_>>().into());
        root.insert("revoked".into(), revoked.collect::<Vec<_>>().into());
        if !self.pins.is_empty() {
            let pins = self.pins.iter().map(|(id, p)| {
                let mut o = Map::new();
                o.insert("id".into(), id.clone().into());
                o.insert(
                    "fingerprint".into(),
                    crate::tunnel::hex(&p.fingerprint).into(),
                );
                if let Some(n) = &p.pending {
                    o.insert("pending".into(), crate::tunnel::hex(n).into());
                }
                Value::Object(o)
            });
            root.insert("pins".into(), pins.collect::<Vec<_>>().into());
        }
        // Serializing strings, bools and arrays cannot fail.
        serde_json::to_vec(&Value::Object(root)).unwrap_or_default()
    }

    fn from_plaintext(account: &str, device: &str, bytes: &[u8]) -> Result<Self, Error> {
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Malformed)?;
        let Ok(Value::Object(root)) = json::parse(text) else {
            return Err(Error::Malformed);
        };
        let list = |o: &Object, k: &str| -> Result<Vec<Object>, Error> {
            o.get(k)
                .and_then(Value::as_array)
                .ok_or(Error::Malformed)?
                .iter()
                .map(|v| v.as_object().cloned().ok_or(Error::Malformed))
                .collect()
        };
        let mut d = Directory::new(account, device);
        for h in list(&root, "hosts")? {
            let host = Host {
                id: str_of(&h, "id")?.to_owned(),
                name: opt_str(&h, "name")?,
                online: h
                    .get("online")
                    .and_then(Value::as_bool)
                    .ok_or(Error::Malformed)?,
                access_epoch: dec(str_of(&h, "epoch")?)?,
                runtime_generation: dec(str_of(&h, "generation")?)?,
                // Absent in blobs written before the direct path.
                direct: match h.get("direct") {
                    None => None,
                    Some(Value::Object(d)) => Some(Endpoints {
                        port: d
                            .get("port")
                            .and_then(Value::as_u64)
                            .and_then(|p| u16::try_from(p).ok())
                            .ok_or(Error::Malformed)?,
                        addresses: d
                            .get("addresses")
                            .and_then(Value::as_array)
                            .ok_or(Error::Malformed)?
                            .iter()
                            .map(|a| {
                                a.as_str()
                                    .and_then(|a| a.parse().ok())
                                    .filter(|a| direct::allowed(*a))
                                    .ok_or(Error::Malformed)
                            })
                            .collect::<Result<_, _>>()?,
                    }),
                    Some(_) => return Err(Error::Malformed),
                },
                workspaces: list(&h, "workspaces")?
                    .iter()
                    .map(|w| {
                        Ok(Workspace {
                            id: str_of(w, "id")?.to_owned(),
                            name: opt_str(w, "name")?,
                            epoch: str_of(w, "epoch")?.to_owned(),
                            // Absent in blobs written before chats were cached.
                            chats: match w.get("chats") {
                                None => Vec::new(),
                                Some(c) => serde_json::from_value(c.clone())
                                    .map_err(|_| Error::Malformed)?,
                            },
                            terminals: match w.get("terminals") {
                                None => Vec::new(),
                                Some(c) => serde_json::from_value(c.clone())
                                    .map_err(|_| Error::Malformed)?,
                            },
                        })
                    })
                    .collect::<Result<_, Error>>()?,
            };
            if d.hosts.insert(host.id.clone(), host).is_some() {
                return Err(Error::Malformed);
            }
        }
        for r in list(&root, "revoked")? {
            let id = str_of(&r, "id")?.to_owned();
            if d.revoked.insert(id, dec(str_of(&r, "epoch")?)?).is_some() {
                return Err(Error::Malformed);
            }
        }
        // Absent until a path was remembered.
        if root.contains_key("paths") {
            for p in list(&root, "paths")? {
                let path = Path::parse(str_of(&p, "path")?).ok_or(Error::Malformed)?;
                let (host, network) = (str_of(&p, "host")?, str_of(&p, "network")?);
                if d.paths.len() >= MAX_PATHS
                    || network.is_empty()
                    || network.len() > MAX_NETWORK
                    || d.paths
                        .insert((host.to_owned(), network.to_owned()), path)
                        .is_some()
                {
                    return Err(Error::Malformed);
                }
            }
        }
        // Absent in blobs written before pinning.
        if root.contains_key("pins") {
            let fp = |o: &Object, k: &str| -> Result<[u8; 32], Error> {
                crate::tunnel::unhex(str_of(o, k)?).ok_or(Error::Malformed)
            };
            for p in list(&root, "pins")? {
                let pin = Pin {
                    fingerprint: fp(&p, "fingerprint")?,
                    pending: p
                        .contains_key("pending")
                        .then(|| fp(&p, "pending"))
                        .transpose()?,
                };
                if d.pins.insert(str_of(&p, "id")?.to_owned(), pin).is_some() {
                    return Err(Error::Malformed);
                }
            }
        }
        Ok(d)
    }

    /// Encrypts the directory under `key` with a fresh random `nonce` from the platform
    /// (never reuse a nonce with the same key). Returns the bytes to store.
    pub fn seal(&self, key: &Key, nonce: [u8; NONCE_LEN]) -> Result<Vec<u8>, Error> {
        self.live()?;
        let plain = Zeroizing::new(self.plaintext());
        if plain.len() > MAX_PLAINTEXT_BYTES {
            return Err(Error::Malformed);
        }
        let mut out = Vec::with_capacity(HEADER_LEN + NONCE_LEN + plain.len() + TAG_LEN);
        out.extend_from_slice(MAGIC);
        out.push(FORMAT_VERSION);
        out.extend_from_slice(&key.id.to_be_bytes());
        out.extend_from_slice(&nonce);
        let aad = aad(&out[..HEADER_LEN], &self.account_id, &self.device_id);
        let ct = XChaCha20Poly1305::new((&key.bytes).into())
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Malformed)?;
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypts a stored blob for this account and device. `keys` may hold several
    /// keys during rotation (reseal with the new one afterwards); blobs whose key id
    /// is below `min_key_id` are refused. Any `Err` means: discard the blob and use
    /// the server response.
    pub fn open(
        blob: &[u8],
        account_id: &str,
        device_id: &str,
        keys: &[Key],
        min_key_id: u32,
    ) -> Result<Self, Error> {
        if blob.len() < HEADER_LEN + NONCE_LEN + TAG_LEN
            || &blob[..4] != MAGIC
            || blob.len() > MAX_PLAINTEXT_BYTES + HEADER_LEN + NONCE_LEN + TAG_LEN
        {
            return Err(Error::BadFormat);
        }
        if blob[4] != FORMAT_VERSION {
            return Err(Error::Version(blob[4]));
        }
        let key_id = u32::from_be_bytes([blob[5], blob[6], blob[7], blob[8]]);
        if key_id < min_key_id {
            return Err(Error::Stale);
        }
        let key = keys.iter().find(|k| k.id == key_id).ok_or(Error::NoKey)?;
        let aad = aad(&blob[..HEADER_LEN], account_id, device_id);
        let (nonce, ct) = blob[HEADER_LEN..].split_at(NONCE_LEN);
        let plain = Zeroizing::new(
            XChaCha20Poly1305::new((&key.bytes).into())
                .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
                .map_err(|_| Error::Auth)?,
        );
        Self::from_plaintext(account_id, device_id, &plain)
    }
}

fn aad(header: &[u8], account: &str, device: &str) -> Vec<u8> {
    let mut a = header.to_vec();
    for s in [account, device] {
        a.extend_from_slice(&(s.len() as u32).to_be_bytes());
        a.extend_from_slice(s.as_bytes());
    }
    a
}
