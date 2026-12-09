//! The Host's one pairing record (spec `docs/specs/pairing.md` §3) and its
//! recent-workspaces list (§9.2). The record is a JSON blob in a single row;
//! callers decide policy. Times are Unix milliseconds.
use super::*;
use lomi_remote_protocol::{DeviceId, MAX_RECENT_WORKSPACES, PairAccess, PairId, PairPeer};

/// Schema applied by the pairing migration.
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS pairing(\
id INTEGER PRIMARY KEY CHECK(id=1),\
record TEXT NOT NULL);\
CREATE TABLE IF NOT EXISTS recent_workspaces(\
recent_id BLOB PRIMARY KEY CHECK(length(recent_id)=16),\
root_path TEXT NOT NULL UNIQUE CHECK(length(CAST(root_path AS BLOB)) BETWEEN 1 AND 4096),\
name TEXT NOT NULL CHECK(length(CAST(name AS BLOB)) BETWEEN 1 AND 255),\
last_opened_at INTEGER NOT NULL);";

const MAX_RECENT_NAME_BYTES: usize = 255;
const MAX_RECENT_PATH_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairState {
    pub pair_id: PairId,
    pub account_id: [u8; 16],
    pub epoch: u64,
    pub created_at: u64,
    pub me: PairPeer,
    pub partner: PairPeer,
    pub partner_device_id: Option<DeviceId>,
    pub partner_device_fingerprint: Option<[u8; 32]>,
    pub partner_host_fingerprint: Option<[u8; 32]>,
    /// The sharer desktop's own device key (in the confirmation transcript).
    pub own_device_fingerprint: Option<[u8; 32]>,
    /// This Host -> partner: the source of truth for access.
    pub outgoing: Option<PairAccess>,
    /// Sharer: the access the owner chose, granted only once the viewer's key confirmation
    /// matched `expected_device_confirm` (spec §5.5).
    #[serde(default)]
    pub pending_access: Option<PairAccess>,
    /// SHA-256 of the `deviceConfirm` the viewer must send; the code and the CPace key are never stored.
    #[serde(default)]
    pub expected_device_confirm: Option<[u8; 32]>,
    /// Partner -> this device (server mirror), display only.
    pub incoming: Option<PairAccess>,
    /// Version of `outgoing` (Unix ms, strictly increasing).
    pub version: u64,
    /// Outbox: the mirror PUT for `outgoing`/`version` is not acknowledged yet.
    pub mirror_pending: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentEntry {
    pub recent_id: [u8; 16],
    pub root_path: PathBuf,
    pub name: String,
    pub last_opened_at: u64,
}

impl HostStore {
    pub fn pair_state(&self) -> Result<Option<PairState>> {
        let record: Option<String> = self
            .db
            .query_row("SELECT record FROM pairing WHERE id=1", [], |row| {
                row.get(0)
            })
            .optional()?;
        record
            .map(|record| serde_json::from_str(&record).map_err(|_| StoreError::Storage))
            .transpose()
    }
    /// Replace the record.
    pub fn save_pair_state(&mut self, state: &PairState) -> Result<()> {
        let record = serde_json::to_string(state).map_err(|_| StoreError::Invalid)?;
        self.db.execute(
            "INSERT INTO pairing(id,record) VALUES(1,?1) ON CONFLICT(id) DO UPDATE SET record=excluded.record",
            [record],
        )?;
        Ok(())
    }
    /// Whether a record existed.
    pub fn clear_pair_state(&mut self) -> Result<bool> {
        Ok(self.db.execute("DELETE FROM pairing WHERE id=1", [])? > 0)
    }

    /// Record that `root` was opened: refresh name and time of an existing entry
    /// (its id is kept) or add one with a random id. Keeps the newest
    /// [`MAX_RECENT_WORKSPACES`] entries.
    pub fn record_recent(&mut self, root: &Path, name: &str, now: u64) -> Result<[u8; 16]> {
        let root = root.to_str().ok_or(StoreError::Invalid)?;
        let now = i64::try_from(now).map_err(|_| StoreError::Invalid)?;
        if root.is_empty()
            || root.len() > MAX_RECENT_PATH_BYTES
            || name.is_empty()
            || name.len() > MAX_RECENT_NAME_BYTES
        {
            return Err(StoreError::Invalid);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<[u8; 16]> = tx
            .query_row(
                "SELECT recent_id FROM recent_workspaces WHERE root_path=?1",
                [root],
                |row| row.get(0),
            )
            .optional()?;
        let id = match existing {
            Some(id) => {
                tx.execute(
                    "UPDATE recent_workspaces SET name=?2,last_opened_at=?3 WHERE recent_id=?1",
                    params![&id[..], name, now],
                )?;
                id
            }
            None => {
                let id = Uuid::new_v4().into_bytes();
                tx.execute(
                    "INSERT INTO recent_workspaces(recent_id,root_path,name,last_opened_at) VALUES(?1,?2,?3,?4)",
                    params![&id[..], root, name, now],
                )?;
                id
            }
        };
        tx.execute(
            "DELETE FROM recent_workspaces WHERE rowid NOT IN(\
             SELECT rowid FROM recent_workspaces ORDER BY last_opened_at DESC,rowid DESC LIMIT ?1)",
            [MAX_RECENT_WORKSPACES as i64],
        )?;
        tx.commit()?;
        Ok(id)
    }
    /// Most recent first.
    pub fn list_recent(&self) -> Result<Vec<RecentEntry>> {
        let mut statement = self.db.prepare(
            "SELECT recent_id,root_path,name,last_opened_at FROM recent_workspaces \
             ORDER BY last_opened_at DESC,rowid DESC",
        )?;
        let rows = statement.query_map([], |row| {
            Ok(RecentEntry {
                recent_id: row.get(0)?,
                root_path: PathBuf::from(row.get::<_, String>(1)?),
                name: row.get(2)?,
                last_opened_at: u64::try_from(row.get::<_, i64>(3)?)
                    .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(3, -1))?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }
    pub fn remove_recent(&mut self, recent_id: &[u8; 16]) -> Result<bool> {
        Ok(self.db.execute(
            "DELETE FROM recent_workspaces WHERE recent_id=?1",
            [&recent_id[..]],
        )? > 0)
    }

    /// Whether the direct listener runs (`lomiremote direct`); on until the owner turns it off
    /// (decision D6, variant 2).
    pub fn direct_enabled(&self) -> Result<bool> {
        let value: Option<String> = self
            .db
            .query_row(
                "SELECT value FROM metadata WHERE key='direct_enabled'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        // Strict: anything but the two words this code writes is damage, and damage is not "on".
        match value.as_deref() {
            None | Some("true") => Ok(true),
            Some("false") => Ok(false),
            Some(_) => Err(StoreError::Storage),
        }
    }
    /// Leaves the setting unreadable, for tests of callers that must then fail closed.
    #[doc(hidden)]
    pub fn damage_direct_enabled_for_test(&mut self) -> Result<()> {
        self.db.execute(
            "INSERT INTO metadata(key,value) VALUES('direct_enabled','maybe') ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [],
        )?;
        Ok(())
    }
    /// The pair this Host forgot while the server was unreachable: `DELETE /remote/pair` is
    /// still owed for it (spec §10 `pair.unpair`).
    pub fn pending_pair_deletion(&self) -> Result<Option<PairId>> {
        let value: Option<String> = self
            .db
            .query_row(
                "SELECT value FROM metadata WHERE key='pair_deletion_pending'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        value
            .map(|v| PairId::try_from(v).map_err(|_| StoreError::Storage))
            .transpose()
    }
    /// Records (`Some`) or clears (`None`) the owed deletion.
    pub fn set_pending_pair_deletion(&mut self, pair: Option<PairId>) -> Result<()> {
        match pair {
            Some(id) => self.db.execute(
                "INSERT INTO metadata(key,value) VALUES('pair_deletion_pending',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                [String::from(id)],
            )?,
            None => self
                .db
                .execute("DELETE FROM metadata WHERE key='pair_deletion_pending'", [])?,
        };
        Ok(())
    }
    pub fn save_direct_enabled(&mut self, enabled: bool) -> Result<()> {
        self.db.execute(
            "INSERT INTO metadata(key,value) VALUES('direct_enabled',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [if enabled { "true" } else { "false" }],
        )?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    struct Dir(PathBuf);
    impl Dir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("lomi-pairing-{}", Uuid::new_v4()));
            // Windows requires the private ACL that the profile lock creates.
            #[cfg(windows)]
            drop(lomi_platform::windows::OwnerLock::acquire(&path).unwrap());
            #[cfg(not(windows))]
            fs::create_dir(&path).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            }
            Self(fs::canonicalize(path).unwrap())
        }
        fn db(&self) -> PathBuf {
            self.0.join("host.sqlite3")
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn open(dir: &Dir) -> HostStore {
        HostStore::open(&dir.db(), Limits::default()).expect("open store")
    }

    pub(crate) fn state() -> PairState {
        let peer = |slot: u8, kind: &str, name: &str| serde_json::json!({"slot": slot, "kind": kind, "name": name, "lastSeenAt": "5"});
        let json = serde_json::json!({
            "pair_id": "11111111-1111-4111-8111-111111111111",
            "account_id": vec![1u8; 16],
            "epoch": 3,
            "created_at": 10,
            "me": peer(1, "host", "woro-server"),
            "partner": peer(2, "mobile", "iPhone"),
            "partner_device_id": "22222222-2222-4222-8222-222222222222",
            "partner_device_fingerprint": vec![2u8; 32],
            "partner_host_fingerprint": null,
            "own_device_fingerprint": null,
            "outgoing": {"preset": "view", "capabilities":
                ["workspace.read", "terminal.observe", "files.read", "git.read", "chat.read"]},
            "incoming": null,
            "version": 42,
            "mirror_pending": true
        });
        serde_json::from_value(json).expect("fixture matches the protocol types")
    }

    #[test]
    fn the_direct_listener_is_on_until_the_owner_turns_it_off() {
        let dir = Dir::new();
        let mut store = open(&dir);
        assert!(store.direct_enabled().unwrap());
        store.save_direct_enabled(false).unwrap();
        drop(store);
        let mut store = open(&dir);
        assert!(!store.direct_enabled().unwrap());
        store.save_direct_enabled(true).unwrap();
        assert!(store.direct_enabled().unwrap());
        for bad in ["", "False", "0", "yes", "true "] {
            store
                .db
                .execute(
                    "UPDATE metadata SET value=?1 WHERE key='direct_enabled'",
                    [bad],
                )
                .unwrap();
            assert!(store.direct_enabled().is_err(), "{bad:?} is not a setting");
        }
    }

    #[test]
    fn a_record_saved_before_pending_access_still_loads() {
        // The fixture has no `pending_access` key, like every record written before F1.
        let old = state();
        assert_eq!(old.pending_access, None);
        let dir = Dir::new();
        let mut store = open(&dir);
        store.save_pair_state(&old).unwrap();
        let mut json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&old).unwrap()).unwrap();
        json.as_object_mut().unwrap().remove("pending_access");
        store
            .db
            .execute(
                "UPDATE pairing SET record=?1 WHERE id=1",
                [json.to_string()],
            )
            .unwrap();
        assert_eq!(store.pair_state().unwrap(), Some(old));
    }

    #[test]
    fn a_pending_deletion_survives_reopening_and_clears() {
        let dir = Dir::new();
        let mut store = open(&dir);
        assert_eq!(store.pending_pair_deletion().unwrap(), None);
        let id = state().pair_id;
        store.set_pending_pair_deletion(Some(id)).unwrap();
        drop(store);
        let mut store = open(&dir);
        assert_eq!(store.pending_pair_deletion().unwrap(), Some(id));
        store.set_pending_pair_deletion(None).unwrap();
        assert_eq!(store.pending_pair_deletion().unwrap(), None);
    }

    #[test]
    fn pair_state_crud_and_corrupt_record() {
        let dir = Dir::new();
        let mut store = open(&dir);
        assert_eq!(store.pair_state().unwrap(), None);
        assert!(!store.clear_pair_state().unwrap());
        let mut state = state();
        store.save_pair_state(&state).unwrap();
        drop(store);
        let mut store = open(&dir);
        assert_eq!(store.pair_state().unwrap(), Some(state.clone()));
        state.version = 43;
        state.mirror_pending = false;
        store.save_pair_state(&state).unwrap();
        assert_eq!(store.pair_state().unwrap(), Some(state));
        store
            .db
            .execute("UPDATE pairing SET record='{not json' WHERE id=1", [])
            .unwrap();
        assert_eq!(store.pair_state(), Err(StoreError::Storage));
        assert!(store.clear_pair_state().unwrap());
        assert_eq!(store.pair_state().unwrap(), None);
    }

    #[test]
    fn recent_upsert_keeps_id_orders_and_removes() {
        let dir = Dir::new();
        let mut store = open(&dir);
        let a = store.record_recent(Path::new("/w/a"), "a", 10).unwrap();
        let b = store.record_recent(Path::new("/w/b"), "b", 20).unwrap();
        assert_ne!(a, b);
        assert_eq!(store.record_recent(Path::new("/w/a"), "a2", 30).unwrap(), a);
        let list = store.list_recent().unwrap();
        assert_eq!(
            list.iter()
                .map(|r| (r.recent_id, r.name.as_str(), r.last_opened_at))
                .collect::<Vec<_>>(),
            [(a, "a2", 30), (b, "b", 20)]
        );
        assert_eq!(list[0].root_path, Path::new("/w/a"));
        assert!(store.remove_recent(&b).unwrap());
        assert!(!store.remove_recent(&b).unwrap());
        assert_eq!(store.list_recent().unwrap().len(), 1);
        assert_eq!(
            store.record_recent(Path::new(""), "x", 1),
            Err(StoreError::Invalid)
        );
        assert_eq!(
            store.record_recent(Path::new("/w/x"), "", 1),
            Err(StoreError::Invalid)
        );
        assert_eq!(
            store.record_recent(Path::new("/w/x"), &"n".repeat(256), 1),
            Err(StoreError::Invalid)
        );
    }

    #[test]
    fn recent_cap_evicts_the_oldest() {
        let dir = Dir::new();
        let mut store = open(&dir);
        let first = store.record_recent(Path::new("/w/0"), "0", 100).unwrap();
        for i in 1..=MAX_RECENT_WORKSPACES as u64 {
            store
                .record_recent(Path::new(&format!("/w/{i}")), "n", 100 + i)
                .unwrap();
        }
        let list = store.list_recent().unwrap();
        assert_eq!(list.len(), MAX_RECENT_WORKSPACES);
        assert!(list.iter().all(|r| r.recent_id != first));
        assert_eq!(list[0].last_opened_at, 100 + MAX_RECENT_WORKSPACES as u64);
    }

    #[test]
    fn fresh_database_has_the_current_version_and_no_grants() {
        let dir = Dir::new();
        drop(open(&dir));
        let db = Connection::open(dir.db()).unwrap();
        let version: i64 = db
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, VERSION);
        assert_eq!(version, PAIRING_SCHEMA);
        let grants: i64 = db
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name='device_grants'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(grants, 0);
    }

    #[test]
    fn migration_drops_grants_and_keeps_other_data() {
        let dir = Dir::new();
        drop(open(&dir));
        let db = Connection::open(dir.db()).unwrap();
        db.execute_batch(
            "DROP TABLE pairing; DROP TABLE recent_workspaces;
             CREATE TABLE device_grants(device_key BLOB PRIMARY KEY, n TEXT);
             INSERT INTO device_grants VALUES(zeroblob(32),'phone');
             INSERT INTO metadata(key,value) VALUES
               ('device_tombstone:ab','1'),('device_consent_mode','\"auto\"'),('grants_test_marker','keep');",
        )
        .unwrap();
        db.pragma_update(None, "user_version", PAIRING_SCHEMA - 1)
            .unwrap();
        drop(db);
        let mut store = open(&dir);
        assert_eq!(store.pair_state().unwrap(), None);
        store.save_pair_state(&state()).unwrap();
        store.record_recent(Path::new("/w/a"), "a", 1).unwrap();
        drop(store);
        let db = Connection::open(dir.db()).unwrap();
        let version: i64 = db
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, PAIRING_SCHEMA);
        let grants: i64 = db
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name='device_grants'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(grants, 0);
        let keys: Vec<String> = db
            .prepare("SELECT key FROM metadata WHERE key IN('device_tombstone:ab','device_consent_mode','grants_test_marker')")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(|row| row.unwrap())
            .collect();
        assert_eq!(keys, ["grants_test_marker"]);
        assert!(
            dir.0
                .join(format!("host.before-v{PAIRING_SCHEMA}.sqlite"))
                .exists()
        );
    }
}
