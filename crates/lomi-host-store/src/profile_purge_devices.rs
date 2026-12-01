//! Device state that `profile purge` and logout must not keep (audit X3-2).
use super::*;

/// Delete every device grant and device tombstone. Call this inside the same
/// transaction that clears the other mutable Host rows, so a purged Host
/// keeps no device list, no `control_confirmed_at`, and no rows that count
/// against `MAX_DEVICE_GRANTS` for a later account.
#[allow(dead_code)] // called from clear_profile_purge_mutable_store by its owner
pub(crate) fn clear_device_state(tx: &rusqlite::Transaction<'_>) -> Result<()> {
    tx.execute("DELETE FROM device_grants", [])?;
    tx.execute("DELETE FROM metadata WHERE key GLOB 'device_tombstone:*'", [])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grants_and_tombstones_are_removed_and_other_metadata_survives() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(super::super::device_grants::SCHEMA).unwrap();
        db.execute_batch("CREATE TABLE metadata(key TEXT PRIMARY KEY, value) WITHOUT ROWID;")
            .unwrap();
        db.execute(
            "INSERT INTO device_grants VALUES(zeroblob(32),zeroblob(16),zeroblob(16),'n','k','control',1,2,3,4,5)",
            [],
        )
        .unwrap();
        db.execute_batch(
            "INSERT INTO metadata VALUES('device_tombstone:ab','1'),('identity','keep');",
        )
        .unwrap();
        let tx = db.transaction().unwrap();
        clear_device_state(&tx).unwrap();
        tx.commit().unwrap();
        let grants: i64 = db
            .query_row("SELECT count(*) FROM device_grants", [], |r| r.get(0))
            .unwrap();
        let keys: Vec<String> = db
            .prepare("SELECT key FROM metadata")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(|row| row.unwrap())
            .collect();
        assert_eq!(grants, 0);
        assert_eq!(keys, ["identity"]);
    }
}
