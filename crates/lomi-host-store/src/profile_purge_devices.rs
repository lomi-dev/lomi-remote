//! Device state that `profile purge` and logout must not keep (audit X3-2).
use super::*;

/// Delete the pairing record and the recent workspaces. Call this inside the
/// same transaction that clears the other mutable Host rows, so a purged Host
/// keeps no partner, no access and no folder list for a later account.
pub(crate) fn clear_device_state(tx: &rusqlite::Transaction<'_>) -> Result<()> {
    tx.execute("DELETE FROM pairing", [])?;
    tx.execute("DELETE FROM recent_workspaces", [])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_and_recent_rows_are_removed_and_metadata_survives() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(super::super::pairing::SCHEMA).unwrap();
        db.execute_batch("CREATE TABLE metadata(key TEXT PRIMARY KEY, value) WITHOUT ROWID;")
            .unwrap();
        db.execute_batch(
            "INSERT INTO pairing VALUES(1,'{}');
             INSERT INTO recent_workspaces VALUES(zeroblob(16),'/a','a',1);
             INSERT INTO metadata VALUES('identity','keep');",
        )
        .unwrap();
        let tx = db.transaction().unwrap();
        clear_device_state(&tx).unwrap();
        tx.commit().unwrap();
        let count = |table: &str| -> i64 {
            db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(count("pairing"), 0);
        assert_eq!(count("recent_workspaces"), 0);
        assert_eq!(count("metadata"), 1);
    }
}
