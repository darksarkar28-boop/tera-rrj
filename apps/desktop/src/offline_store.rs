//! Device-local queue backed by SQLCipher. No network or credential discovery.
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::{path::Path, time::Duration};

const MAX_OPERATIONS: i64 = 2_048;
const MAX_BODY: usize = 64 * 1024;
const MAX_LIST: u32 = 64;

#[derive(Debug, PartialEq, Eq)]
pub enum QueueError {
    InvalidInput,
    Unavailable,
    CipherUnavailable,
    WrongScope,
    Conflict,
    Full,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PendingOperation {
    pub sequence: i64,
    pub id: String,
    pub payload: Vec<u8>,
}

/// A queue belongs to exactly one tenant and device, even after reopening.
pub struct OfflineQueue(Connection);

fn sql<T>(result: rusqlite::Result<T>) -> Result<T, QueueError> {
    // Do not surface database errors that could include fragments of SQL or a key.
    result.map_err(|_| QueueError::Unavailable)
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

impl OfflineQueue {
    /// Use an application-owned path and a high-entropy secret from the host vault.
    /// A bad key or a differently scoped database is rejected without overwriting rows.
    pub fn open(path: &Path, key: &str, tenant: &str, device: &str) -> Result<Self, QueueError> {
        if !(32..=128).contains(&key.len())
            || key.chars().any(char::is_control)
            || !valid_id(tenant)
            || !valid_id(device)
        {
            return Err(QueueError::InvalidInput);
        }
        let mut db = sql(Connection::open(path))?;
        sql(db.pragma_update(None, "key", key))?;
        let cipher: Option<String> = sql(db
            .query_row("PRAGMA cipher_version", [], |r| r.get(0))
            .optional())?;
        if cipher.is_none_or(|version| version.is_empty()) {
            return Err(QueueError::CipherUnavailable);
        }
        // SQLCipher prepares the key lazily. Read the schema before any writes.
        sql(db.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
            r.get::<_, i64>(0)
        }))?;
        sql(db.busy_timeout(Duration::from_secs(3)))?;
        sql(db.execute_batch("PRAGMA temp_store = MEMORY; PRAGMA synchronous = FULL;"))?;
        let txn = sql(db.transaction_with_behavior(TransactionBehavior::Immediate))?;
        sql(txn.execute_batch(
            "CREATE TABLE IF NOT EXISTS rrj_queue_scope (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                tenant TEXT NOT NULL,
                device TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS rrj_pending (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                op_id TEXT NOT NULL UNIQUE,
                body BLOB NOT NULL CHECK(length(body) BETWEEN 1 AND 65536)
             );",
        ))?;
        sql(txn.execute(
            "INSERT INTO rrj_queue_scope VALUES (1, ?1, ?2) ON CONFLICT(singleton) DO NOTHING",
            params![tenant, device],
        ))?;
        let matches: bool = sql(txn.query_row(
            "SELECT tenant = ?1 AND device = ?2 FROM rrj_queue_scope WHERE singleton = 1",
            params![tenant, device],
            |r| r.get(0),
        ))?;
        if !matches {
            return Err(QueueError::WrongScope);
        }
        sql(txn.commit())?;
        Ok(Self(db))
    }

    /// Insert exactly once for a matching operation ID and payload.
    pub fn stage(&mut self, id: &str, payload: &[u8]) -> Result<i64, QueueError> {
        if !valid_id(id) || payload.is_empty() || payload.len() > MAX_BODY {
            return Err(QueueError::InvalidInput);
        }
        let txn = sql(self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        let existing: Option<(i64, bool)> = sql(txn
            .query_row(
                "SELECT seq, body = ?2 FROM rrj_pending WHERE op_id = ?1",
                params![id, payload],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional())?;
        if let Some((sequence, matches)) = existing {
            return if matches {
                Ok(sequence)
            } else {
                Err(QueueError::Conflict)
            };
        }
        let count: i64 = sql(txn.query_row("SELECT count(*) FROM rrj_pending", [], |r| r.get(0)))?;
        if count >= MAX_OPERATIONS {
            return Err(QueueError::Full);
        }
        sql(txn.execute(
            "INSERT INTO rrj_pending(op_id, body) VALUES (?1, ?2)",
            params![id, payload],
        ))?;
        let sequence = txn.last_insert_rowid();
        sql(txn.commit())?;
        Ok(sequence)
    }

    /// Read a bounded, ordered page. Reads never acknowledge or delete data.
    pub fn pending(&self, after: i64, limit: u32) -> Result<Vec<PendingOperation>, QueueError> {
        if after < 0 || !(1..=MAX_LIST).contains(&limit) {
            return Err(QueueError::InvalidInput);
        }
        let mut stmt = sql(self.0.prepare(
            "SELECT seq, op_id, body FROM rrj_pending WHERE seq > ?1 ORDER BY seq LIMIT ?2",
        ))?;
        let rows = sql(stmt.query_map(params![after, limit], |r| {
            Ok(PendingOperation {
                sequence: r.get(0)?,
                id: r.get(1)?,
                payload: r.get(2)?,
            })
        }))?;
        rows.map(sql).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const KEY: &str = "synthetic_queue_test_key_01234567890";
    const WRONG: &str = "synthetic_different_key_01234567890";
    const DATA: &[u8] = b"synthetic private operation marker";

    #[test]
    fn encrypted_queue_reopens_and_retains_sequence_across_connections() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("offline.db");
        let mut first = OfflineQueue::open(&path, KEY, "tenant-a", "device-a").unwrap();
        let seq = first.stage("one", DATA).unwrap();
        let mut second = OfflineQueue::open(&path, KEY, "tenant-a", "device-a").unwrap();
        assert_eq!(second.stage("one", DATA), Ok(seq));
        assert_eq!(
            second.stage("one", b"other body"),
            Err(QueueError::Conflict)
        );
        let next = second.stage("two", b"next").unwrap();
        assert!(next > seq);
        assert_eq!(first.pending(0, 1).unwrap()[0].payload, DATA);
        assert_eq!(first.pending(seq, 1).unwrap()[0].id, "two");
        drop(first);
        drop(second);
        let encrypted = std::fs::read(&path).unwrap();
        assert!(!encrypted.starts_with(b"SQLite format 3\0"));
        assert!(!encrypted.windows(DATA.len()).any(|chunk| chunk == DATA));
        assert!(matches!(
            OfflineQueue::open(&path, WRONG, "tenant-a", "device-a"),
            Err(QueueError::Unavailable)
        ));
        assert!(matches!(
            OfflineQueue::open(&path, KEY, "tenant-b", "device-a"),
            Err(QueueError::WrongScope)
        ));
        assert!(matches!(
            OfflineQueue::open(&path, KEY, "tenant-a", "device-b"),
            Err(QueueError::WrongScope)
        ));
        assert_eq!(std::fs::read(&path).unwrap(), encrypted);
        assert_eq!(
            OfflineQueue::open(&path, KEY, "tenant-a", "device-a")
                .unwrap()
                .pending(0, 64)
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn malformed_and_oversized_operations_cannot_change_the_queue() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("offline.db");
        assert!(matches!(
            OfflineQueue::open(&path, "short", "tenant-a", "device-a"),
            Err(QueueError::InvalidInput)
        ));
        assert!(!path.exists());
        let mut queue = OfflineQueue::open(&path, KEY, "tenant-a", "device-a").unwrap();
        assert_eq!(
            queue.stage("invalid/id", DATA),
            Err(QueueError::InvalidInput)
        );
        assert_eq!(queue.stage("empty", b""), Err(QueueError::InvalidInput));
        assert_eq!(
            queue.stage("oversized", &vec![0; MAX_BODY + 1]),
            Err(QueueError::InvalidInput)
        );
        assert_eq!(queue.pending(-1, 1), Err(QueueError::InvalidInput));
        assert_eq!(
            queue.pending(0, MAX_LIST + 1),
            Err(QueueError::InvalidInput)
        );
        assert!(queue.pending(0, 1).unwrap().is_empty());
    }

    #[test]
    fn queue_capacity_preserves_existing_receipts() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("offline.db");
        let mut queue = OfflineQueue::open(&path, KEY, "tenant-a", "device-a").unwrap();
        let seq = queue.stage("original", DATA).unwrap();
        queue
            .0
            .execute(
                "WITH RECURSIVE n(i) AS (
                 SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?1
             ) INSERT INTO rrj_pending(op_id, body) SELECT 'fill-' || i, X'01' FROM n",
                [MAX_OPERATIONS],
            )
            .unwrap();
        assert_eq!(queue.stage("too-many", DATA), Err(QueueError::Full));
        assert_eq!(queue.stage("original", DATA), Ok(seq));
        assert_eq!(queue.pending(0, MAX_LIST).unwrap().len(), MAX_LIST as usize);
    }

    #[test]
    fn concurrent_connections_deduplicate_under_writer_lock() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let dir = tempdir().unwrap();
        let path = dir.path().join("offline.db");
        let handles = [
            OfflineQueue::open(&path, KEY, "tenant-a", "device-a").unwrap(),
            OfflineQueue::open(&path, KEY, "tenant-a", "device-a").unwrap(),
        ];
        let barrier = Arc::new(Barrier::new(2));
        let results = handles
            .map(|mut handle| {
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    handle.stage("same", DATA).unwrap()
                })
            })
            .map(|thread| thread.join().unwrap());
        assert_eq!(results[0], results[1]);
        let queue = OfflineQueue::open(&path, KEY, "tenant-a", "device-a").unwrap();
        assert_eq!(queue.pending(0, MAX_LIST).unwrap().len(), 1);
    }

    #[test]
    fn plaintext_database_is_refused_without_modification() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("plain.db");
        Connection::open(&path)
            .unwrap()
            .execute("CREATE TABLE original (id INTEGER)", [])
            .unwrap();
        let plain = std::fs::read(&path).unwrap();
        assert!(matches!(
            OfflineQueue::open(&path, KEY, "tenant-a", "device-a"),
            Err(QueueError::Unavailable)
        ));
        assert_eq!(std::fs::read(&path).unwrap(), plain);
    }
}
